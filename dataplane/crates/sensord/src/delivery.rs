//! Fetches bundles from the control plane: HTTPS long-poll with mutual TLS 1.3.
//!
//! This thread decides nothing. It hands each bundle to the control thread, which applies
//! the same signature, replay and self-test checks as for any other source. A hostile
//! control plane can therefore withhold bundles, but not forge them.

use crate::identity::{certificates, Identity, Pair};
use crate::log;
use crate::telemetry::{Tracker, BATCH};
use fw_bundle::{enroll, hex, sha256};
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

pub const MAX_BUNDLE: usize = 48 << 20;
/// How long the server may hold a request open when it has nothing new.
const HOLD_S: u64 = 50;
/// The same while flows are reported, which happens between two polls.
const HOLD_REPORTING_S: u64 = 5;
/// Batches of flows between two polls, so that bundles never wait long.
const MAX_BATCHES: usize = 30;
/// Pause after a control plane said that it takes no flows.
const REPORT_AGAIN: Duration = Duration::from_secs(600);
const READ_TIMEOUT: Duration = Duration::from_secs(HOLD_S + 25);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A refused bundle is tried again after this, in case the cause was temporary.
const REFUSAL_LASTS: Duration = Duration::from_secs(3600);
const MAX_EVENTS: usize = 32;
/// After a failed renewal. Ten days are left when the first attempt is made.
const RENEW_AGAIN: Duration = Duration::from_secs(3600);
/// Broken connections after which a new certificate is given up; a refusal ends it at once.
const MAX_STRIKES: u32 = 3;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Res<T> = Result<T, Error>;

// ------------------------------------------------------------------ interface

pub struct Settings {
    pub server: Endpoint,
    /// Holds `ca.pem`, `sensor.pem` and `sensor.key`, read again for each connection.
    /// Renewal writes here.
    pub tls_dir: PathBuf,
    /// Remembers a time known to be plausible, for devices without a clock.
    pub clock_file: PathBuf,
}

/// Work for the control thread. It answers on `reply`.
pub struct Job {
    pub request: Request,
    pub reply: SyncSender<Result<String, String>>,
}

pub enum Request {
    Bundle(Vec<u8>),
    /// We are about to connect from `local` to `remote`; do not filter that connection.
    Route {
        local: IpAddr,
        remote: SocketAddr,
    },
}

#[derive(Clone, Debug, Default)]
pub struct Status {
    pub connected: bool,
    pub last_contact: Option<Instant>,
    pub error: Option<String>,
    /// Unix time.
    pub certificate_expires: Option<u64>,
}

/// State shared with the control thread.
#[derive(Default)]
pub struct Shared {
    /// Sequences now in force: ACL, model.
    pub sequences: [AtomicU64; 2],
    pub status: Mutex<Status>,
    /// Flows to report. Absent if nobody collects them.
    tracker: Option<Arc<Mutex<Tracker>>>,
    /// Waiting for the delivery thread: kind, message, Unix time.
    incidents: Mutex<Vec<(&'static str, &'static str, u64)>>,
}

impl Shared {
    pub fn reporting(tracker: Arc<Mutex<Tracker>>) -> Self {
        Self {
            tracker: Some(tracker),
            ..Self::default()
        }
    }
    /// Reports something other than a bundle to the control plane. It is sent after the
    /// current poll, so within a minute.
    pub fn report(&self, kind: &'static str, message: &'static str) {
        let mut waiting = self.incidents.lock().unwrap_or_else(|e| e.into_inner());
        if waiting.len() < MAX_EVENTS {
            waiting.push((kind, message, Clock::system()));
        }
    }
    fn take_incidents(&self) -> Vec<(&'static str, &'static str, u64)> {
        std::mem::take(&mut *self.incidents.lock().unwrap_or_else(|e| e.into_inner()))
    }
    fn update(&self, change: impl FnOnce(&mut Status)) {
        change(&mut self.status.lock().unwrap_or_else(|e| e.into_inner()));
    }
    pub fn tracker(&self) -> Option<MutexGuard<'_, Tracker>> {
        let tracker = self.tracker.as_ref()?;
        Some(tracker.lock().unwrap_or_else(|e| e.into_inner()))
    }
    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Accepts `https://host[:port]` and nothing more.
    pub fn parse(url: &str) -> Result<Self, String> {
        let bad = || format!("control URL must look like https://host:port, not {url:?}");
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(bad)?
            .trim_end_matches('/');
        let (host, port) = match rest.strip_prefix('[') {
            Some(v6) => {
                let (host, port) = v6.split_once(']').ok_or_else(bad)?;
                (
                    host,
                    if port.is_empty() {
                        None
                    } else {
                        Some(port.strip_prefix(':').ok_or_else(bad)?)
                    },
                )
            }
            None => rest
                .split_once(':')
                .map_or((rest, None), |(h, p)| (h, Some(p))),
        };
        let port = port.map_or(Ok(443), str::parse).map_err(|_| bad())?;
        ServerName::try_from(host).map_err(|_| bad())?;
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

// ---------------------------------------------------------------------- clock

/// The later of the system clock and the last time a handshake succeeded, because routers
/// often start in 1970. A time is saved only after a handshake at that time, so a wrong
/// clock cannot push the saved time past the server certificate's expiry.
#[derive(Debug)]
struct Clock {
    saved: AtomicU64,
    file: PathBuf,
}

impl Clock {
    fn open(file: PathBuf) -> Self {
        let saved = std::fs::read_to_string(&file)
            .ok()
            .and_then(|t| t.trim().parse().ok());
        Self {
            saved: saved.unwrap_or(0).into(),
            file,
        }
    }
    fn system() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
    fn at_least(&self, system: u64) -> u64 {
        system.max(self.saved.load(Relaxed))
    }
    /// Writes at most once a day, to spare flash memory.
    fn confirm(&self, system: u64) -> io::Result<()> {
        if system >= self.saved.load(Relaxed) + 86_400 {
            let new = self.file.with_extension("new");
            std::fs::write(&new, system.to_string())?;
            std::fs::rename(&new, &self.file)?;
            self.saved.store(system, Relaxed);
        }
        Ok(())
    }
}

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            self.at_least(Self::system()),
        )))
    }
}

// ----------------------------------------------------------------------- HTTP

#[derive(Debug, PartialEq, Eq)]
struct Response {
    status: u16,
    body: Vec<u8>,
    keep_open: bool,
}

/// Reads one HTTP/1.1 response. Bodies need a Content-Length; chunked ones are refused.
fn read_response(r: &mut impl BufRead, max_body: usize) -> Res<Response> {
    fn line(r: &mut impl BufRead) -> Res<String> {
        let mut line = Vec::new();
        r.take(8192).read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Err("server closed the connection".into());
        }
        let line = line
            .strip_suffix(b"\n")
            .ok_or("header line cut off or too long")?;
        Ok(std::str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line))?.to_owned())
    }
    let first = line(r)?;
    let status = first
        .strip_prefix("HTTP/1.1 ")
        .and_then(|s| s.get(..3)?.parse().ok());
    let status: u16 = status.ok_or("not an HTTP/1.1 response")?;
    let (mut length, mut keep_open) = (None, true);
    let mut complete = false;
    for _ in 0..64 {
        let text = line(r)?;
        if text.is_empty() {
            complete = true;
            break;
        }
        let (name, value) = text.split_once(':').ok_or("malformed header")?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let n = Some(value)
                    .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|v| v.parse().ok());
                let n: usize = n.ok_or("malformed Content-Length")?;
                if length.replace(n).is_some_and(|old| old != n) {
                    return Err("conflicting Content-Length".into());
                }
            }
            "transfer-encoding" => return Err("chunked responses are not supported".into()),
            "connection" => keep_open = !value.eq_ignore_ascii_case("close"),
            _ => {}
        }
    }
    if !complete {
        return Err("too many headers".into());
    }
    let length = match status {
        204 | 304 => 0,
        _ => length.ok_or("response without Content-Length")?,
    };
    if length > max_body {
        return Err(format!("response of {length} bytes; the limit is {max_body}").into());
    }
    // Grows with what really arrives, not with what the header claims.
    let mut body = Vec::new();
    let end = Instant::now() + BODY_TIMEOUT;
    while body.len() < length {
        let chunk = (length - body.len()).min(65_536);
        if r.by_ref().take(chunk as u64).read_to_end(&mut body)? < chunk {
            return Err("response cut off".into());
        }
        if Instant::now() > end {
            return Err("response too slow".into());
        }
    }
    Ok(Response {
        status,
        body,
        keep_open,
    })
}

// --------------------------------------------------------------------- client

type Stream = BufReader<StreamOwned<ClientConnection, TcpStream>>;

pub struct Client {
    settings: Settings,
    identity: Identity,
    shared: Arc<Shared>,
    /// Absent while enrolling, when there is no control thread.
    jobs: Option<SyncSender<Job>>,
    clock: Arc<Clock>,
    crypto: Arc<CryptoProvider>,
    events: VecDeque<serde_json::Value>,
    refused: VecDeque<([u8; 32], Instant)>,
    route: Option<(IpAddr, SocketAddr)>,
    failures: u32,
    renew_after: Instant,
    strikes: u32,
    report_after: Instant,
    loss_reported: u64,
}

impl Client {
    pub fn new(settings: Settings, shared: Arc<Shared>, jobs: Option<SyncSender<Job>>) -> Self {
        let clock = Arc::new(Clock::open(settings.clock_file.clone()));
        Self {
            identity: Identity::new(settings.tls_dir.clone()),
            settings,
            shared,
            jobs,
            clock,
            crypto: Arc::new(crypto_provider()),
            events: VecDeque::new(),
            refused: VecDeque::new(),
            route: None,
            failures: 0,
            renew_after: Instant::now(),
            strikes: 0,
            report_after: Instant::now(),
            loss_reported: 0,
        }
    }

    pub fn run(mut self) -> ! {
        loop {
            let pause = match self.session() {
                Ok(()) => Duration::from_secs(1),
                Err(e) => {
                    let e = e.to_string();
                    self.shared.update(|s| {
                        // Once per cause, not once per attempt.
                        if s.connected || s.error.as_ref() != Some(&e) {
                            log("warn", "control_plane_unreachable", &e);
                        }
                        s.error = Some(e);
                    });
                    self.failures += 1;
                    backoff(self.failures)
                }
            };
            self.shared.update(|s| s.connected = false);
            std::thread::sleep(self.jitter(pause));
        }
    }

    /// 50% to 150%, so that sensors do not return all at once after an outage.
    fn jitter(&self, pause: Duration) -> Duration {
        pause * (512 + u32::from(u16::from_le_bytes(self.random()) % 1024)) / 1024
    }

    fn random<const N: usize>(&self) -> [u8; N] {
        let mut b = [0; N];
        // Fails only if the kernel has no randomness, and then TLS cannot work either.
        let _ = self.crypto.secure_random.fill(&mut b);
        b
    }

    fn submit(&self, request: Request) -> Result<String, String> {
        let Some(jobs) = &self.jobs else {
            return Ok(String::new());
        };
        let (reply, answer) = sync_channel(1);
        let gone = |_| "control thread stopped".to_owned();
        jobs.send(Job { request, reply }).map_err(|_| gone(()))?;
        answer.recv().map_err(|_| gone(()))?
    }

    /// Serves one connection until it ends. `Ok` means the server closed it politely.
    fn session(&mut self) -> Res<()> {
        let mut stream = self.connect_with_identity()?;
        loop {
            if !self.send_events(&mut stream)? {
                return Ok(());
            }
            if !self.send_flows(&mut stream)? {
                return Ok(());
            }
            if self.renew(&mut stream)? {
                return Ok(()); // the next connection uses the new certificate
            }
            let asked = Instant::now();
            let response = self.request(&mut stream, "GET", &self.poll_path(), b"")?;
            self.contact();
            match response.status {
                200 => self.handle(response.body)?,
                204 if asked.elapsed() < Duration::from_secs(1) => {
                    // The server does not hold requests; do not hammer it.
                    std::thread::sleep(self.jitter(Duration::from_secs(5)));
                }
                204 => {}
                _ => return Err(refusal(&response).into()),
            }
            self.failures = 0;
            if !response.keep_open {
                return Ok(());
            }
        }
    }

    /// Connects as this sensor. A new certificate is tried first, and replaces the old one
    /// only when the control plane accepted it.
    fn connect_with_identity(&mut self) -> Res<Stream> {
        if let Some(new) = self.identity.staged() {
            let mut stream = self.connect(Some(&new))?;
            // The answer to an empty report shows whether the certificate is accepted.
            match self.request(&mut stream, "POST", "/v1/events", b"[]") {
                Ok(r) if (200..300).contains(&r.status) => {
                    self.identity.commit()?;
                    self.strikes = 0;
                    log("info", "certificate_replaced", &days_left(&new, self.now()));
                    self.show_expiry(&new);
                    return Ok(stream);
                }
                Ok(r) if !matches!(r.status, 401 | 403) => return Err(refusal(&r).into()),
                other => {
                    // The reason for a refused certificate can get lost with the connection.
                    self.strikes += if other.is_ok() { MAX_STRIKES } else { 1 };
                    let why = other.map_or_else(|e| e.to_string(), |r| refusal(&r));
                    if self.strikes < MAX_STRIKES {
                        return Err(why.into());
                    }
                    log("error", "new_certificate_refused", &why);
                    self.identity.discard();
                    self.strikes = 0;
                    self.renew_after = Instant::now() + self.jitter(RENEW_AGAIN);
                }
            }
        }
        let current = self.identity.current()?;
        self.show_expiry(&current);
        self.connect(Some(&current))
    }

    fn show_expiry(&self, pair: &Pair) {
        self.shared
            .update(|s| s.certificate_expires = pair.validity().map(|v| v.1));
    }

    fn now(&self) -> u64 {
        self.clock.at_least(Clock::system())
    }

    /// Asks for a new certificate when the current one is old enough. True if there is one.
    /// Only a broken connection is an error; bundles must not wait for certificates.
    fn renew(&mut self, stream: &mut Stream) -> Res<bool> {
        if Instant::now() < self.renew_after {
            return Ok(false);
        }
        let current = self.identity.current()?;
        if !current.is_due(self.now()) {
            return Ok(false);
        }
        self.renew_after = Instant::now() + self.jitter(RENEW_AGAIN);
        let request = self.identity.renew_request(&self.crypto, &current);
        let result = match request.and_then(|r| Ok(serde_json::to_vec(&r)?)) {
            Ok(body) => self
                .request(stream, "POST", "/v1/renew", &body)
                .map(|r| self.receive(&r))
                .inspect_err(|e| {
                    log("warn", "certificate_not_renewed", &e.to_string());
                })?,
            Err(e) => Err(e),
        };
        if let Err(e) = &result {
            log(
                "warn",
                "certificate_not_renewed",
                &format!("{e}; {}", days_left(&current, self.now())),
            );
        }
        Ok(result.is_ok())
    }

    fn receive(&self, response: &Response) -> Res<Pair> {
        if response.status != 200 {
            return Err(refusal(response).into());
        }
        self.identity.stage(&self.crypto, &response.body)
    }

    /// Gets the first certificate, or a new one after the old was lost, with a one-time token.
    pub fn enroll(mut self, token: &str) -> Res<String> {
        let token = enroll::Token::parse(token)?;
        let body = serde_json::to_vec(&self.identity.enroll_request(&token)?)?;
        let mut tries = 0;
        let new = loop {
            tries += 1;
            let answer = self
                .connect(None)
                .and_then(|mut s| self.request(&mut s, "POST", "/v1/enroll", &body));
            match answer {
                Ok(r) if r.status < 500 => {
                    break self.receive(&r)?;
                }
                failed if tries == 5 => {
                    return Err(failed.map_or_else(|e| e, |r| refusal(&r).into()))
                }
                failed => {
                    let why = failed.map_or_else(|e| e.to_string(), |r| refusal(&r));
                    log("warn", "enrolment_delayed", &why);
                    std::thread::sleep(self.jitter(Duration::from_secs(3)));
                }
            }
        };
        // Proves that the certificate works, and puts it in place.
        let connected = self.connect_with_identity();
        if self.identity.current().ok().map(|p| p.chain) != Some(new.chain.clone()) {
            let why = connected
                .err()
                .map_or("see above".into(), |e| e.to_string());
            return Err(format!("the new certificate does not work: {why}").into());
        }
        Ok(days_left(&new, self.now()))
    }

    fn connect(&mut self, identity: Option<&Pair>) -> Res<Stream> {
        let server = &self.settings.server;
        let config = tls_config(&self.identity, identity, &self.crypto, self.clock.clone())?;
        let name = ServerName::try_from(server.host.clone())?;
        let mut last: Error = format!("{} has no address", server.host).into();
        for address in (server.host.as_str(), server.port).to_socket_addrs()? {
            let result = self.announce(address).and_then(|()| {
                let tcp = TcpStream::connect_timeout(&address, SEND_TIMEOUT)?;
                tcp.set_nodelay(true)?;
                tcp.set_write_timeout(Some(SEND_TIMEOUT))?;
                tcp.set_read_timeout(Some(SEND_TIMEOUT))?;
                let mut tls =
                    StreamOwned::new(ClientConnection::new(config.clone(), name.clone())?, tcp);
                while tls.conn.is_handshaking() {
                    tls.conn.complete_io(&mut tls.sock)?;
                }
                tls.sock.set_read_timeout(Some(READ_TIMEOUT))?;
                Ok(BufReader::new(tls))
            });
            match result {
                Ok(stream) => return Ok(stream),
                Err(e) => last = format!("{address}: {e}").into(),
            }
        }
        Err(last)
    }

    /// The control plane may be on the LAN side, where our own policy would block us.
    fn announce(&mut self, remote: SocketAddr) -> Res<()> {
        let any: IpAddr = if remote.is_ipv4() {
            [0, 0, 0, 0].into()
        } else {
            [0u16; 8].into()
        };
        // Connecting a UDP socket sends nothing; it only selects the local address.
        let probe = UdpSocket::bind((any, 0))?;
        probe.connect(remote)?;
        let local = probe.local_addr()?.ip();
        if !remote.ip().is_loopback() && self.route != Some((local, remote)) {
            self.submit(Request::Route { local, remote })?;
            self.route = Some((local, remote));
        }
        Ok(())
    }

    /// The client certificate is judged only after the handshake, so a session counts as
    /// established with the first answer.
    fn contact(&self) {
        self.shared.update(|s| {
            if !s.connected {
                log(
                    "info",
                    "control_plane_connected",
                    &self.settings.server.host,
                );
            }
            s.connected = true;
            s.last_contact = Some(Instant::now());
            s.error = None;
        });
        if let Err(e) = self.clock.confirm(Clock::system()) {
            log("warn", "clock_not_saved", &e.to_string());
        }
    }

    fn poll_path(&self) -> String {
        let [acl, model] = [0, 1].map(|i: usize| self.shared.sequences[i].load(Relaxed));
        let refused: Vec<_> = self
            .refused
            .iter()
            .filter(|(_, t)| t.elapsed() < REFUSAL_LASTS)
            .collect();
        let hold = match &self.shared.tracker {
            Some(_) => HOLD_REPORTING_S,
            None => HOLD_S,
        };
        let mut path = format!("/v1/bundles?acl_after={acl}&model_after={model}&wait={hold}");
        for (i, (hash, _)) in refused.iter().enumerate() {
            path += if i == 0 { "&refused=" } else { "," };
            path += &hex(hash);
        }
        path
    }

    fn request(&self, stream: &mut Stream, method: &str, path: &str, body: &[u8]) -> Res<Response> {
        let Endpoint { host, port } = &self.settings.server;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let mut message = format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if method == "POST" {
            message += &format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            );
        }
        message += "\r\n";
        let out = stream.get_mut();
        out.write_all(&[message.as_bytes(), body].concat())?;
        out.flush()?;
        read_response(stream, if method == "GET" { MAX_BUNDLE } else { 65_536 })
    }

    fn handle(&mut self, bundle: Vec<u8>) -> Res<()> {
        let hash = sha256(&bundle);
        self.refused.retain(|(_, t)| t.elapsed() < REFUSAL_LASTS);
        if self.refused.iter().any(|(h, _)| *h == hash) {
            return Err("the control plane offered a refused bundle again".into());
        }
        let result = self.submit(Request::Bundle(bundle));
        let (kind, detail) = match &result {
            Ok(what) => ("bundle_applied", what),
            Err(why) => ("bundle_rejected", why),
        };
        if result.is_err() {
            if self.refused.len() == 4 {
                self.refused.pop_front();
            }
            self.refused.push_back((hash, Instant::now()));
        }
        let detail = serde_json::json!({
            "bundle_sha256": hex(&hash),
            "message": detail.chars().take(500).collect::<String>(),
        });
        self.add_event(kind, Clock::system(), detail);
        Ok(())
    }

    /// Fields of ngfw.sensor_events. The server takes the sensor ID from the certificate.
    fn add_event(&mut self, kind: &str, time: u64, detail: serde_json::Value) {
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(serde_json::json!({
            "sensor_event_id": uuid(self.random()),
            "kind": kind,
            "occurred_at_unix": self.clock.at_least(time),
            "detail": detail,
        }));
    }

    fn collect_incidents(&mut self) {
        for (kind, message, time) in self.shared.take_incidents() {
            self.add_event(kind, time, serde_json::json!({ "message": message }));
        }
    }

    /// Reports must never stop bundles, so the server may refuse them. False if the
    /// connection is closed afterwards.
    fn send_events(&mut self, stream: &mut Stream) -> Res<bool> {
        self.collect_incidents();
        if self.events.is_empty() {
            return Ok(true);
        }
        let body = serde_json::to_vec(&self.events)?;
        let response = self.request(stream, "POST", "/v1/events", &body)?;
        match response.status {
            200..=299 => self.events.clear(),
            400..=499 => {
                log(
                    "warn",
                    "events_refused",
                    &format!("control plane answered {}", response.status),
                );
                self.events.clear();
            }
            _ => {} // keep them for the next round; event IDs make repeats harmless
        }
        Ok(response.keep_open)
    }
}

impl Client {
    /// Like events, flows must never stop bundles. What the server could not store stays in
    /// the tracker for the next round. False if the connection is closed afterwards.
    fn send_flows(&mut self, stream: &mut Stream) -> Res<bool> {
        let Some(tracker) = self.shared.tracker.clone() else {
            return Ok(true);
        };
        let lock = || tracker.lock().unwrap_or_else(|e| e.into_inner());
        if Instant::now() < self.report_after {
            return Ok(true);
        }
        for _ in 0..MAX_BATCHES {
            let batch = lock().batch(BATCH);
            if batch.flows.is_empty() {
                break;
            }
            let body = serde_json::to_vec(&batch.flows)?;
            let response = self.request(stream, "POST", "/v1/telemetry", &body)?;
            match response.status {
                200..=299 => lock().confirm(&batch),
                404 | 429 => {
                    log("warn", "telemetry_paused", &refusal(&response));
                    self.report_after = Instant::now() + REPORT_AGAIN;
                }
                400..=499 => {
                    log("warn", "telemetry_refused", &refusal(&response));
                    lock().discard(&batch);
                }
                _ => return Ok(response.keep_open),
            }
            if !response.keep_open {
                return Ok(false);
            }
            if Instant::now() < self.report_after {
                break;
            }
        }
        let lost = lock().lost;
        if self.loss_reported == 0 && lost > 0 {
            self.shared
                .report("telemetry_dropped", "some flows are missing in the reports");
        }
        self.loss_reported = lost;
        Ok(true)
    }
}

/// ring is deprecated in rustls because it has no post-quantum key exchange. It is kept for
/// small routers, where aws-lc-rs is too large. Bundles are authenticated by their own
/// signatures and are not secret, so recording this traffic for later gains little.
#[allow(deprecated)]
fn crypto_provider() -> CryptoProvider {
    ring::default_provider()
}

fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1 << failures.saturating_sub(1).min(10)).min(MAX_BACKOFF)
}

pub(crate) fn uuid(mut b: [u8; 16]) -> String {
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let h = hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn tls_config(
    files: &Identity,
    pair: Option<&Pair>,
    crypto: &Arc<CryptoProvider>,
    clock: Arc<Clock>,
) -> Res<Arc<ClientConfig>> {
    // Only our own CA counts, never the public ones.
    let mut roots = RootCertStore::empty();
    for c in certificates(&files.ca())? {
        roots.add(c)?;
    }
    let config = ClientConfig::builder_with_details(crypto.clone(), clock)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
    Ok(Arc::new(match pair {
        Some(p) => config.with_client_auth_cert(p.chain.clone(), p.key.clone_key())?,
        None => config.with_no_client_auth(),
    }))
}

/// The status, and the reason if the control plane gave one. Kept short and printable.
fn refusal(r: &Response) -> String {
    let reason = serde_json::from_slice::<serde_json::Value>(&r.body).ok();
    let reason = reason
        .as_ref()
        .and_then(|v| v["error"].as_str())
        .unwrap_or("");
    let reason: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let colon = if reason.is_empty() { "" } else { ": " };
    format!("control plane answered {}{colon}{reason}", r.status)
}

fn days_left(pair: &Pair, now: u64) -> String {
    let left = pair.validity().map_or(0, |v| v.1.saturating_sub(now)) / 86_400;
    format!("certificate valid for {left} more days")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Response, String> {
        read_response(&mut text.as_bytes(), 100).map_err(|e| e.to_string())
    }

    #[test]
    fn reads_responses_back_to_back() {
        let mut two = &b"HTTP/1.1 200 OK\r\ncontent-LENGTH: 3\r\n\r\nabcHTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"[..];
        let first = read_response(&mut two, 100).unwrap();
        assert_eq!(
            (first.status, &first.body[..], first.keep_open),
            (200, &b"abc"[..], true)
        );
        assert_eq!(
            read_response(&mut two, 100).unwrap(),
            Response {
                status: 204,
                body: vec![],
                keep_open: false
            }
        );
    }

    #[test]
    fn refuses_ambiguous_or_oversized_responses() {
        for bad in [
            "",
            "HTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 2\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 3",
            "SSH-2.0-OpenSSH\r\n\r\n",
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
        assert!(read(&format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\n\r\n",
            "a".repeat(9000)
        ))
        .is_err());
        assert!(read(&format!(
            "HTTP/1.1 204 OK\r\n{}\r\n",
            "X: a\r\n".repeat(100)
        ))
        .is_err());
    }

    #[test]
    fn incidents_become_events_once() {
        let shared = Arc::new(Shared::default());
        let settings = Settings {
            server: Endpoint::parse("https://fw.example").unwrap(),
            tls_dir: "/nonexistent".into(),
            clock_file: "/nonexistent/clock".into(),
        };
        let mut client = Client::new(settings, shared.clone(), None);
        for _ in 0..2 * MAX_EVENTS {
            shared.report("breaker_open", "bypassed");
        }
        client.collect_incidents();
        client.collect_incidents();
        assert_eq!(client.events.len(), MAX_EVENTS);
        assert_eq!(client.events[0]["kind"], "breaker_open");
        assert_eq!(client.events[0]["detail"]["message"], "bypassed");
        assert!(client.events[0]["occurred_at_unix"].as_u64().unwrap() > 1_700_000_000);
        assert_ne!(
            client.events[0]["sensor_event_id"],
            client.events[1]["sensor_event_id"]
        );
    }

    #[test]
    fn urls() {
        let ok = |u: &str| Endpoint::parse(u).map(|e| (e.host, e.port)).unwrap();
        assert_eq!(ok("https://fw.example"), ("fw.example".into(), 443));
        assert_eq!(ok("https://10.0.0.1:8443/"), ("10.0.0.1".into(), 8443));
        assert_eq!(ok("https://[fd00::1]:8443"), ("fd00::1".into(), 8443));
        for bad in [
            "http://a",
            "https://",
            "https://a:b",
            "https://a/path",
            "https://u@a",
            "https://[::1",
            "a:1",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_clock_never_runs_backwards_and_survives_a_restart() {
        let file = std::env::temp_dir().join(format!("ngfw-clock-{}", std::process::id()));
        let c = Clock::open(file.clone());
        assert_eq!(c.at_least(5), 5);
        c.confirm(1_000_000).unwrap();
        c.confirm(1_000_100).unwrap(); // the same day: not written
        let c = Clock::open(file.clone());
        assert_eq!(
            (c.at_least(5), c.at_least(2_000_000)),
            (1_000_000, 2_000_000)
        );
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn backoff_grows_to_five_minutes() {
        assert_eq!(
            [1, 2, 3, 9, 10, 99].map(|n| backoff(n).as_secs()),
            [1, 2, 4, 256, 300, 300]
        );
    }
}
