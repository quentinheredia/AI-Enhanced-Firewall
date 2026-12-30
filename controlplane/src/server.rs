//! The sensor API: HTTP/1.1 over mutual TLS 1.3.

use crate::db::{Db, Event};
use crate::{flows, wazuh};
use control_api::{config, crypto_provider, describe, log, sensor_id, Error, Options, Res};
use fw_bundle::enroll::{self, Proof};
use fw_bundle::{sha256, unhex};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONNECTION, CONTENT_TYPE};
use hyper::{service::service_fn, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::Value;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use tokio_postgres::error::SqlState;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{version::TLS13, RootCertStore, ServerConfig};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections that have not proved who they are yet. More of them wait in the kernel.
const MAX_HANDSHAKES: usize = 256;
/// Connections without a certificate: new sensors, and Wazuh.
const MAX_STRANGERS: usize = 32;
const STRANGER_TIME: Duration = Duration::from_secs(60);
/// How long to wait for the signer.
const ISSUE_TIME: Duration = Duration::from_secs(20);
/// Certificates are checked when a connection starts, so none may last for ever.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(12 * 3600);
const MAX_WAIT_S: u64 = 50;
const MAX_REFUSED: usize = 8;
const MAX_BODY: usize = 256 << 10;
const MAX_EVENTS: usize = 100;
const MAX_DETAIL: usize = 4096;
/// Per sensor, so that one that was taken over cannot fill the database.
const EVENTS_PER_HOUR: usize = 600;
const FLOWS_PER_HOUR: usize = 3_000_000;
/// Per token.
const ALERTS_PER_HOUR: usize = 6000;
/// Must match the CHECK on `ngfw.sensor_events`.
const EVENT_KINDS: [&str; 7] = [
    "bundle_rejected",
    "bundle_applied",
    "breaker_open",
    "breaker_closed",
    "dpi_level",
    "latency_slo",
    "telemetry_dropped",
];

struct App {
    db: Db,
    /// The one live connection of each certificate. A new one replaces it, because the old
    /// one is usually dead: the sensor restarted or its network changed.
    live: Mutex<HashMap<[u8; 32], AbortHandle>>,
    /// Start of the current hour, and how many events or flows each sensor sent in it.
    quota: Mutex<Quota>,
    flow_quota: Mutex<Quota>,
    alert_quota: Mutex<Quota>,
    /// From this level on, an alert from Wazuh counts as a confirmed attack.
    wazuh_level: u64,
}
type Quota = (Instant, HashMap<Uuid, usize>);

/// Who is on a connection, according to its certificate.
#[derive(Clone, Copy)]
struct Peer {
    sensor: Uuid,
    cert: [u8; 32],
    since: Instant,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub async fn serve(o: &Options) -> Res<()> {
    let tls = TlsAcceptor::from(tls_config(o.get("cert")?, o.get("key")?, o.get("client-ca")?)?);
    let level = o.get_or("wazuh-level", "12").parse().ok();
    let level = level
        .filter(|l| (1..=16).contains(l))
        .ok_or("--wazuh-level must be 1 to 16")?;
    let app = Arc::new(App {
        db: Db::new(config()?),
        live: Mutex::default(),
        quota: Mutex::new((Instant::now(), HashMap::new())),
        flow_quota: Mutex::new((Instant::now(), HashMap::new())),
        alert_quota: Mutex::new((Instant::now(), HashMap::new())),
        wazuh_level: level,
    });
    let listener = TcpListener::bind(o.get_or("listen", "0.0.0.0:8443")).await?;
    log("info", "listening", &listener.local_addr()?.to_string());
    let watcher = app.clone();
    tokio::spawn(async move { watcher.db.watch_bundles().await });
    let keeper = app.clone();
    tokio::spawn(async move { keeper.db.maintain().await });
    let matcher = app.clone();
    tokio::spawn(async move { matcher.db.rematch().await });

    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    let strangers = Arc::new(Semaphore::new(MAX_STRANGERS));
    loop {
        let permit = handshakes.clone().acquire_owned().await?;
        let tcp = tokio::select! {
            _ = stop.recv() => return Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((tcp, _)) => tcp,
                Err(e) => {
                    // Usually out of file descriptors; give connections time to close.
                    log("warn", "accept_failed", &e.to_string());
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
        };
        let (app, tls, strangers) = (app.clone(), tls.clone(), strangers.clone());
        tokio::spawn(async move {
            let from = tcp.peer_addr().map_or_else(|_| "?".into(), |a| a.to_string());
            let shaken = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&tls, tcp)).await;
            drop(permit);
            match shaken {
                Ok(Ok((stream, Some(peer)))) => connection(app, stream, peer).await,
                Ok(Ok((stream, None))) => {
                    // Beyond the limit they are dropped; sensors with certificates are not affected.
                    if let Ok(_permit) = strangers.try_acquire() {
                        let _ = tokio::time::timeout(STRANGER_TIME, http(app, stream, None)).await;
                    }
                }
                Ok(Err(e)) => log("warn", "handshake_failed", &format!("{from}: {e}")),
                Err(_) => log("warn", "handshake_failed", &format!("{from}: too slow")),
            }
        });
    }
}

type Stream = tokio_rustls::server::TlsStream<TcpStream>;

fn tls_config(cert: &str, key: &str, client_ca: &str) -> Res<Arc<ServerConfig>> {
    let certificates = |file: &str| -> Res<Vec<CertificateDer<'static>>> {
        let all = CertificateDer::pem_file_iter(file).and_then(|c| c.collect());
        all.map_err(|e| format!("{file}: {e}").into())
    };
    let crypto = Arc::new(crypto_provider());
    let mut roots = RootCertStore::empty();
    for c in certificates(client_ca)? {
        roots.add(c)?;
    }
    let clients = WebPkiClientVerifier::builder_with_provider(roots.into(), crypto.clone())
        .allow_unauthenticated()
        .build()?;
    let mut config = ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(clients)
        .with_single_cert(
            certificates(cert)?,
            PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e}"))?,
        )?;
    // No resumption: a resumed connection would skip the check of the certificate.
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// No peer means that the client showed no certificate. A bad one ends the handshake.
async fn handshake(tls: &TlsAcceptor, tcp: TcpStream) -> Res<(Stream, Option<Peer>)> {
    tcp.set_nodelay(true)?;
    let stream = tls.accept(tcp).await?;
    let Some(certificate) = stream.get_ref().1.peer_certificates().and_then(|c| c.first()) else {
        return Ok((stream, None));
    };
    let peer = Peer {
        sensor: sensor_id(certificate)?,
        cert: sha256(certificate),
        since: Instant::now(),
    };
    Ok((stream, Some(peer)))
}

async fn http(app: Arc<App>, stream: Stream, peer: Option<Peer>) {
    let service = service_fn(move |request| {
        let app = app.clone();
        async move { Ok::<_, Infallible>(answer(&app, peer, request).await) }
    });
    // Also closes connections that stay idle between requests for 30 s.
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .max_buf_size(16 << 10);
    // Errors here only mean that the sensor went away.
    let _ = http.serve_connection(TokioIo::new(stream), service).await;
}

async fn connection(app: Arc<App>, stream: Stream, peer: Peer) {
    let task = tokio::spawn(http(app.clone(), stream, Some(peer)));
    let handle = task.abort_handle();
    if let Some(old) = lock(&app.live).insert(peer.cert, handle.clone()) {
        old.abort();
    }
    let _ = task.await;
    let mut live = lock(&app.live);
    if live.get(&peer.cert).is_some_and(|h| h.id() == handle.id()) {
        live.remove(&peer.cert);
    }
}

// ------------------------------------------------------------------- requests

/// Why a request is not answered with success. The text goes to the sensor.
struct Refusal(StatusCode, String);

impl From<Error> for Refusal {
    fn from(e: Error) -> Self {
        let database = e.downcast_ref::<tokio_postgres::Error>();
        if let Some(e) = database
            .and_then(|e| e.as_db_error())
            .filter(|e| is_bad_data(e.code()))
        {
            return bad(e.message());
        }
        log("error", "database_error", &describe(&*e));
        Refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "database is not available".into(),
        )
    }
}

/// Values the database cannot store, such as a NUL character inside JSON. Trying again
/// would not help, so the sensor must not be told that it might.
fn is_bad_data(code: &SqlState) -> bool {
    code.code().starts_with("22")
}

fn bad(why: &str) -> Refusal {
    Refusal(StatusCode::BAD_REQUEST, why.to_owned())
}

fn unknown_sensor(peer: Peer) -> Refusal {
    log(
        "warn",
        "sensor_refused",
        &format!("{}: certificate not registered, or revoked", peer.sensor),
    );
    Refusal(
        StatusCode::FORBIDDEN,
        "this certificate is not registered, or was revoked".into(),
    )
}

async fn answer(app: &App, peer: Option<Peer>, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let path = request.uri().path().to_owned();
    let result = match (request.method(), &*path, peer) {
        (&Method::POST, "/v1/enroll", _) => certificate(app, None, request.into_body()).await,
        (&Method::GET | &Method::POST, "/v1/webhooks/wazuh", _) => {
            let (head, body) = request.into_parts();
            wazuh_alert(app, &head.headers, (head.method == Method::POST).then_some(body)).await
        }
        (_, _, None) => Err(Refusal(
            StatusCode::UNAUTHORIZED,
            "a client certificate is needed".into(),
        )),
        (&Method::GET, "/v1/bundles", Some(p)) => bundles(app, p, request.uri().query().unwrap_or("")).await,
        (&Method::POST, "/v1/events", Some(p)) => events(app, p, request.into_body()).await,
        (&Method::POST, "/v1/telemetry", Some(p)) => telemetry(app, p, request.into_body()).await,
        (&Method::POST, "/v1/renew", Some(p)) => certificate(app, Some(p), request.into_body()).await,
        _ => Err(Refusal(StatusCode::NOT_FOUND, "no such endpoint".into())),
    };
    let (status, content_type, body) = match result {
        Ok(Some(body)) if path == "/v1/bundles" => (StatusCode::OK, "application/x-tar", body),
        Ok(Some(body)) => (StatusCode::OK, "application/x-pem-file", body),
        Ok(None) => (StatusCode::NO_CONTENT, "", Bytes::new()),
        Err(Refusal(status, why)) => (
            status,
            "application/json",
            serde_json::json!({ "error": why }).to_string().into(),
        ),
    };
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    if !content_type.is_empty() {
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    if peer.is_some_and(|p| p.since.elapsed() > MAX_CONNECTION_AGE) {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

#[derive(Debug, PartialEq)]
struct Poll {
    /// Sequences the sensor enforces now: ACL, model.
    after: [i64; 2],
    wait: Duration,
    refused: Vec<[u8; 32]>,
}

impl Poll {
    fn parse(query: &str) -> Result<Self, &'static str> {
        let (mut acl, mut model, mut wait, mut refused) = (None, None, MAX_WAIT_S, Vec::new());
        let sequence = |v: &str| v.parse().ok().filter(|n| *n >= 0).ok_or("bad sequence").map(Some);
        for (name, value) in query.split('&').filter_map(|p| p.split_once('=')) {
            match name {
                "acl_after" => acl = sequence(value)?,
                "model_after" => model = sequence(value)?,
                "wait" => wait = value.parse().map_err(|_| "bad wait")?,
                "refused" => {
                    refused = value
                        .split(',')
                        .map(unhex)
                        .collect::<Option<_>>()
                        .ok_or("bad refused")?;
                }
                _ => {} // from a newer sensor
            }
        }
        if refused.len() > MAX_REFUSED {
            return Err("too many refused bundles");
        }
        let after = [
            acl.ok_or("acl_after is missing")?,
            model.ok_or("model_after is missing")?,
        ];
        Ok(Self {
            after,
            wait: Duration::from_secs(wait.min(MAX_WAIT_S)),
            refused,
        })
    }
}

/// Long-poll: answers at once if there is something new, otherwise when there is.
async fn bundles(app: &App, peer: Peer, query: &str) -> Result<Option<Bytes>, Refusal> {
    let poll = Poll::parse(query).map_err(bad)?;
    let end = tokio::time::Instant::now() + poll.wait;
    // Subscribed before the first look, so nothing published in between is missed.
    let mut published = app.db.subscribe();
    let mut group = app.db.check_in(peer.sensor, &peer.cert, poll.after).await?;
    loop {
        let name = group.ok_or_else(|| unknown_sensor(peer))?;
        if let Some(bundle) = app.db.next_bundle(&name, poll.after, &poll.refused).await? {
            return Ok(Some(bundle));
        }
        if !matches!(
            tokio::time::timeout_at(end, published.changed()).await,
            Ok(Ok(()))
        ) {
            return Ok(None);
        }
        // Asked again, because the sensor may have been revoked or moved meanwhile.
        group = app.db.group(peer.sensor, &peer.cert).await?;
    }
}

#[derive(serde::Deserialize)]
struct Report {
    sensor_event_id: Uuid,
    kind: String,
    occurred_at_unix: u64,
    detail: Value,
}

fn parse_events(body: &[u8]) -> Result<Vec<Event>, String> {
    let reports: Vec<Report> = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    if reports.len() > MAX_EVENTS {
        return Err(format!("more than {MAX_EVENTS} events"));
    }
    let check = |r: Report| {
        if !EVENT_KINDS.contains(&r.kind.as_str()) {
            return Err(format!("unknown kind {:?}", r.kind));
        }
        if !r.detail.is_object() || r.detail.to_string().len() > MAX_DETAIL {
            return Err(format!("detail must be an object of at most {MAX_DETAIL} bytes"));
        }
        // Up to the year 2100; far beyond that PostgreSQL has no timestamps.
        if r.occurred_at_unix > 4_102_444_800 {
            return Err("occurred_at_unix is out of range".into());
        }
        Ok(Event {
            id: r.sensor_event_id,
            kind: r.kind,
            detail: r.detail,
            occurred_at: r.occurred_at_unix as f64,
        })
    };
    reports.into_iter().map(check).collect()
}

async fn read_body(body: Incoming) -> Result<Bytes, Refusal> {
    let read = tokio::time::timeout(Duration::from_secs(10), Limited::new(body, MAX_BODY).collect()).await;
    Ok(read
        .map_err(|_| bad("body too slow"))?
        .map_err(|e| bad(&e.to_string()))?
        .to_bytes())
}

/// Passes a request for a certificate to the signer, which decides, and waits for the answer.
/// Without a peer it must name a token, with one its certificate.
async fn certificate(app: &App, peer: Option<Peer>, body: Incoming) -> Result<Option<Bytes>, Refusal> {
    let body = read_body(body).await?;
    let request: enroll::Request = serde_json::from_slice(&body).map_err(|e| bad(&e.to_string()))?;
    let token = match (&request.proof, peer) {
        (Proof::Token { id, .. }, None) => Some(unhex(id).ok_or_else(|| bad("bad token ID"))?),
        (Proof::Certificate { .. }, Some(p)) => {
            if app.db.group(p.sensor, &p.cert).await?.is_none() {
                return Err(unknown_sensor(p));
            }
            None
        }
        _ => return Err(bad("wrong kind of proof for this endpoint")),
    };
    let body = serde_json::to_value(&request).map_err(|e| bad(&e.to_string()))?;
    let id = app
        .db
        .request_certificate(peer.map(|p| p.sensor), token, &body)
        .await?;
    let id = id.ok_or_else(|| match peer {
        Some(_) => Refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests this hour".into(),
        ),
        None => Refusal(
            StatusCode::FORBIDDEN,
            "the token is unknown, expired or used too often".into(),
        ),
    })?;
    let end = Instant::now() + ISSUE_TIME;
    while Instant::now() < end {
        match app.db.certificate(id).await? {
            Some(Ok(pem)) => return Ok(Some(pem.into())),
            Some(Err(why)) => return Err(Refusal(StatusCode::FORBIDDEN, why)),
            None => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    log("error", "signer_silent", "a certificate request was not answered");
    Err(Refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "the signer does not answer".into(),
    ))
}

async fn events(app: &App, peer: Peer, body: Incoming) -> Result<Option<Bytes>, Refusal> {
    let body = read_body(body).await?;
    let events = parse_events(&body).map_err(|e| bad(&e))?;
    if app.db.group(peer.sensor, &peer.cert).await?.is_none() {
        return Err(unknown_sensor(peer));
    }
    if !within_quota(&mut lock(&app.quota), peer.sensor, events.len(), EVENTS_PER_HOUR) {
        log("warn", "too_many_events", &peer.sensor.to_string());
        return Err(Refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "too many events this hour".into(),
        ));
    }
    app.db.add_events(peer.sensor, events).await?;
    Ok(None)
}

async fn telemetry(app: &App, peer: Peer, body: Incoming) -> Result<Option<Bytes>, Refusal> {
    let body = read_body(body).await?;
    let flows = flows::parse(&body).map_err(|e| bad(&e))?;
    if app.db.group(peer.sensor, &peer.cert).await?.is_none() {
        return Err(unknown_sensor(peer));
    }
    if !within_quota(
        &mut lock(&app.flow_quota),
        peer.sensor,
        flows.len(),
        FLOWS_PER_HOUR,
    ) {
        log("warn", "too_many_flows", &peer.sensor.to_string());
        return Err(Refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "too many flows this hour".into(),
        ));
    }
    let flows = serde_json::to_value(&flows).map_err(|e| bad(&e.to_string()))?;
    app.db.add_flows(peer.sensor, &flows).await?;
    Ok(None)
}

/// Wazuh has no certificate, but a token. GET only checks it.
async fn wazuh_alert(
    app: &App,
    headers: &HeaderMap,
    body: Option<Incoming>,
) -> Result<Option<Bytes>, Refusal> {
    let refused = || Refusal(StatusCode::UNAUTHORIZED, "a valid token is needed".into());
    let token = headers.get(AUTHORIZATION).and_then(|h| h.to_str().ok());
    let token = token.and_then(|t| unhex::<32>(t.strip_prefix("Bearer ")?));
    let token = sha256(&token.ok_or_else(refused)?);
    let sender = app.db.wazuh_sender(&token).await?.ok_or_else(refused)?;
    let Some(body) = body else {
        return Ok(None);
    };
    let body = read_body(body).await?;
    let alert = wazuh::parse(&body, app.wazuh_level).map_err(|e| {
        log("warn", "wazuh_alert_refused", &e);
        bad(&e)
    })?;
    let Some(alert) = alert else {
        return Ok(None);
    };
    if !within_quota(&mut lock(&app.alert_quota), sender, 1, ALERTS_PER_HOUR) {
        log("warn", "too_many_alerts", &sender.to_string());
        return Err(Refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "too many alerts this hour".into(),
        ));
    }
    let alert = serde_json::to_value(&alert).map_err(|e| bad(&e.to_string()))?;
    let stored = app.db.add_alert(&token, &alert).await?;
    stored.map(|_| None).ok_or_else(refused)
}

fn within_quota((start, used): &mut Quota, sensor: Uuid, n: usize, limit: usize) -> bool {
    if start.elapsed() >= Duration::from_secs(3600) {
        *start = Instant::now();
        used.clear();
    }
    let used = used.entry(sensor).or_default();
    *used += n;
    *used <= limit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polls() {
        let hash = "ab".repeat(32);
        let p = Poll::parse(&format!(
            "acl_after=3&model_after=0&wait=999&refused={hash},{hash}&new=1"
        ))
        .unwrap();
        assert_eq!(
            p,
            Poll {
                after: [3, 0],
                wait: Duration::from_secs(50),
                refused: vec![[0xab; 32]; 2]
            }
        );
        for bad in [
            "",
            "acl_after=1",
            "acl_after=-1&model_after=0",
            "acl_after=1&model_after=99999999999999999999",
        ] {
            assert!(Poll::parse(bad).is_err(), "{bad}");
        }
        for bad in [
            "wait=x",
            "refused=",
            "refused=abc",
            &format!("refused={}", vec![hash; 9].join(",")),
        ] {
            assert!(
                Poll::parse(&format!("acl_after=1&model_after=1&{bad}")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn event_limits() {
        let event = |kind: &str, detail: &str, at: u64| {
            let id = Uuid::from_u128(1);
            parse_events(format!(r#"[{{"sensor_event_id":"{id}","kind":"{kind}","occurred_at_unix":{at},"detail":{detail}}}]"#).as_bytes())
        };
        assert_eq!(event("bundle_applied", "{}", 1_800_000_000).unwrap().len(), 1);
        assert!(event("made_up", "{}", 0).is_err());
        assert!(event("bundle_applied", "[]", 0).is_err());
        assert!(event("bundle_applied", &format!(r#"{{"a":"{}"}}"#, "x".repeat(5000)), 0).is_err());
        assert!(event("bundle_applied", "{}", u64::MAX).is_err());
    }

    #[test]
    fn quota_is_per_sensor() {
        let mut q = (Instant::now(), HashMap::new());
        assert!(within_quota(&mut q, Uuid::from_u128(1), 9, 9));
        assert!(!within_quota(&mut q, Uuid::from_u128(1), 1, 9));
        assert!(within_quota(&mut q, Uuid::from_u128(2), 1, 9));
    }
}
