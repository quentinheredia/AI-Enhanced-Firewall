//! dpi-worker: connects what Suricata finds with the flows that sensors report.
//!
//! It reads Suricata's log files and calls a few database functions. It has no network and
//! cannot change rules, models, sensors or the triage by people.
#![forbid(unsafe_code)]

mod eve;
mod files;
mod level;

use control_api::{config, connect, describe, log, Options, Res};
use eve::{Alert, Eve, Flow};
use files::{Files, Place};
use level::Health;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tokio::signal::unix::{signal, SignalKind};
use tokio_postgres::Client;
use uuid::Uuid;

const USAGE: &str = "usage:
  dpi-worker run --sensor NAME [--eve DIR] [--malicious-severity N] [--flow-wait SECONDS]
                 [--down-after SECONDS]

NAME is the sensor whose traffic Suricata sees. Rules up to severity N (default 1) count as
proof of a threat; others only add information to flows that are already suspicious.
DATABASE_URL says where PostgreSQL is; DATABASE_PASSWORD_FILE may hold the password. Role: ngfw_dpi.";

const RETRY: Duration = Duration::from_secs(5);
const PAUSE: Duration = Duration::from_millis(500);
const REPORT_EVERY: Duration = Duration::from_secs(10);
/// Alerts whose flow no sensor has reported yet.
const MAX_WAITING: usize = 2000;
const MAX_SEEN: usize = 100_000;

struct Settings {
    sensor: String,
    files: Files,
    malicious_severity: u8,
    /// Sensors report every 5 s, so an alert can be faster than its flow.
    flow_wait: Duration,
}

impl Settings {
    fn parse(o: &Options) -> Res<(Self, Duration)> {
        let number = |name: &str, default: &str| -> Res<u64> {
            o.get_or(name, default)
                .parse()
                .map_err(|_| format!("--{name} needs a whole number").into())
        };
        let settings = Self {
            sensor: o.get("sensor")?.into(),
            files: Files {
                dir: o.get_or("eve", "/var/log/suricata").into(),
            },
            malicious_severity: number("malicious-severity", "1")?.min(255) as u8,
            flow_wait: Duration::from_secs(number("flow-wait", "20")?),
        };
        Ok((settings, Duration::from_secs(number("down-after", "120")?)))
    }
}

struct Waiting {
    alert: Box<Alert>,
    since: Instant,
    /// Where to begin again after a restart, so that it is not lost.
    before: Place,
}

/// One database connection. After an error everything starts again from the stored place;
/// storing something twice changes nothing.
struct Session<'a> {
    settings: &'a Settings,
    client: &'a Client,
    sensor: Uuid,
    waiting: Vec<Waiting>,
    /// (flow, gid, sid): a rule can match every packet of a flow.
    seen: HashSet<(Uuid, String)>,
}

impl<'a> Session<'a> {
    async fn start(settings: &'a Settings, client: &'a Client) -> Res<Option<(Self, Place)>> {
        let query = "SELECT sensor_id FROM sensors WHERE name = $1";
        let Some(row) = client.query_opt(query, &[&settings.sensor]).await? else {
            return Ok(None);
        };
        let sensor: Uuid = row.get(0);
        client
            .execute(
                "INSERT INTO dpi_workers (sensor_id) VALUES ($1) ON CONFLICT DO NOTHING",
                &[&sensor],
            )
            .await?;
        let query = "SELECT file, position FROM dpi_workers WHERE sensor_id = $1";
        let row = client.query_one(query, &[&sensor]).await?;
        let place = Place {
            file: row.get(0),
            position: row.get::<_, i64>(1) as u64,
        };
        let session = Self {
            settings,
            client,
            sensor,
            waiting: Vec::new(),
            seen: HashSet::new(),
        };
        Ok(Some((session, place)))
    }

    async fn run(&mut self, mut place: Place, health: &mut Health) -> Res<()> {
        let mut stored = place.clone();
        let mut reported = Instant::now();
        loop {
            let (lines, next) = self.settings.files.read(&place)?;
            let idle = lines.is_empty() && next == place;
            let mut ends = Vec::new();
            for (line, after) in lines {
                match eve::parse(&line) {
                    Ok(Eve::Alert(alert)) => self.alert(alert, place.clone()).await?,
                    Ok(Eve::End(flow, clean)) => ends.push(end(&flow, clean && health.has_rules())),
                    Ok(Eve::Stats(s)) => health.heard(s, Instant::now()),
                    Ok(Eve::Other) => {}
                    Err(e) => log(
                        "warn",
                        "line_skipped",
                        &format!("{} before {}: {e}", after.file, after.position),
                    ),
                }
                place = after;
            }
            place = next;
            self.retry().await?;
            if !ends.is_empty() {
                let done = self
                    .client
                    .execute("SELECT finish_dpi($1, $2)", &[&self.sensor, &Value::from(ends)])
                    .await;
                skip_bad_data(done.map(|_| ()))?;
            }

            let safe = self.waiting.iter().map(|w| &w.before).min().unwrap_or(&place);
            if *safe != stored {
                stored = safe.clone();
                self.client
                    .execute(
                        "UPDATE dpi_workers SET file = $2, position = $3 WHERE sensor_id = $1",
                        &[&self.sensor, &stored.file, &(stored.position as i64)],
                    )
                    .await?;
            }
            if idle {
                // Only now: while there is a backlog, old records say nothing about the present.
                if reported.elapsed() >= REPORT_EVERY.min(self.settings.flow_wait) {
                    reported = Instant::now();
                    let (level, reason) = health.level(reported);
                    self.client
                        .execute("SELECT report_dpi($1, $2, $3)", &[&self.sensor, &level, &reason])
                        .await?;
                    self.settings.files.tidy(&stored)?;
                }
                tokio::time::sleep(PAUSE).await;
            }
        }
    }

    async fn alert(&mut self, alert: Box<Alert>, before: Place) -> Res<()> {
        if self.seen.len() >= MAX_SEEN {
            self.seen.clear();
        }
        let rule = format!("{}:{}", alert.finding["gid"], alert.finding["sid"]);
        if !self.seen.insert((alert.uid, rule)) {
            return Ok(());
        }
        let full = self.waiting.len() >= MAX_WAITING;
        if !self.record(&alert, full).await? {
            self.waiting.push(Waiting {
                alert,
                since: Instant::now(),
                before,
            });
        }
        Ok(())
    }

    async fn retry(&mut self) -> Res<()> {
        for w in std::mem::take(&mut self.waiting) {
            if !self
                .record(&w.alert, w.since.elapsed() >= self.settings.flow_wait)
                .await?
            {
                self.waiting.push(w);
            }
        }
        Ok(())
    }

    /// False if the flow is not known yet.
    async fn record(&self, a: &Alert, last_try: bool) -> Res<bool> {
        let f = &a.flow;
        let malicious = a.severity <= self.settings.malicious_severity;
        let result = self
            .client
            .query_one(
                "SELECT record_dpi_finding($1, $2, $3, $4, $5, $6, $7::text::timestamptz, $8::text::timestamptz,
                                           $9, $10, $11, $12, $13, $14, $15)",
                &[
                    &self.sensor,
                    &f.protocol,
                    &f.src.0,
                    &i32::from(f.src.1),
                    &f.dst.0,
                    &i32::from(f.dst.1),
                    &f.started,
                    &f.at,
                    &a.uid,
                    &a.community_id,
                    &a.sni,
                    &a.ja4,
                    &a.finding,
                    &malicious,
                    &last_try,
                ],
            )
            .await;
        let Some(row) = skip_bad_data(result.map(Some))? else {
            return Ok(true);
        };
        let what: String = row.get(0);
        if what == "recorded" && malicious {
            let flow = format!("{} -> {}", f.src.0, f.dst.0);
            log("info", "threat", &format!("{}: {flow}", a.finding["signature"]));
        }
        Ok(what != "unknown")
    }
}

/// A record that the database cannot store must not stop all that follow.
fn skip_bad_data<T: Default>(result: Result<T, tokio_postgres::Error>) -> Res<T> {
    match result {
        Err(e)
            if e.code()
                .is_some_and(|c| c.code().starts_with("22") || c.code().starts_with("23")) =>
        {
            log("error", "record_skipped", &describe(&e));
            Ok(T::default())
        }
        other => Ok(other?),
    }
}

fn end(f: &Flow, clean: bool) -> Value {
    json!({
        "protocol": f.protocol, "src_ip": f.src.0, "src_port": f.src.1, "dst_ip": f.dst.0,
        "dst_port": f.dst.1, "started": f.started, "at": f.at, "clean": clean,
    })
}

async fn run(o: &Options) -> Res<()> {
    let (settings, down_after) = Settings::parse(o)?;
    let config = config()?;
    let mut health = Health::new(down_after, Instant::now());
    let mut announced = false;
    let forever = async {
        loop {
            let session = async {
                let client = connect(&config).await?;
                match Session::start(&settings, &client).await? {
                    Some((mut session, place)) => {
                        log(
                            "info",
                            "running",
                            &format!("from {} at {}", place.file, place.position),
                        );
                        session.run(place, &mut health).await
                    }
                    None => {
                        if !std::mem::replace(&mut announced, true) {
                            log(
                                "warn",
                                "waiting",
                                &format!("no sensor named {:?} has enrolled yet", settings.sensor),
                            );
                        }
                        Ok(())
                    }
                }
            };
            if let Err(e) = session.await {
                log("error", "interrupted", &describe(&*e));
            }
            tokio::time::sleep(RETRY).await;
        }
    };
    let (mut terminate, mut interrupt) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    tokio::select! {
        () = forever => {}
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let known = ["sensor", "eve", "malicious-severity", "flow-wait", "down-after"];
    let result = match Options::parse(args, &known) {
        Ok(o) if command == "run" => run(&o).await,
        Ok(_) => Err(USAGE.into()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        eprintln!("dpi-worker: {}", describe(&*e));
        std::process::exit(1);
    }
}
