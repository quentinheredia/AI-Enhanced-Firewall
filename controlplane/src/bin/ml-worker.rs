//! ml-worker: measures how good the active model is, from labels that arrive late.
//!
//! For each hour it picks blocked flows for people to review, and 72 hours later computes the
//! metrics. The work itself is done by a few database functions. It has no network, and
//! cannot approve, activate or change models. Training is not built.
#![forbid(unsafe_code)]

use control_api::{config, connect, describe, log, Options, Res};
use std::time::{Duration, SystemTime};
use tokio::signal::unix::{signal, SignalKind};
use tokio_postgres::Config;

const USAGE: &str = "usage:
  ml-worker run [--sample N] [--every SECONDS]

Picks N blocked flows per hour and model for review (default 5), and looks for work every
60 seconds. DATABASE_URL says where PostgreSQL is; DATABASE_PASSWORD_FILE may hold the
password. Role: ngfw_ml.";

/// One failed hour must not stop the others, but a lost connection ends the round.
async fn round(config: &Config, sample: i32) -> Res<()> {
    let client = connect(config).await?;
    // An hour can have a million flows.
    client.batch_execute("SET statement_timeout = '5min'").await?;
    let failed = |what: &str, e: tokio_postgres::Error| -> Res<()> {
        log("error", "failed", &format!("{what}: {}", describe(&e)));
        if client.is_closed() {
            return Err(e.into());
        }
        Ok(())
    };
    let query =
        "SELECT bucket, task, to_char(bucket AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI UTC') FROM due_hours()";
    for row in client.query(query, &[]).await? {
        let (hour, task, name): (SystemTime, String, String) = (row.get(0), row.get(1), row.get(2));
        let done = if task == "sample" {
            client
                .query_one("SELECT sample_blocks($1, $2)", &[&hour, &sample])
                .await
        } else {
            client.query_one("SELECT compute_metrics($1)", &[&hour]).await
        };
        match done.map(|r| r.get::<_, i32>(0)) {
            Ok(0) => {}
            Ok(n) if task == "sample" => log("info", "sampled", &format!("{name}: {n} blocks to review")),
            Ok(_) => log("info", "computed", &name),
            Err(e) => failed(&format!("{task} {name}"), e)?,
        }
    }
    loop {
        match client.query_one("SELECT recompute_metrics()", &[]).await {
            Ok(row) => match row.get::<_, Option<String>>(0) {
                Some(done) => log("info", "late_labels", &done),
                None => return Ok(()),
            },
            // The same request would be next again.
            Err(e) => return failed("recompute", e),
        }
    }
}

async fn run(o: &Options) -> Res<()> {
    let number = |name: &str, default: &str, max: i32| -> Res<i32> {
        let n = o.get_or(name, default).parse().ok();
        n.filter(|n| (1..=max).contains(n))
            .ok_or_else(|| format!("--{name} must be 1 to {max}").into())
    };
    let sample = number("sample", "5", 1000)?;
    let every = Duration::from_secs(number("every", "60", 3600)? as u64);
    let config = config()?;
    let forever = async {
        log("info", "running", &format!("{sample} blocks per hour for review"));
        loop {
            if let Err(e) = round(&config, sample).await {
                log("error", "interrupted", &describe(&*e));
            }
            tokio::time::sleep(every).await;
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
    let result = match Options::parse(args, &["sample", "every"]) {
        Ok(o) if command == "run" => run(&o).await,
        Ok(_) => Err(USAGE.into()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        eprintln!("ml-worker: {}", describe(&*e));
        std::process::exit(1);
    }
}
