//! ml-worker: measures how good the active model is, from labels that arrive late.
//!
//! For each hour it picks blocked flows for people to review, and 72 hours later computes the
//! metrics. When a person asks for it, it trains a new model from stored feature vectors, tests
//! it on later days, and compares it with the active one on live flows. It has no network, and
//! cannot approve or activate models.
#![forbid(unsafe_code)]

mod boost;
mod quality;
mod shadow;
mod train;

use control_api::{config, connect, describe, log, Options, Res};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::signal::unix::{signal, SignalKind};
use tokio_postgres::{Client, Config};
use uuid::Uuid;

const USAGE: &str = "usage:
  ml-worker run [--sample N] [--every SECONDS] [--key FILE --key-id ID --models DIR]
                [--shadow-days N] [--shadow-flows N] [--shadow-malicious N] [--shadow-disagreement SHARE]

Picks N blocked flows per hour and model for review (default 5), and looks for work every
60 seconds. DATABASE_URL says where PostgreSQL is; DATABASE_PASSWORD_FILE may hold the
password. Role: ngfw_ml.

--key signs trained models as their author, and --models is where they go; without them,
training is off. The --shadow options say what a candidate must have shown before it can be
approved: 7 days, 1000000 flows, 200 malicious ones, and at most 0.02 of all flows judged
differently from the active model.";

struct Settings {
    config: Config,
    sample: i32,
    shop: Option<Arc<train::Workshop>>,
    gate: shadow::Gate,
}

/// One failed hour must not stop the others, but a lost connection ends the round.
async fn round(s: &Settings) -> Res<()> {
    let mut client = connect(&s.config).await?;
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
                .query_one("SELECT sample_blocks($1, $2)", &[&hour, &s.sample])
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
                None => break,
            },
            // The same request would be next again.
            Err(e) => {
                failed("recompute", e)?;
                break;
            }
        }
    }
    for row in client.query("SELECT * FROM hours_to_harvest()", &[]).await? {
        let hour: SystemTime = row.get(0);
        match client.query_one("SELECT harvest_hour($1)", &[&hour]).await {
            Ok(n) if n.get::<_, i32>(0) > 0 => {
                let n: i32 = n.get(0);
                log("info", "harvested", &format!("{n} flows for training"));
            }
            Ok(_) => {}
            Err(e) => failed("harvest", e)?,
        }
    }
    if let Some(shop) = &s.shop {
        shadow::round(&mut client, shop, &s.gate).await?;
    }
    while let Some(row) = client
        .query_opt(
            "SELECT run_id, sensor_group, requested_by FROM training_runs WHERE finished_at IS NULL ORDER BY requested_at LIMIT 1",
            &[],
        )
        .await?
    {
        train_once(&mut client, s, row.get(0), row.get(1), row.get(2)).await?;
    }
    Ok(())
}

/// The model is registered together with the end of the request, or not at all. If the program
/// dies, the request is still there.
async fn train_once(client: &mut Client, s: &Settings, run: Uuid, group: &str, by: &str) -> Res<()> {
    const END: &str =
        "UPDATE training_runs SET finished_at = now(), result = $2, model_version_id = $3 WHERE run_id = $1";
    log("info", "training", &format!("group {group}, asked for by {by}"));
    let result = match &s.shop {
        None => Err("ml-worker was started without --key, so it cannot train".into()),
        Some(shop) => {
            let t = client.transaction().await?;
            match train::run(&t, shop, run, group).await {
                Ok((id, said)) => {
                    t.execute(END, &[&run, &said, &id]).await?;
                    t.commit().await?;
                    Ok(said)
                }
                Err(e) => Err(e),
            }
        }
    };
    match result {
        Ok(said) => log("info", "trained", &said),
        Err(e) if client.is_closed() => return Err(e),
        Err(e) => {
            let why = describe(&*e);
            log("error", "not_trained", &why);
            client.execute(END, &[&run, &why, &None::<Uuid>]).await?;
        }
    }
    Ok(())
}

async fn run(o: &Options) -> Res<()> {
    let number = |name: &str, default: &str, max: i32| -> Res<i32> {
        let n = o.get_or(name, default).parse().ok();
        n.filter(|n| (1..=max).contains(n))
            .ok_or_else(|| format!("--{name} must be 1 to {max}").into())
    };
    let sample = number("sample", "5", 1000)?;
    let every = Duration::from_secs(number("every", "60", 3600)? as u64);
    let settings = Settings {
        config: config()?,
        sample,
        shop: train::Workshop::open(o)?.map(Arc::new),
        gate: shadow::Gate::read(o)?,
    };
    let forever = async {
        log("info", "running", &format!("{sample} blocks per hour for review"));
        loop {
            if let Err(e) = round(&settings).await {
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
    let result = match Options::parse(
        args,
        &[
            "sample",
            "every",
            "key",
            "key-id",
            "models",
            "shadow-days",
            "shadow-flows",
            "shadow-malicious",
            "shadow-disagreement",
        ],
    ) {
        Ok(o) if command == "run" => run(&o).await,
        Ok(_) => Err(USAGE.into()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        eprintln!("ml-worker: {}", describe(&*e));
        std::process::exit(1);
    }
}
