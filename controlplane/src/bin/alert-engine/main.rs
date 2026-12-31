//! alert-engine: evaluates agent/rules.yaml against read-only views and tells people.
//!
//! Its database role can read the views in schema `agent` and write its own state in schema
//! `alerting`, and nothing else. It cannot change rules, models or sensors.
#![forbid(unsafe_code)]

mod engine;
mod message;
mod rules;
mod send;
mod summary;

use control_api::{check_private, config, connect, describe, log, Options, Res};
use engine::Engine;
use rules::{Channel, Role, Rules};
use send::{Destinations, Outcome, Sender};
use std::sync::Arc;
use std::time::Duration;
use summary::Summaries;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;

const USAGE: &str = "usage:
  alert-engine run  --rules YAML --destinations YAML [--ca PEM] [--dashboard https://HOST]
                    [--summarizer SOCKET]
  alert-engine test --rules YAML --destinations YAML [--ca PEM]

--summarizer is the socket of the summarizer, which writes texts for alerts about flows. While it
does not exist, alerts are sent without them.
test sends one message to every configured destination and needs no database.
DATABASE_URL says where PostgreSQL is; DATABASE_PASSWORD_FILE may hold the password. Role: ngfw_alert.";

const RETRY: Duration = Duration::from_secs(5);
/// How soon a queued message is noticed.
const OUTBOX_PAUSE: Duration = Duration::from_secs(1);

fn load(o: &Options) -> Res<Engine> {
    let read = |name: &str| -> Res<(String, String)> {
        let file = o.get(name)?;
        Ok((
            file.into(),
            std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?,
        ))
    };
    let (file, text) = read("rules")?;
    let rules = Rules::parse(&text).map_err(|e| format!("{file}: {e}"))?;
    let (file, text) = read("destinations")?;
    check_private(&file)?;
    let destinations = Destinations::parse(&text).map_err(|e| format!("{file}: {e}"))?;
    for role in Role::ALL {
        if rules.usable(role, Channel::Slack, &destinations).is_none() {
            return Err(format!("{file}: no working channel for {}", role.name()).into());
        }
    }
    let dashboard = o.find("dashboard").map(|d| d.trim_end_matches('/').to_owned());
    if dashboard.as_ref().is_some_and(|d| !d.starts_with("https://")) {
        return Err("--dashboard needs an https URL".into());
    }
    let sender = Sender::new(destinations, o.get_or("ca", "/etc/ssl/certs/ca-certificates.crt"))?;
    let summaries = o.find("summarizer").map(|socket| Summaries {
        socket: socket.into(),
        hold: rules.summaries.hold,
        daily_limit: rules.summaries.daily_limit,
    });
    Ok(Engine {
        rules,
        sender,
        dashboard,
        summaries,
    })
}

async fn run(o: &Options) -> Res<()> {
    let engine = Arc::new(load(o)?);
    let config = config()?;
    // A mistake in the rules must show at the start, not when something happens.
    engine.check(&connect(&config).await?).await?;
    log("info", "running", &format!("{} rules", engine.rules.rules.len()));

    let (stop, stopping) = watch::channel(false);
    let evaluating = repeat("evaluation", stopping.clone(), config.clone(), {
        let engine = engine.clone();
        move |mut client| {
            let engine = engine.clone();
            async move {
                loop {
                    engine.evaluate(&mut client).await?;
                    tokio::time::sleep(engine.rules.evaluation_interval).await;
                }
            }
        }
    });
    // Apart from the evaluation, so that a slow mail server delays no alert.
    let delivering = repeat("delivery", stopping.clone(), config.clone(), {
        let engine = engine.clone();
        move |mut client| {
            let engine = engine.clone();
            async move {
                loop {
                    if !engine.deliver(&mut client).await? {
                        tokio::time::sleep(OUTBOX_PAUSE).await;
                    }
                }
            }
        }
    });
    // Apart from both, because the summarizer can take half a minute.
    let summarizing = repeat("summaries", stopping, config, move |mut client| {
        let engine = engine.clone();
        async move {
            loop {
                if !engine.summarize(&mut client).await? {
                    tokio::time::sleep(OUTBOX_PAUSE).await;
                }
            }
        }
    });
    let (mut terminate, mut interrupt) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    tokio::spawn(async move {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
        stop.send_replace(true);
    });
    tokio::join!(evaluating, delivering, summarizing);
    Ok(())
}

/// Runs `work` with a fresh connection whenever it fails, until it is time to stop. Stopping in
/// the middle is safe: transactions roll back, and a claimed message is sent after 60 s.
async fn repeat<W, F>(
    what: &str,
    mut stopping: watch::Receiver<bool>,
    config: tokio_postgres::Config,
    work: W,
) where
    W: Fn(tokio_postgres::Client) -> F,
    F: std::future::Future<Output = Res<()>>,
{
    let forever = async {
        loop {
            let ended = match connect(&config).await {
                Ok(client) => work(client).await,
                Err(e) => Err(e),
            };
            if let Err(e) = ended {
                log("error", &format!("{what}_interrupted"), &describe(&*e));
            }
            tokio::time::sleep(RETRY).await;
        }
    };
    tokio::select! {
        () = forever => {}
        _ = stopping.wait_for(|s| *s) => {}
    }
}

async fn test(o: &Options) -> Res<()> {
    let engine = load(o)?;
    let mut failed = false;
    for role in Role::ALL {
        for channel in Channel::ALL {
            let target = engine.rules.target(role, channel);
            let Some(target) = target.filter(|t| engine.sender.destinations().has(channel, t)) else {
                println!("{} by {}: not configured", role.name(), channel.name());
                continue;
            };
            let result = match engine.sender.send(channel, target, &engine::test_payload()).await {
                Outcome::Sent(_) => "sent".to_owned(),
                Outcome::Later(why, _) | Outcome::Never(why) => {
                    failed = true;
                    format!("FAILED: {why}")
                }
            };
            println!("{} by {}: {result}", role.name(), channel.name());
        }
    }
    if failed {
        return Err("not every destination works".into());
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let result = match Options::parse(args, &["rules", "destinations", "ca", "dashboard", "summarizer"]) {
        Ok(o) if command == "run" => run(&o).await,
        Ok(o) if command == "test" => test(&o).await,
        Ok(_) => Err(USAGE.into()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        eprintln!("alert-engine: {}", describe(&*e));
        std::process::exit(1);
    }
}
