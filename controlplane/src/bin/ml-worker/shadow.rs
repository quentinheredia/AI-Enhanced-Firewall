//! Compares a candidate with the active model on live flows, without any effect on them.

use crate::quality::{score, unpack, Model, Quality, MAX_BLOCKED};
use crate::train::{active, flows, load, Workshop};
use control_api::{log, Options, Res};
use fw_model::{Thresholds, Verdict, SCORE_ONE};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};
use tokio_postgres::{Client, Row};
use uuid::Uuid;

const PAGE: i32 = 20_000;
/// Enough for a p99.
const MAX_TIMES: usize = 100_000;

/// What a candidate must have shown. The defaults are those of docs/01-architecture.md.
pub struct Gate {
    days: f64,
    flows: i64,
    malicious: usize,
    disagreement: f64,
}

impl Gate {
    pub fn read(o: &Options) -> Res<Self> {
        let number = |name: &str, default: &str| -> Res<f64> {
            let n = o.get_or(name, default).parse().ok();
            n.filter(|n: &f64| n.is_finite() && *n >= 0.0)
                .ok_or_else(|| format!("--{name} must be a number").into())
        };
        Ok(Self {
            days: number("shadow-days", "7")?,
            flows: number("shadow-flows", "1000000")? as i64,
            malicious: number("shadow-malicious", "200")? as usize,
            disagreement: number("shadow-disagreement", "0.02")?,
        })
    }
}

#[derive(Default)]
struct Sheet {
    evaluated: i64,
    skipped: i64,
    confusion: [[i64; 3]; 3],
    histograms: [[i64; 20]; 2],
    difference: f64,
}

fn p99(times: &mut [Duration]) -> i32 {
    times.sort_unstable();
    let at = times.len().saturating_sub(1) * 99 / 100;
    times.get(at).map_or(0, |t| t.as_nanos().div_ceil(1000) as i32)
}

struct Candidate {
    id: Uuid,
    group: String,
    version: String,
    parent: Option<Uuid>,
    started: i64,
}

pub async fn round(client: &mut Client, shop: &Workshop, gate: &Gate) -> Res<()> {
    let rows = client
        .query(
            "SELECT model_version_id, sensor_group, version, parent_version_id, extract(epoch FROM shadow_started_at)::bigint
             FROM model_versions WHERE status = 'shadow' AND shadow_status = 'running' ORDER BY created_at",
            &[],
        )
        .await?;
    let candidate = |r: &Row| Candidate {
        id: r.get(0),
        group: r.get(1),
        version: r.get(2),
        parent: r.get(3),
        started: r.get(4),
    };
    for c in rows.iter().map(candidate) {
        if let Err(e) = compare(client, shop, gate, &c).await {
            if client.is_closed() {
                return Err(e);
            }
            log(
                "error",
                "failed",
                &format!("shadow {}: {}", c.version, control_api::describe(&*e)),
            );
        }
    }
    Ok(())
}

async fn compare(client: &mut Client, shop: &Workshop, gate: &Gate, c: &Candidate) -> Res<()> {
    let hours: Vec<SystemTime> = client
        .query(
            "SELECT b FROM generate_series(date_trunc('hour', to_timestamp($2::bigint) + interval '1 hour', 'UTC'),
                                           now() - interval '75 minutes', interval '1 hour') b
             WHERE NOT EXISTS (SELECT FROM shadow_hours h WHERE h.model_version_id = $1 AND h.bucket_start = b)
               AND to_regclass('ngfw.flow_decisions_' || to_char(b AT TIME ZONE 'UTC', 'YYYYMMDD')) IS NOT NULL
             ORDER BY b",
            &[&c.id, &c.started],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    for hour in hours {
        let t = client.transaction().await?;
        let Some(before) = active(&t, shop, &c.group)
            .await?
            .filter(|a| Some(a.id) == c.parent)
        else {
            let why = "the active model changed during the comparison; train again";
            t.execute("SELECT reject_model($1, $2)", &[&c.id, &why]).await?;
            t.commit().await?;
            log("warn", "rejected", &format!("{}: {why}", c.version));
            return Ok(());
        };
        let after = own(&t, shop, c.id).await?;
        let models = [&before.model, &after];
        let mut sheets = HashMap::<Uuid, Sheet>::new();
        let mut times = [Vec::new(), Vec::new()];
        let flows = t
            .prepare(
                "SELECT sensor_id, features FROM flow_decisions
                 WHERE flow_started_at >= $1 AND flow_started_at < $1 + interval '1 hour' AND sensor_group = $2",
            )
            .await?;
        let portal = t.bind(&flows, &[&hour, &c.group]).await?;
        loop {
            let page = t.query_portal(&portal, PAGE).await?;
            if page.is_empty() {
                break;
            }
            for row in &page {
                let sheet = sheets.entry(row.get(0)).or_default();
                let Some(stored) = row.get::<_, Option<&[u8]>>(1) else {
                    sheet.skipped += 1;
                    continue;
                };
                sheet.judge(models, stored, &mut times);
            }
        }
        let [old_p99, new_p99] = times.each_mut().map(|t| p99(t));
        for (sensor, s) in &sheets {
            let confusion = format!("{:?}", s.confusion).replace('[', "{").replace(']', "}");
            let [old, new] = s.histograms.map(|h| h.to_vec());
            t.execute(
                "INSERT INTO shadow_comparisons (sensor_id, window_start, active_model_id, candidate_model_id, evaluated, skipped,
                   confusion, active_score_hist, candidate_score_hist, mean_abs_score_diff, active_p99_us, candidate_p99_us)
                 VALUES ($1, $2, $3, $4, $5, $6, $7::text::bigint[], $8, $9, $10, $11, $12)",
                &[
                    sensor,
                    &hour,
                    &before.id,
                    &c.id,
                    &s.evaluated,
                    &s.skipped,
                    &confusion,
                    &old,
                    &new,
                    &((s.difference / s.evaluated.max(1) as f64) as f32),
                    &old_p99,
                    &new_p99,
                ],
            )
            .await?;
        }
        t.execute("INSERT INTO shadow_hours VALUES ($1, $2)", &[&c.id, &hour])
            .await?;
        if let Some(end) = judge(&t, gate, c, models).await? {
            t.commit().await?;
            log("info", "shadow_ended", &format!("{}: {end}", c.version));
            return Ok(());
        }
        t.commit().await?;
    }
    Ok(())
}

/// The candidate itself, with the thresholds of its manifest.
async fn own(t: &tokio_postgres::Transaction<'_>, shop: &Workshop, id: Uuid) -> Res<Model> {
    let row = t
        .query_one(
            "SELECT artifact_path, artifact_sha256, manifest->'thresholds'->'default' FROM model_versions WHERE model_version_id = $1",
            &[&id],
        )
        .await?;
    let default: Value = row.get(2);
    let q16 = |name: &str| {
        let v = default[name].as_f64();
        v.map(|v| (v * f64::from(SCORE_ONE)).round() as u32)
    };
    Ok(Model {
        tree: load(shop, row.get(0), row.get(1))?,
        escalate: q16("escalate").ok_or("the candidate has no thresholds")?,
        drop: q16("drop").unwrap_or(Thresholds::NEVER_DROP),
    })
}

impl Sheet {
    fn judge(&mut self, models: [&Model; 2], stored: &[u8], times: &mut [Vec<Duration>; 2]) {
        let vectors = unpack(stored);
        let mut scores = [0; 2];
        for (i, m) in models.into_iter().enumerate() {
            let begin = Instant::now();
            scores[i] = score(&m.tree, &vectors);
            if times[i].len() < MAX_TIMES {
                times[i].push(begin.elapsed() / vectors.len().max(1) as u32);
            }
            self.histograms[i][(scores[i] * 20 / SCORE_ONE).min(19) as usize] += 1;
        }
        let place = |i: usize| match models[i].verdict(scores[i]) {
            Verdict::Allow => 0,
            Verdict::Escalate => 1,
            Verdict::Drop => 2,
        };
        self.confusion[place(0)][place(1)] += 1;
        self.difference += f64::from(scores[0].abs_diff(scores[1])) / f64::from(SCORE_ONE);
        self.evaluated += 1;
    }
}

/// Records the progress. Says how the comparison ended, or None while it goes on.
async fn judge(
    t: &tokio_postgres::Transaction<'_>,
    gate: &Gate,
    c: &Candidate,
    [before, after]: [&Model; 2],
) -> Res<Option<String>> {
    let sums = t
        .query_opt(
            "SELECT evaluated::bigint, round(evaluated * disagreement_rate)::bigint, new_drops::bigint, lost_drops::bigint,
                    skipped::bigint, worst_candidate_p99_us, (extract(epoch FROM now() - to_timestamp($2::bigint)) / 86400)::float8
             FROM shadow_summary WHERE candidate_model_id = $1 AND evaluated > 0",
            &[&c.id, &c.started],
        )
        .await?;
    let Some(r) = sums else { return Ok(None) };
    let n = |i| r.get::<_, i64>(i);
    let (evaluated, different, days) = (n(0), n(1), r.get::<_, f64>(6));
    let mut waits = Vec::new();
    if days < gate.days {
        waits.push(format!("{days:.1} of {} days", gate.days));
    }
    if evaluated < gate.flows {
        waits.push(format!("{evaluated} of {} flows", gate.flows));
    }
    let mut metrics = json!({
        "days": days, "new_blocks": n(2), "lost_blocks": n(3), "skipped": n(4), "p99_us": r.get::<_, i32>(5),
        "required": { "days": gate.days, "flows": gate.flows, "malicious": gate.malicious, "disagreement": gate.disagreement },
    });
    let mut faults = Vec::new();
    // Reading the labelled flows takes long, so it waits for the rest.
    if waits.is_empty() {
        let labelled = flows(t, &c.group, c.started).await?;
        let [old, new] = [before, after].map(|m| Quality::of(m, &labelled));
        if new.malicious < gate.malicious {
            waits.push(format!("{} of {} malicious flows", new.malicious, gate.malicious));
        }
        if after.drop <= SCORE_ONE && new.blocked.rate <= MAX_BLOCKED && new.blocked.bound > MAX_BLOCKED {
            waits.push(format!(
                "{} harmless flows are too few to prove that blocking is safe",
                new.harmless
            ));
        }
        faults = new.faults(after, Some(&old));
        let rate = different as f64 / evaluated as f64;
        if rate > gate.disagreement {
            faults.push(format!(
                "differs from the active model on {:.2}% of the flows, above {:.2}%",
                rate * 100.0,
                gate.disagreement * 100.0
            ));
        }
        metrics["candidate"] = new.json();
        metrics["active"] = old.json();
    }
    metrics["waits_for"] = json!(waits);
    metrics["faults"] = json!(faults);
    t.execute(
        "UPDATE model_versions SET shadow_flows = $2, shadow_disagreements = $3, shadow_metrics = $4 WHERE model_version_id = $1",
        &[&c.id, &evaluated, &different, &metrics],
    )
    .await?;
    if !waits.is_empty() {
        return Ok(None);
    }
    if faults.is_empty() {
        t.execute(
            "UPDATE model_versions SET shadow_status = 'passed', shadow_ended_at = now() WHERE model_version_id = $1",
            &[&c.id],
        )
        .await?;
        return Ok(Some("passed, waits for approval".into()));
    }
    let why = faults.join("; ");
    t.execute("SELECT reject_model($1, $2)", &[&c.id, &why]).await?;
    Ok(Some(format!("rejected: {why}")))
}
