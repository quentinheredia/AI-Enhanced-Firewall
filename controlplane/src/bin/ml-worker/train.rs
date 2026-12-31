//! Training on request: split by day, fit, test, pack, register. A person decides the rest.

use crate::boost::{self, Row};
use crate::quality::{feature_vector, unpack, with_thresholds, Flow, Model, Quality};
use control_api::{check_private, Options, Res};
use ed25519_dalek::{Signer, SigningKey};
use fw_bundle::keys::KeyRing;
use fw_bundle::{hex, model, sha256, tar, unhex};
use fw_model::tree::{Limits, TreeModel};
use fw_model::{DecisionModel, Feature, Thresholds, SCORE_ONE};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_postgres::Transaction;
use uuid::Uuid;

/// What each side of the split needs.
const MIN_HARMLESS: usize = 1000;
const MIN_TRAIN_MALICIOUS: usize = 50;
const MIN_TEST_MALICIOUS: usize = 20;
/// With fewer in the test, no model can prove that it may block; see `quality::MAX_BLOCKED`.
const PROOF: usize = 30_000;
const DAY: i64 = 86_400;
/// Bounds memory. Labelled flows come first.
const MAX_FLOWS: i64 = 400_000;
const DEVICES: [&str; 4] = ["edge-mips", "edge-arm", "host-x86_64", "host-arm64"];

/// Where models are, and the key that says "ml-worker built and tested this". It allows
/// nothing: a release needs a person's approval and the signer.
pub struct Workshop {
    pub models: PathBuf,
    key: SigningKey,
    key_id: String,
}

impl Workshop {
    /// None if the options for training are not given.
    pub fn open(o: &Options) -> Res<Option<Self>> {
        let Some(file) = o.find("key") else {
            return Ok(None);
        };
        check_private(file)?;
        let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
        let seed = unhex(text.trim()).ok_or_else(|| format!("{file}: want 64 hex digits"))?;
        let models = PathBuf::from(o.get("models")?);
        if !models.is_dir() {
            return Err(format!("--models: {} is not a directory", models.display()).into());
        }
        Ok(Some(Self {
            models,
            key: SigningKey::from_bytes(&seed),
            key_id: o.get("key-id")?.to_owned(),
        }))
    }
}

pub struct Active {
    pub id: Uuid,
    pub model: Model,
}

/// The active model of a group with the thresholds in force.
pub async fn active(t: &Transaction<'_>, shop: &Workshop, group: &str) -> Res<Option<Active>> {
    let row = t
        .query_opt(
            "SELECT m.model_version_id, m.version, m.artifact_path, m.artifact_sha256, m.manifest, p.escalate_q16, p.drop_q16
             FROM model_versions m LEFT JOIN LATERAL (
               SELECT * FROM decision_policies d WHERE d.sensor_group = m.sensor_group
               ORDER BY policy_id DESC LIMIT 1) p ON p.model_version_id = m.model_version_id
             WHERE m.sensor_group = $1 AND m.status = 'active'",
            &[&group],
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    let version: String = row.get(1);
    let model = load(shop, row.get(2), row.get(3))
        .map_err(|e| format!("cannot compare with the active model {version}: {e}"))?;
    let default = |name: &str| {
        let manifest: Option<Value> = row.get(4);
        let v = manifest.map_or(Value::Null, |m| m["thresholds"]["default"][name].clone());
        v.as_f64().map(|s| (s * f64::from(SCORE_ONE)).round() as u32)
    };
    let set = |i| row.get::<_, Option<i32>>(i).map(|v| v as u32);
    Ok(Some(Active {
        id: row.get(0),
        model: Model {
            tree: model,
            escalate: set(5)
                .or_else(|| default("escalate"))
                .ok_or("the active model has no thresholds")?,
            drop: set(6)
                .or_else(|| default("drop"))
                .unwrap_or(Thresholds::NEVER_DROP),
        },
    }))
}

/// The tree in a `.fwmodel` of the model directory.
pub fn load(shop: &Workshop, name: &str, hash: &[u8]) -> Res<TreeModel> {
    let archive = std::fs::read(shop.models.join(name)).map_err(|e| format!("{name}: {e}"))?;
    let files = tar::read(
        &archive,
        &[
            ("manifest.json", 65_536),
            ("manifest.sig", 64),
            ("model.fwt", 4 << 20),
            ("selftest.bin", 1 << 20),
        ],
    )?;
    if sha256(files[2])[..] != *hash {
        return Err(format!("{name} is not the file that was registered").into());
    }
    Ok(TreeModel::parse(files[2], Limits::STANDARD)?)
}

/// Labelled flows since a time, and the unlabelled ones that count as harmless.
pub async fn flows(t: &Transaction<'_>, group: &str, since: i64) -> Res<Vec<Flow>> {
    let rows = t
        .query(
            "SELECT extract(epoch FROM t.flow_started_at)::bigint, t.features, COALESCE(l.is_malicious, false),
                    CASE WHEN l.is_malicious IS NULL THEN t.weight ELSE 1 END
             FROM training_flows t LEFT JOIN effective_labels l USING (flow_started_at, flow_uid)
             WHERE t.sensor_group = $1 AND t.flow_started_at >= to_timestamp($2::bigint)
               AND (l.is_malicious IS NOT NULL OR t.silent)
             ORDER BY l.is_malicious IS NULL, hashtext(t.flow_uid::text), t.flow_uid LIMIT $3",
            &[&group, &since, &MAX_FLOWS],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| Flow {
            started: r.get(0),
            vectors: unpack(r.get(1)),
            malicious: r.get(2),
            weight: r.get::<_, f32>(3).into(),
        })
        .collect())
}

/// The first second of the test days. Flows of one day resemble each other too much to be on
/// both sides. The test gets the latest days, with a quarter of the malicious flows or more,
/// and more days if that allows the model to block and leaves half of these flows to train on.
fn split(flows: &[Flow]) -> Res<i64> {
    let mut days = BTreeMap::<i64, [usize; 2]>::new();
    for f in flows {
        days.entry(f.started.div_euclid(DAY)).or_default()[usize::from(f.malicious)] += 1;
    }
    let sum =
        |days: &mut dyn Iterator<Item = &[usize; 2]>| days.fold([0, 0], |a, d| [a[0] + d[0], a[1] + d[1]]);
    let all = sum(&mut days.values());
    let mut shortest = None;
    for day in days.keys().rev() {
        let test = sum(&mut days.range(day..).map(|(_, d)| d));
        let train = [all[0] - test[0], all[1] - test[1]];
        if test[0] >= MIN_HARMLESS
            && test[1] >= MIN_TEST_MALICIOUS
            && 4 * test[1] >= all[1]
            && train[0] >= MIN_HARMLESS
            && train[1] >= MIN_TRAIN_MALICIOUS
        {
            if test[0] >= PROOF && (shortest.is_none() || 2 * train[1] >= all[1]) {
                return Ok(day * DAY);
            }
            shortest.get_or_insert(day * DAY);
        }
    }
    if let Some(day) = shortest {
        return Ok(day);
    }
    Err(format!(
        "not enough data: {} harmless and {} malicious flows on {} days. The latest days must have {MIN_HARMLESS} harmless \
         and {MIN_TEST_MALICIOUS} malicious ones for the test, and the days before {MIN_HARMLESS} and {MIN_TRAIN_MALICIOUS}",
        all[0], all[1], days.len()
    )
    .into())
}

struct Trained {
    artifact: Vec<u8>,
    model: Model,
    /// Days from, split, to.
    span: [i64; 3],
    rows: usize,
    golden: Vec<Flow>,
}

fn train(mut flows: Vec<Flow>) -> Res<Trained> {
    flows.sort_by_key(|f| f.started);
    let cut = split(&flows)?;
    let golden = flows.split_off(flows.partition_point(|f| f.started < cut));
    let rows: Vec<Row> = (flows.iter())
        .flat_map(|f| {
            f.vectors.iter().map(|x| Row {
                x,
                malicious: f.malicious,
                weight: f.weight / f.vectors.len() as f64,
            })
        })
        .collect();
    let artifact = boost::fit(&rows)?;
    let model = with_thresholds(TreeModel::parse(&artifact, Limits::EDGE)?, &golden);
    Ok(Trained {
        artifact,
        model,
        span: [flows[0].started, cut, golden[golden.len() - 1].started + 1],
        rows: flows.len(),
        golden,
    })
}

/// Packs the model like any other author would, and checks it like a sensor will.
fn pack(
    shop: &Workshop,
    trained: &Trained,
    version: &str,
    data: &str,
    report: &Value,
) -> Res<(Vec<u8>, Value)> {
    let Trained {
        artifact,
        model,
        golden,
        ..
    } = trained;
    let step = (golden.len() / 255).max(1);
    let mut cases: Vec<_> = (golden.iter().step_by(step).take(255))
        .map(|f| feature_vector(&f.vectors[0]))
        .collect();
    cases.push(fw_model::FeatureVector::default());
    let count = cases.len();
    let cases = model::encode_cases(&model.tree, &cases);
    let used: Vec<Feature> = (Feature::ALL.into_iter())
        .filter(|f| model.tree.features_used() & f.bit() != 0)
        .collect();
    let reasons: BTreeMap<String, &str> =
        (used.iter().map(|f| ((*f as u16 + 1).to_string(), f.name()))).collect();
    let score = |q16: u32| f64::from(q16.min(SCORE_ONE)) / f64::from(SCORE_ONE);
    let blocks = model.drop <= SCORE_ONE;
    let manifest = json!({
        "manifest_version": 1,
        "model": { "id": "trained", "version": version, "description": "Trained by ml-worker on this network's own flows" },
        "backend": { "type": "tree", "format_version": 1, "device_classes": DEVICES },
        "features": { "schema": 1, "used": used.iter().map(|f| f.name()).collect::<Vec<_>>() },
        "preprocessing": { "location": "none", "input": "q_i32", "missing": "bitmask" },
        "output": { "kind": "score", "calibrated": false, "reason_codes": reasons },
        "thresholds": {
            "default": { "escalate": score(model.escalate), "drop": if blocks { json!(score(model.drop)) } else { json!("never") } },
            "bounds": { "escalate_min": score(model.escalate), "drop_min": score(model.drop) },
        },
        "budgets": { "p99_latency_us": 200, "memory_bytes": 1 << 20 },
        "artifact": { "file": "model.fwt", "bytes": artifact.len(), "sha256": hex(&sha256(artifact)) },
        "self_test": { "file": "selftest.bin", "cases": count, "sha256": hex(&sha256(&cases)), "tolerance_q16": 0 },
        "provenance": {
            "created_at": time::OffsetDateTime::now_utc().replace_nanosecond(0)?.format(&time::format_description::well_known::Rfc3339)?,
            "training_data_id": data, "golden_dataset_id": data, "source_framework": "ml-worker",
            "verifier_version": env!("CARGO_PKG_VERSION"), "report_sha256": hex(&sha256(&serde_json::to_vec(report)?)),
        },
        "publisher_key_id": shop.key_id,
    });
    let json = serde_json::to_vec(&manifest)?;
    let signature = shop.key.sign(&[model::DOMAIN, &json].concat()).to_bytes();
    let archive = tar::write(&[
        ("manifest.json", &json),
        ("manifest.sig", &signature),
        ("model.fwt", artifact),
        ("selftest.bin", &cases),
    ]);
    let mut own = KeyRing::default();
    own.add(&shop.key_id, shop.key.verifying_key().as_bytes())?;
    for class in DEVICES {
        let device = model::Device {
            class,
            limits: Limits::EDGE,
            memory_cap: 16 << 20,
            features: u64::MAX,
        };
        model::load(&archive, &own, &device)?;
    }
    Ok((archive, manifest))
}

/// Does one request and says how it ended. Nothing is registered unless this succeeds.
pub async fn run(t: &Transaction<'_>, shop: &Arc<Workshop>, run: Uuid, group: &str) -> Res<(Uuid, String)> {
    let active = active(t, shop, group).await?;
    let data = flows(t, group, 0).await?;
    // Minutes of computing must not keep the program from being stopped.
    let trained = tokio::task::spawn_blocking(move || train(data)).await??;
    let quality = Quality::of(&trained.model, &trained.golden);
    let before = (active.as_ref()).map(|a| Quality::of(&a.model, &trained.golden));
    let faults = quality.faults(&trained.model, before.as_ref());
    let report = json!({ "candidate": quality.json(), "active": before.as_ref().map(Quality::json), "faults": faults });

    let version: String = t
        .query_one(
            "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY.MMDD.HH24MISS')",
            &[],
        )
        .await?
        .get(0);
    let data = format!("training_flows {group} {:?}", trained.span);
    let (archive, manifest) = pack(shop, &trained, &version, &data, &report)?;
    // Under another name first, so that nobody ever reads half a file.
    let name = format!("trained-{run}.fwmodel");
    let part = shop.models.join(format!("{name}.part"));
    let store =
        std::fs::write(&part, &archive).and_then(|()| std::fs::rename(&part, shop.models.join(&name)));
    store.map_err(|e| format!("{}: {e}", part.display()))?;

    // The first model of a group has nothing to be compared with.
    let first: bool = t
        .query_one(
            "SELECT NOT EXISTS (SELECT FROM model_versions WHERE sensor_group = $1 AND (activated_at IS NOT NULL OR approved_by IS NOT NULL))",
            &[&group],
        )
        .await?
        .get(0);
    if faults.is_empty() {
        // Candidates of an earlier training that nobody has approved. Also frees the place of
        // the first model.
        t.execute(
            "SELECT reject_model(model_version_id, 'replaced by ' || $2) FROM model_versions
             WHERE sensor_group = $1 AND status IN ('candidate', 'shadow') AND artifact_path LIKE 'trained-%'",
            &[&group, &version],
        )
        .await?;
    }
    let bootstrap = first && active.is_none() && faults.is_empty();
    let id: Uuid = t
        .query_one(
            "INSERT INTO model_versions (sensor_group, version, parent_version_id, artifact_path, artifact_bytes,
               artifact_sha256, feature_schema, threshold_low, threshold_high, training_data_from, training_data_to,
               training_rows, training_params, golden_dataset_id, golden_metrics, shadow_status, manifest, publisher_key_id)
             VALUES ($1, $2, $3, $4, $5, $6, 1, $7, $8, to_timestamp($9::bigint), to_timestamp($10::bigint), $11, $12, $13, $14,
               $15::text::shadow_status, $16, $17)
             RETURNING model_version_id",
            &[
                &group,
                &version,
                &active.as_ref().map(|a| a.id),
                &name,
                &i32::try_from(trained.artifact.len())?,
                &&sha256(&trained.artifact)[..],
                &(trained.model.escalate as i32),
                // The table wants them to differ; the manifest is what counts.
                &(trained.model.drop.max(trained.model.escalate + 1) as i32),
                &trained.span[0],
                &trained.span[1],
                &i64::try_from(trained.rows)?,
                &json!({ "trees": 64, "depth": 6 }),
                &data,
                &report,
                &if bootstrap { "bootstrap" } else { "not_started" },
                &manifest,
                &shop.key_id,
            ],
        )
        .await?
        .get(0);
    let said = if !faults.is_empty() {
        let why = faults.join("; ");
        t.execute("SELECT reject_model($1, $2)", &[&id, &why]).await?;
        format!("{version} failed its test: {why}")
    } else if bootstrap {
        format!("{version} passed its test and waits for approval")
    } else if active.is_some() {
        t.execute("SELECT start_shadow($1)", &[&id]).await?;
        format!("{version} passed its test and is now compared with the active model")
    } else {
        // A person has to say which model it should be compared with.
        format!("{version} passed its test, but the group has no active model to compare it with")
    };
    let limit = if faults.is_empty() && trained.model.drop > SCORE_ONE {
        format!(
            ". It can only suspect flows, not block them: {} harmless flows in the test cannot prove that blocking is safe",
            quality.harmless
        )
    } else {
        String::new()
    };
    Ok((id, said + &limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flows(days: &[(i64, usize, usize)]) -> Vec<Flow> {
        let flow = |day: i64, malicious| Flow {
            started: day * DAY + 5,
            vectors: vec![],
            malicious,
            weight: 1.0,
        };
        let of_day = |(day, harmless, malicious): &(i64, usize, usize)| {
            let mut v: Vec<Flow> = (0..*harmless).map(|_| flow(*day, false)).collect();
            v.extend((0..*malicious).map(|_| flow(*day, true)));
            v
        };
        days.iter().flat_map(of_day).collect()
    }

    #[test]
    fn whole_days_are_tested_and_the_latest() {
        let cut = |days: &[_]| split(&flows(days)).map_err(|e| e.to_string());
        assert_eq!(cut(&[(1, 2000, 60), (2, 2000, 60), (3, 2000, 60)]), Ok(3 * DAY));
        assert_eq!(
            cut(&[(1, 2000, 60), (2, 2000, 60), (3, 2000, 5)]),
            Ok(2 * DAY),
            "too few on the last day"
        );
        assert_eq!(cut(&[(1, 2000, 60), (2, 2000, 60), (3, 100, 60)]), Ok(2 * DAY));
        assert_eq!(
            cut(&[(1, 20_000, 60), (2, 20_000, 60), (3, 20_000, 60), (4, 20_000, 60)]),
            Ok(3 * DAY),
            "enough to prove that blocking is safe"
        );
        assert!(cut(&[(1, 9000, 900)]).unwrap_err().contains("on 1 days"));
        assert!(cut(&[]).is_err());
    }
}
