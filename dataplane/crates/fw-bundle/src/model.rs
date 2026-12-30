//! Payload of a `model` bundle: a `.fwmodel` archive signed by its publisher.

use crate::{hex, keys::KeyRing, sha256, tar, Error};
use fw_model::tree::{Limits, TreeModel};
use fw_model::{abi, DecisionModel, Feature, FeatureVector, Thresholds, N_FEATURES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub const DOMAIN: &[u8] = b"fwmodel-v1\0";
const CASE: usize = 8 + 4 * N_FEATURES + 8;

// Mirrors harness/manifest.schema.json.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub manifest_version: u32,
    pub model: Identity,
    pub backend: Backend,
    pub features: Features,
    pub preprocessing: Preprocessing,
    pub output: Output,
    pub thresholds: ThresholdSpec,
    pub budgets: Budgets,
    pub artifact: Artifact,
    pub self_test: SelfTest,
    pub provenance: serde_json::Value,
    pub publisher_key_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub id: String,
    pub version: String,
    pub description: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    #[serde(rename = "type")]
    pub kind: String,
    pub format_version: u32,
    pub device_classes: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Features {
    pub schema: u16,
    pub used: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preprocessing {
    pub location: String,
    pub input: String,
    pub missing: String,
    #[serde(default)]
    pub notes: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub kind: String,
    pub calibrated: bool,
    pub reason_codes: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdSpec {
    pub default: Defaults,
    pub bounds: Bounds,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    pub escalate: f64,
    pub drop: DropAt,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DropAt {
    Score(f64),
    Word(String),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bounds {
    pub escalate_min: f64,
    pub drop_min: f64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    pub p99_latency_us: u64,
    pub memory_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub file: String,
    pub bytes: usize,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfTest {
    pub file: String,
    pub cases: usize,
    pub sha256: String,
    pub tolerance_q16: u32,
}

/// What this device can run.
pub struct Device {
    pub class: &'static str,
    pub limits: Limits,
    pub memory_cap: u64,
    /// Features the extractor of this sensor version really produces.
    pub features: u64,
}

pub struct Prepared {
    pub name: String,
    pub sha256: [u8; 32],
    pub model: Arc<dyn DecisionModel>,
    pub default_escalate: u32,
    pub default_drop: u32,
    pub budget: Duration,
    /// Self-test inputs, reused for the warm-up.
    pub warmup: Vec<FeatureVector>,
}

pub fn load(archive: &[u8], publishers: &KeyRing, device: &Device) -> Result<Prepared, Error> {
    let files = tar::read(
        archive,
        &[
            ("manifest.json", 65_536),
            ("manifest.sig", 64),
            ("model.fwt", 4 << 20),
            ("selftest.bin", 1 << 20),
        ],
    )?;
    let (json, signature, artifact, cases) = (files[0], files[1], files[2], files[3]);
    let signer = publishers
        .verify(DOMAIN, json, signature)
        .map_err(|e| format!("publisher: {e}"))?;
    let m: Manifest = serde_json::from_slice(json).map_err(|e| format!("model manifest: {e}"))?;
    let need = |ok: bool, why: &str| if ok { Ok(()) } else { Err(why.to_owned()) };

    need(
        m.publisher_key_id == signer,
        "publisher_key_id is not the signing key",
    )?;
    need(m.manifest_version == 1, "unsupported manifest version")?;
    need(
        m.backend.kind == "tree" && m.backend.format_version == 1,
        "only tree format 1 is supported by this sensor",
    )?;
    need(
        m.artifact.file == "model.fwt",
        "artifact does not match the backend",
    )?;
    need(
        m.backend.device_classes.iter().any(|c| c == device.class),
        &format!(
            "built for {}; this is {}",
            m.backend.device_classes.join(", "),
            device.class
        ),
    )?;
    need(
        m.features.schema == abi::FEATURE_SCHEMA,
        "unsupported feature schema",
    )?;
    need(
        m.preprocessing.location == "none"
            && m.preprocessing.input == "q_i32"
            && m.preprocessing.missing == "bitmask",
        "tree models take raw integer features with the bitmask",
    )?;
    need(m.output.kind == "score", "tree models output a score")?;
    need(
        (1..=1000).contains(&m.budgets.p99_latency_us),
        "latency budget must be 1 to 1000 us",
    )?;
    need(
        m.budgets.memory_bytes <= device.memory_cap,
        &format!(
            "needs {} bytes; cap is {}",
            m.budgets.memory_bytes, device.memory_cap
        ),
    )?;
    let digest = sha256(artifact);
    need(
        m.artifact.bytes == artifact.len() && m.artifact.sha256 == hex(&digest),
        "artifact hash mismatch",
    )?;
    need(
        m.self_test.sha256 == hex(&sha256(cases)),
        "self-test hash mismatch",
    )?;

    let mut declared = 0;
    for name in &m.features.used {
        declared |= Feature::from_name(name)
            .ok_or_else(|| format!("unknown feature {name}"))?
            .bit();
    }
    let unavailable: Vec<_> = Feature::ALL
        .into_iter()
        .filter(|f| declared & !device.features & f.bit() != 0)
        .map(Feature::name)
        .collect();
    need(
        unavailable.is_empty(),
        &format!("this sensor does not extract {}", unavailable.join(", ")),
    )?;

    let tree = TreeModel::parse(artifact, device.limits)?;
    need(
        tree.features_used() == declared,
        "features.used differs from the artifact",
    )?;

    let default_escalate = q16(m.thresholds.default.escalate)?;
    let default_drop = match &m.thresholds.default.drop {
        DropAt::Score(s) => q16(*s)?,
        DropAt::Word(w) if w == "never" => Thresholds::NEVER_DROP,
        DropAt::Word(_) => return Err("drop must be a number or \"never\"".into()),
    };
    Thresholds::new(default_escalate, default_drop).ok_or("invalid default thresholds")?;

    // Same inputs, same outputs, on this CPU.
    need(m.self_test.tolerance_q16 == 0, "tree self-tests are exact")?;
    let mut warmup = Vec::new();
    for (i, (x, score, reason)) in decode_cases(cases, m.self_test.cases)?
        .into_iter()
        .enumerate()
    {
        let got = tree.eval(&x);
        need(
            (got.score_q16, got.reason_code) == (score, reason),
            &format!(
                "self-test case {i}: expected {score}, got {}",
                got.score_q16
            ),
        )?;
        warmup.push(x);
    }
    Ok(Prepared {
        name: format!("{} {}", m.model.id, m.model.version),
        sha256: digest,
        model: Arc::new(tree),
        default_escalate,
        default_drop,
        budget: Duration::from_micros(m.budgets.p99_latency_us),
        warmup,
    })
}

fn q16(score: f64) -> Result<u32, Error> {
    if score > 0.0 && score <= 1.0 {
        Ok((score * 65_536.0).round() as u32)
    } else {
        Err(format!("threshold {score} is not in (0, 1]"))
    }
}

type Case = (FeatureVector, u32, u16);

fn decode_cases(b: &[u8], count: usize) -> Result<Vec<Case>, Error> {
    if !(32..=1024).contains(&count) || b.len() != 8 + CASE * count || &b[..4] != b"FWST" {
        return Err("malformed selftest.bin".into());
    }
    Ok(b[8..]
        .as_chunks::<CASE>()
        .0
        .iter()
        .map(|c| {
            let word = |i: usize| u32::from_le_bytes([c[i], c[i + 1], c[i + 2], c[i + 3]]);
            let valid = u64::from(word(0)) | u64::from(word(4)) << 32;
            let q = std::array::from_fn(|i| word(8 + 4 * i) as i32);
            let end = 8 + 4 * N_FEATURES;
            (
                FeatureVector::from_raw(valid, &q),
                word(end),
                word(end + 4) as u16,
            )
        })
        .collect())
}

pub fn encode_cases(tree: &TreeModel, xs: &[FeatureVector]) -> Vec<u8> {
    let mut b = b"FWST".to_vec();
    b.extend((xs.len() as u32).to_le_bytes());
    for x in xs {
        let s = tree.eval(x);
        b.extend(x.valid().to_le_bytes());
        x.ints().iter().for_each(|v| b.extend(v.to_le_bytes()));
        b.extend(s.score_q16.to_le_bytes());
        b.extend(u32::from(s.reason_code).to_le_bytes());
    }
    b
}
