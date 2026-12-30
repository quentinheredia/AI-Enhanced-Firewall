//! Test tool: creates throw-away keys and signed bundles. Never use its keys in production.
//!
//!   fw-dev keygen DIR
//!   fw-dev policy DIR SEQUENCE POLICY.json OUT.bundle
//!   fw-dev model  DIR SEQUENCE DROP ESCALATE OUT.bundle
//!
//! `model` builds a small tree: flows that match DROP score 1.0, ESCALATE 0.5 and all others
//! 0.0. A match is a destination port, or FEATURE:value such as SNI_LEN:24.

use ed25519_dalek::{Signer, SigningKey};
use fw_bundle::{hex, model, release, sha256, tar, unhex};
use fw_model::tree::{write::*, Limits, TreeModel};
use fw_model::{Feature, FeatureVector};
use std::{env, fs, io::Read, path::Path};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> Res<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["keygen", dir] => keygen(Path::new(dir)),
        ["policy", dir, seq, file, out] => {
            let payload = fs::read(file)?;
            Ok(fs::write(
                out,
                bundle(dir, release::Kind::Acl, seq.parse()?, &payload)?,
            )?)
        }
        ["model", dir, seq, drop, escalate, out] => {
            let payload = fwmodel(dir, parse(drop)?, parse(escalate)?)?;
            println!(
                "{}",
                hex(&sha256(
                    tar::read(
                        &payload,
                        &[
                            ("manifest.json", 65_536),
                            ("manifest.sig", 64),
                            ("model.fwt", 1 << 20),
                            ("selftest.bin", 1 << 20)
                        ]
                    )?[2]
                ))
            );
            Ok(fs::write(
                out,
                bundle(dir, release::Kind::Model, seq.parse()?, &payload)?,
            )?)
        }
        _ => Err("usage: fw-dev keygen|policy|model ... (see source)".into()),
    }
}

fn keygen(dir: &Path) -> Res<()> {
    for role in ["release", "publisher"] {
        fs::create_dir_all(dir.join(role))?;
        let mut seed = [0; 32];
        fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        let key = SigningKey::from_bytes(&seed);
        fs::write(dir.join(format!("{role}.secret")), hex(&seed))?;
        fs::write(
            dir.join(role).join("test.pub"),
            hex(key.verifying_key().as_bytes()),
        )?;
    }
    Ok(())
}

fn sign(dir: &str, role: &str, domain: &[u8], message: &[u8]) -> Res<[u8; 64]> {
    let text = fs::read_to_string(Path::new(dir).join(format!("{role}.secret")))?;
    let seed = unhex::<32>(text.trim()).ok_or("bad secret key file")?;
    Ok(SigningKey::from_bytes(&seed)
        .sign(&[domain, message].concat())
        .to_bytes())
}

fn bundle(dir: &str, kind: release::Kind, sequence: u64, payload: &[u8]) -> Res<Vec<u8>> {
    let manifest = serde_json::to_vec(&release::Manifest {
        kind,
        stage: release::Stage::Enforce,
        sensor_group: "default".into(),
        sequence,
        payload_sha256: hex(&sha256(payload)),
        payload_bytes: payload.len(),
        feature_schema: 1,
        min_sensor_abi: 1,
        issued_at: "2026-01-01T00:00:00Z".into(),
        key_id: "test".into(),
    })?;
    let sig = sign(dir, "release", release::DOMAIN, &manifest)?;
    Ok(tar::write(&[
        ("manifest.json", &manifest),
        ("manifest.sig", &sig),
        ("payload.bin", payload),
    ]))
}

type Match = (Feature, i32);

/// "443" means DST_PORT:443.
fn parse(text: &str) -> Res<Match> {
    let (name, value) = text.split_once(':').unwrap_or(("DST_PORT", text));
    Ok((
        Feature::from_name(name).ok_or("unknown feature")?,
        value.parse()?,
    ))
}

/// Four splits test `x == drop` and `x == escalate` with integer "less than".
fn fwmodel(dir: &str, drop: Match, escalate: Match) -> Res<Vec<u8>> {
    let split = |feature: Feature, value: i32, left| TreeNode::Split {
        feature: feature as u16,
        value,
        missing_left: true,
        left,
    };
    let is = |(feature, value): Match, base: u32, leaf| {
        [
            split(feature, value, base + 1),
            TreeNode::Leaf(0),
            split(feature, value + 1, base + 3),
            TreeNode::Leaf(leaf),
            TreeNode::Leaf(0),
        ]
    };
    let nodes = [is(drop, 0, 4096), is(escalate, 5, 2048)].concat();
    let (min, shift, lut) = linear_lut();
    let artifact = encode(&[0, 5], &nodes, 2, -2048, (min, shift, &lut));
    let tree = TreeModel::parse(&artifact, Limits::EDGE)?;
    let xs: Vec<_> = (0..64)
        .map(|i| {
            let mut x = FeatureVector::default();
            match i {
                0 => {}
                1 => x.set(drop.0, drop.1.into()),
                2 => x.set(escalate.0, escalate.1.into()),
                _ => x.set(Feature::DstPort, i * 97),
            }
            x
        })
        .collect();
    let mut used = vec![drop.0.name()];
    if escalate.0 != drop.0 {
        used.push(escalate.0.name());
    }
    let cases = model::encode_cases(&tree, &xs);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "manifest_version": 1,
        "model": { "id": "port-test", "version": "0.0.1", "description": "Test model" },
        "backend": { "type": "tree", "format_version": 1, "device_classes": ["edge-mips", "edge-arm", "host-x86_64", "host-arm64"] },
        "features": { "schema": 1, "used": used },
        "preprocessing": { "location": "none", "input": "q_i32", "missing": "bitmask" },
        "output": { "kind": "score", "calibrated": true, "reason_codes": { "2": "Destination port" } },
        "thresholds": { "default": { "escalate": 0.4, "drop": 0.95 }, "bounds": { "escalate_min": 0.1, "drop_min": 0.9 } },
        "budgets": { "p99_latency_us": 200, "memory_bytes": 65536 },
        "artifact": { "file": "model.fwt", "bytes": artifact.len(), "sha256": hex(&sha256(&artifact)) },
        "self_test": { "file": "selftest.bin", "cases": xs.len(), "sha256": hex(&sha256(&cases)), "tolerance_q16": 0 },
        "provenance": {},
        "publisher_key_id": "test"
    }))?;
    let sig = sign(dir, "publisher", model::DOMAIN, &manifest)?;
    Ok(tar::write(&[
        ("manifest.json", &manifest),
        ("manifest.sig", &sig),
        ("model.fwt", &artifact),
        ("selftest.bin", &cases),
    ]))
}
