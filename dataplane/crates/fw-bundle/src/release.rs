//! The outer bundle: what the control plane's signer authorises for a sensor group.

use crate::{hex, keys::KeyRing, sha256, tar, Error};
use serde::{Deserialize, Serialize};

pub const DOMAIN: &[u8] = b"ngfw-bundle-v1\0";
pub const SENSOR_ABI: u32 = 1;
const MAX_PAYLOAD: usize = 40 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Acl,
    Model,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Shadow,
    Enforce,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub kind: Kind,
    pub stage: Stage,
    pub sensor_group: String,
    pub sequence: u64,
    pub payload_sha256: String,
    pub payload_bytes: usize,
    pub feature_schema: u16,
    pub min_sensor_abi: u32,
    pub issued_at: String,
    pub key_id: String,
}

#[derive(Debug)]
pub struct Release<'a> {
    pub manifest: Manifest,
    pub payload: &'a [u8],
}

/// Checks signature, group, replay, ABI and payload hash, in that order.
/// `last_sequence` is the sequence of the bundle of this kind now in force.
pub fn verify<'a>(
    bundle: &'a [u8],
    keys: &KeyRing,
    group: &str,
    last_sequence: impl Fn(Kind) -> u64,
) -> Result<Release<'a>, Error> {
    let files = tar::read(
        bundle,
        &[
            ("manifest.json", 4096),
            ("manifest.sig", 64),
            ("payload.bin", MAX_PAYLOAD),
        ],
    )?;
    let (json, signature, payload) = (files[0], files[1], files[2]);
    let signer = keys.verify(DOMAIN, json, signature)?;

    let m: Manifest = serde_json::from_slice(json).map_err(|e| format!("manifest: {e}"))?;
    if m.key_id != signer {
        return Err(format!(
            "manifest names key {:?}, signed by {signer:?}",
            m.key_id
        ));
    }
    if m.sensor_group != group {
        return Err(format!(
            "for group {:?}, this sensor is in {group:?}",
            m.sensor_group
        ));
    }
    let last = last_sequence(m.kind);
    if m.sequence <= last {
        return Err(format!(
            "replay: sequence {} is not above {last}",
            m.sequence
        ));
    }
    if m.min_sensor_abi > SENSOR_ABI {
        return Err(format!(
            "needs sensor ABI {}, this is {SENSOR_ABI}",
            m.min_sensor_abi
        ));
    }
    if m.feature_schema != fw_model::abi::FEATURE_SCHEMA {
        return Err(format!("needs feature schema {}", m.feature_schema));
    }
    if m.payload_bytes != payload.len() || m.payload_sha256 != hex(&sha256(payload)) {
        return Err("payload does not match the manifest".into());
    }
    Ok(Release {
        manifest: m,
        payload,
    })
}
