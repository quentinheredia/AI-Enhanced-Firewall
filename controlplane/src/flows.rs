//! Flow reports from sensors: checked here, stored by `ngfw.ingest_flows`.

use base64::{prelude::BASE64_STANDARD, Engine};
use fw_bundle::unhex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

const MAX_FLOWS: usize = 500;
const TEN_YEARS_S: f64 = 315_360_000.0;

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Outbound,
    Inbound,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    Benign,
    Suspicious,
    Malicious,
}

/// The source is who opened the flow. `out` is what the LAN sent.
#[derive(Deserialize, Serialize)]
pub struct Flow {
    uid: Uuid,
    direction: Direction,
    protocol: u8,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    /// None if no model has judged the flow.
    verdict: Option<Verdict>,
    score: u32,
    latency_us: u32,
    model: Option<String>,
    ended: bool,
    bytes_out: u64,
    bytes_in: u64,
    packets_out: u64,
    packets_in: u64,
    /// Seconds since the first and since the last packet.
    age_s: f64,
    idle_s: f64,
    #[serde(skip_deserializing)]
    community_id: String,
}

pub fn parse(body: &[u8]) -> Result<Vec<Flow>, String> {
    let mut flows: Vec<Flow> = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    if flows.len() > MAX_FLOWS {
        return Err(format!("more than {MAX_FLOWS} flows"));
    }
    for f in &mut flows {
        let count = |n: u64| n <= i64::MAX as u64 / 2;
        let age = |s: f64| (0.0..TEN_YEARS_S).contains(&s);
        if f.src_ip.is_ipv4() != f.dst_ip.is_ipv4()
            || f.score > 65_536
            || f.latency_us > i32::MAX as u32
            || !f.model.as_deref().is_none_or(|m| unhex::<32>(m).is_some())
            || ![f.bytes_out, f.bytes_in, f.packets_out, f.packets_in]
                .into_iter()
                .all(count)
            || !(age(f.age_s) && age(f.idle_s))
        {
            return Err(format!("flow {} has impossible values", f.uid));
        }
        f.community_id = community_id(f.protocol, (f.src_ip, f.src_port), (f.dst_ip, f.dst_port));
    }
    Ok(flows)
}

/// The Community ID that Suricata, Zeek and others compute as well (version 1, seed 0). For
/// ICMP they include type and code, which sensors do not report, so there it differs.
fn community_id(protocol: u8, a: (IpAddr, u16), b: (IpAddr, u16)) -> String {
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    let mut data = vec![0, 0];
    for (ip, _) in [low, high] {
        match ip {
            IpAddr::V4(ip) => data.extend(ip.octets()),
            IpAddr::V6(ip) => data.extend(ip.octets()),
        }
    }
    data.extend([protocol, 0]);
    if matches!(protocol, 6 | 17 | 132) {
        data.extend(low.1.to_be_bytes());
        data.extend(high.1.to_be_bytes());
    }
    let hash = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &data);
    format!("1:{}", BASE64_STANDARD.encode(hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(change: &str, to: serde_json::Value) -> Result<Vec<Flow>, String> {
        let mut f = serde_json::json!({
            "uid": Uuid::from_u128(1), "direction": "outbound", "protocol": 6,
            "src_ip": "10.1.0.2", "src_port": 5555, "dst_ip": "10.2.0.2", "dst_port": 8080,
            "verdict": "benign", "score": 1, "latency_us": 9, "model": "ab".repeat(32), "ended": false,
            "bytes_out": 1, "bytes_in": 1, "packets_out": 1, "packets_in": 1, "age_s": 1.5, "idle_s": 0
        });
        f[change] = to;
        parse(serde_json::json!([f]).to_string().as_bytes())
    }

    #[test]
    fn community_ids_match_suricata() {
        let there = &flow("ended", true.into()).unwrap()[0];
        assert_eq!(there.community_id, "1:LqvAOdfYi+QtXD+xaALev1kr/8Q=");
        let (a, b) = ((there.dst_ip, 8080), (there.src_ip, 5555));
        assert_eq!(community_id(6, a, b), there.community_id);
    }

    #[test]
    fn refuses_impossible_values() {
        assert!(flow("verdict", serde_json::Value::Null).is_ok());
        let cases: [(&str, serde_json::Value); 9] = [
            ("verdict", "evil".into()),
            ("score", 65_537.into()),
            ("model", "ab".into()),
            ("src_ip", "::1".into()),
            ("src_port", 65_536.into()),
            ("bytes_in", u64::MAX.into()),
            ("age_s", (-1).into()),
            ("age_s", 1e12.into()),
            ("direction", "lateral".into()),
        ];
        for (field, value) in cases {
            assert!(flow(field, value.clone()).is_err(), "{field} {value}");
        }
    }
}
