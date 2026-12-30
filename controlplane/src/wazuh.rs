//! Alerts as Wazuh 4 writes them to `alerts.json`: finds the connection an alert is about.

use fw_bundle::{hex, sha256};
use serde::Serialize;
use serde_json::{json, Value};
use std::net::IpAddr;

/// Wazuh's levels end at 16, but 15 already means "severe attack".
const TOP_LEVEL: u64 = 15;
const MAX_TEXT: usize = 300;

/// Where the fields are, by the kind of log Wazuh has read. The first that fits is used.
/// `edr` marks what the endpoint itself saw; it outranks what came from the network.
struct Format {
    kind: &'static str,
    at: &'static str,
    /// Source address and port, destination address and port, protocol.
    fields: [&'static str; 5],
    /// When it happened, if the log says so in UTC.
    time: &'static str,
}

const SYSMON: [&str; 5] = [
    "sourceIp",
    "sourcePort",
    "destinationIp",
    "destinationPort",
    "protocol",
];
const FORMATS: [Format; 5] = [
    // Sysmon on Windows, event 3
    Format {
        kind: "edr",
        at: "/data/win/eventdata",
        fields: SYSMON,
        time: "utcTime",
    },
    // Windows Filtering Platform, event 5156
    Format {
        kind: "edr",
        at: "/data/win/eventdata",
        fields: [
            "sourceAddress",
            "sourcePort",
            "destAddress",
            "destPort",
            "protocol",
        ],
        time: "",
    },
    // Sysmon for Linux
    Format {
        kind: "edr",
        at: "/data/eventdata",
        fields: SYSMON,
        time: "utcTime",
    },
    // Suricata's eve.json
    Format {
        kind: "siem",
        at: "/data",
        fields: ["src_ip", "src_port", "dest_ip", "dest_port", "proto"],
        time: "",
    },
    // Wazuh's own names, used by most decoders
    Format {
        kind: "siem",
        at: "/data",
        fields: ["srcip", "srcport", "dstip", "dstport", "protocol"],
        time: "",
    },
];

/// What `ngfw.receive_wazuh_alert` takes.
#[derive(Serialize, Debug, PartialEq)]
pub struct Alert {
    kind: &'static str,
    key: String,
    id: String,
    disposition: &'static str,
    severity: u64,
    observed: String,
    host_ip: IpAddr,
    host_port: Option<u16>,
    remote_ip: IpAddr,
    remote_port: Option<u16>,
    protocol: Option<u8>,
    mitre: Vec<String>,
    raw: Value,
}

/// Returns `None` for an alert that names no other machine; no flow can belong to it. From
/// `confirmed` upwards, a level counts as proof of an attack.
pub fn parse(body: &[u8], confirmed: u64) -> Result<Option<Alert>, String> {
    let a: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let level = a.pointer("/rule/level").and_then(Value::as_u64);
    let level = level.ok_or("rule.level is missing")?;
    let id = text(&a, "/id").ok_or("id is missing")?;
    let written = text(&a, "/timestamp").ok_or("timestamp is missing")?;
    let agent_ip = address(a.pointer("/agent/ip"));

    let Some((format, [source, destination], protocol)) = FORMATS.iter().find_map(|f| {
        let at = |i: usize| a.pointer(f.at)?.get(f.fields[i]);
        let ends = [(address(at(0)), port(at(1))), (address(at(2)), port(at(3)))];
        let any = ends.iter().any(|e| e.0.is_some());
        any.then(|| (f, ends, at(4).and_then(protocol)))
    }) else {
        return Ok(None);
    };
    // Many logs name only the other side.
    let ((host_ip, host_port), (remote_ip, remote_port)) = match (source, destination) {
        ((Some(s), sp), (Some(d), dp)) => {
            let inbound = Some(s) != agent_ip && (Some(d) == agent_ip || !is_private(s) && is_private(d));
            if inbound {
                ((d, dp), (s, sp))
            } else {
                ((s, sp), (d, dp))
            }
        }
        ((Some(remote), rp), (None, hp)) | ((None, hp), (Some(remote), rp)) => match agent_ip {
            Some(host) => ((host, hp), (remote, rp)),
            None => return Ok(None),
        },
        ((None, _), (None, _)) => return Ok(None),
    };
    if host_ip == remote_ip || host_ip.is_loopback() || remote_ip.is_loopback() {
        return Ok(None);
    }

    // IDs are unique for one manager.
    let manager = text(&a, "/manager/name").unwrap_or_default();
    let happened = (!format.time.is_empty())
        .then(|| text(&a, &format!("{}/{}", format.at, format.time)))
        .flatten()
        .filter(|t| is_time(t));
    let observed = match happened {
        Some(t) => format!("{t}+00"),
        None if is_time(&written) => written,
        None => return Err("timestamp is malformed".into()),
    };
    let mitre = a.pointer("/rule/mitre/id").and_then(Value::as_array);
    let mitre = mitre.into_iter().flatten().filter_map(clean).take(20).collect();
    let rule = format!(
        "{} (rule {}, level {level})",
        text(&a, "/rule/description").unwrap_or_default(),
        text(&a, "/rule/id").unwrap_or_default()
    );
    Ok(Some(Alert {
        kind: format.kind,
        key: hex(&sha256(format!("{manager}\0{id}").as_bytes())),
        id: format!("{manager}/{id}"),
        disposition: if level >= confirmed {
            "true_positive"
        } else {
            "unconfirmed"
        },
        severity: level.min(TOP_LEVEL) * 100 / TOP_LEVEL,
        observed,
        host_ip,
        host_port,
        remote_ip,
        remote_port,
        protocol,
        mitre,
        // The full log can hold command lines and names of people. It stays in Wazuh.
        raw: json!({
            "rule": rule,
            "agent": text(&a, "/agent/name"),
            "image": text(&a, &format!("{}/image", format.at)),
        }),
    }))
}

/// Without control characters, which PostgreSQL or a chat message may not take.
fn clean(v: &Value) -> Option<String> {
    let text = v.as_str()?;
    Some(text.chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect())
}

fn text(alert: &Value, at: &str) -> Option<String> {
    clean(alert.pointer(at)?).filter(|t| !t.is_empty())
}

/// Leaves the details to PostgreSQL, but keeps out words that it understands, such as `now`.
fn is_time(t: &str) -> bool {
    t.starts_with(|c: char| c.is_ascii_digit()) && t.len() <= 40
}

fn address(v: Option<&Value>) -> Option<IpAddr> {
    let ip: IpAddr = v?.as_str()?.trim().parse().ok()?;
    let ip = ip.to_canonical();
    (!ip.is_unspecified()).then_some(ip)
}

/// Numbers are strings after most decoders.
fn number(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.trim().parse().ok())
}

fn port(v: Option<&Value>) -> Option<u16> {
    number(v?)?.try_into().ok()
}

fn protocol(v: &Value) -> Option<u8> {
    match v.as_str().unwrap_or_default().to_ascii_lowercase().as_str() {
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmp" => Some(1),
        "ipv6-icmp" | "icmpv6" => Some(58),
        _ => number(v)?.try_into().ok(),
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(level: u64, agent_ip: &str, data: Value) -> Value {
        json!({
            "timestamp": "2026-12-30T10:00:05.123+0000", "id": "1798624805.4711",
            "rule": { "level": level, "id": "100200", "description": "Known C2\u{0}\n", "mitre": { "id": ["T1071"] } },
            "agent": { "id": "001", "name": "pc-1", "ip": agent_ip }, "manager": { "name": "wazuh" },
            "location": "EventChannel", "full_log": "secret", "data": data
        })
    }
    fn read(a: &Value) -> Option<Alert> {
        parse(a.to_string().as_bytes(), 12).unwrap()
    }
    fn ends(a: &Alert) -> (String, String, Option<u8>) {
        let end = |ip, port: Option<u16>| format!("{ip} {port:?}");
        (
            end(a.host_ip, a.host_port),
            end(a.remote_ip, a.remote_port),
            a.protocol,
        )
    }

    #[test]
    fn sysmon() {
        let event = json!({ "win": { "eventdata": {
            "sourceIp": "192.168.0.121", "sourcePort": "50152", "destinationIp": "203.0.113.4", "destinationPort": "8080",
            "protocol": "tcp", "utcTime": "2026-12-30 09:59:58.587", "image": "C:\\\\a.exe", "user": "jane" } } });
        let a = read(&alert(12, "192.168.0.121", event.clone())).unwrap();
        let expected = (
            "192.168.0.121 Some(50152)".into(),
            "203.0.113.4 Some(8080)".into(),
            Some(6),
        );
        assert_eq!(ends(&a), expected);
        assert_eq!((a.kind, a.disposition, a.severity), ("edr", "true_positive", 80));
        assert_eq!(a.observed, "2026-12-30 09:59:58.587+00");
        assert_eq!(a.id, "wazuh/1798624805.4711");
        assert_eq!(a.raw["rule"], "Known C2 (rule 100200, level 12)");
        assert!(!a.raw.to_string().contains("jane") && !a.raw.to_string().contains("secret"));
        let low = read(&alert(11, "any", event)).unwrap();
        assert_eq!((low.disposition, low.severity), ("unconfirmed", 73));
    }

    #[test]
    fn other_logs() {
        let suricata = json!({ "event_type": "alert", "src_ip": "203.0.113.4", "src_port": 443, "dest_ip": "10.0.0.5", "dest_port": "50000", "proto": "UDP" });
        let a = read(&alert(12, "10.9.9.9", suricata)).unwrap();
        let expected = (
            "10.0.0.5 Some(50000)".into(),
            "203.0.113.4 Some(443)".into(),
            Some(17),
        );
        assert_eq!((ends(&a), a.kind), (expected, "siem"));
        assert_eq!(a.observed, "2026-12-30T10:00:05.123+0000");
        // sshd names only the attacker.
        let a = read(&alert(
            12,
            "10.0.0.5",
            json!({ "srcip": "10.0.0.7", "srcport": "4711" }),
        ))
        .unwrap();
        assert_eq!(
            ends(&a),
            ("10.0.0.5 None".into(), "10.0.0.7 Some(4711)".into(), None)
        );
        // Both private: the agent decides.
        let both = json!({ "srcip": "10.0.0.7", "srcport": "9", "dstip": "::ffff:10.0.0.5", "dstport": "22", "protocol": "6" });
        let a = read(&alert(12, "10.0.0.5", both)).unwrap();
        assert_eq!(
            ends(&a),
            ("10.0.0.5 Some(22)".into(), "10.0.0.7 Some(9)".into(), Some(6))
        );
        // Event 5156 numbers its protocols.
        let wfp = json!({ "win": { "eventdata": { "sourceAddress": "10.0.0.5", "sourcePort": "5", "destAddress": "192.0.2.1", "destPort": "53", "protocol": "17" } } });
        assert_eq!(read(&alert(3, "10.0.0.5", wfp)).unwrap().protocol, Some(17));
    }

    #[test]
    fn without_another_machine() {
        for data in [
            Value::Null,
            json!({}),
            json!([1]),
            json!({ "srcip": "10.0.0.5" }),
            json!({ "srcip": "not an address" }),
            json!({ "srcip": "10.0.0.5", "dstip": "127.0.0.1" }),
        ] {
            assert_eq!(read(&alert(12, "10.0.0.5", data.clone())), None, "{data}");
        }
        assert_eq!(read(&alert(12, "any", json!({ "srcip": "10.0.0.7" }))), None);
    }

    #[test]
    fn malformed() {
        let good = alert(12, "10.0.0.5", json!({ "srcip": "10.0.0.7" }));
        for (at, value) in [
            ("rule", json!({})),
            ("id", json!(null)),
            ("timestamp", json!("now")),
            ("timestamp", json!(5)),
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(parse(bad.to_string().as_bytes(), 12).is_err(), "{at}");
        }
        assert!(parse(b"alertdate='x'", 12).is_err());
        let ids = [("a", "b"), ("b", "a")].map(|(manager, id)| {
            let mut a = good.clone();
            (a["manager"]["name"], a["id"]) = (manager.into(), id.into());
            read(&a).unwrap().key
        });
        assert_ne!(ids[0], ids[1]);
    }
}
