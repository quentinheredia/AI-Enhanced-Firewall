//! Suricata's EVE records. Everything in them can come from an attacker, except what
//! belongs to the rule.

use fw_bundle::sha256;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use uuid::Uuid;

/// `sensord` mirrors a connection in full only up to here.
const MIRRORED_IN_FULL: u64 = 256 << 10;
/// Protocols whose content DPI can read. For all others, silence proves nothing.
const READABLE: [&str; 12] = [
    "http", "dns", "smtp", "ftp", "ftp-data", "imap", "pop3", "telnet", "tftp", "sip", "mqtt", "irc",
];

#[derive(Deserialize)]
struct Record {
    timestamp: String,
    event_type: String,
    flow_id: Option<u64>,
    src_ip: Option<IpAddr>,
    #[serde(default)]
    src_port: u16,
    dest_ip: Option<IpAddr>,
    #[serde(default)]
    dest_port: u16,
    proto: Option<String>,
    app_proto: Option<String>,
    community_id: Option<String>,
    alert: Option<Rule>,
    #[serde(default)]
    flow: FlowInfo,
    #[serde(default)]
    tls: Tls,
    stats: Option<Value>,
}

#[derive(Deserialize)]
struct Rule {
    gid: u32,
    signature_id: u32,
    rev: u32,
    signature: String,
    #[serde(default)]
    category: String,
    severity: u8,
}

#[derive(Deserialize, Default)]
struct FlowInfo {
    start: Option<String>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dest_ip: Option<IpAddr>,
    dest_port: Option<u16>,
    #[serde(default)]
    bytes_toserver: u64,
    #[serde(default)]
    bytes_toclient: u64,
    #[serde(default)]
    alerted: bool,
}

#[derive(Deserialize, Default)]
struct Tls {
    sni: Option<String>,
    ja4: Option<Value>,
}

/// A flow as Suricata sees it. The source is who opened it.
#[derive(Debug, Clone, PartialEq)]
pub struct Flow {
    pub protocol: i16,
    pub src: (IpAddr, u16),
    pub dst: (IpAddr, u16),
    pub started: String,
    /// When the record was written.
    pub at: String,
}

#[derive(Debug)]
pub struct Alert {
    pub flow: Flow,
    /// The same for all alerts of one flow.
    pub uid: Uuid,
    pub community_id: String,
    pub sni: Option<String>,
    pub ja4: Option<String>,
    pub severity: u8,
    pub finding: Value,
}

#[derive(Debug)]
pub enum Eve {
    Alert(Box<Alert>),
    /// The end of a flow. Clean if DPI could read all of it and no rule matched.
    End(Flow, bool),
    Stats(Stats),
    Other,
}

/// Totals since Suricata started.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stats {
    pub packets: u64,
    pub drops: u64,
    pub rules: u64,
}

pub fn parse(line: &[u8]) -> Result<Eve, String> {
    let r: Record = serde_json::from_slice(line).map_err(|e| e.to_string())?;
    if let Some(s) = &r.stats {
        let engines = s["detect"]["engines"].as_array();
        return Ok(Eve::Stats(Stats {
            packets: s["capture"]["kernel_packets"].as_u64().unwrap_or(0),
            drops: s["capture"]["kernel_drops"].as_u64().unwrap_or(0),
            rules: engines.map_or(0, |e| e.iter().filter_map(|e| e["rules_loaded"].as_u64()).sum()),
        }));
    }
    // Without addresses, as for broken frames, there is no flow to look for.
    let (Some(src), Some(dst)) = (r.src_ip, r.dest_ip) else {
        return Ok(Eve::Other);
    };
    let i = &r.flow;
    let opened = i.src_ip.zip(i.dest_ip);
    let (src, dst) = opened.map_or(((src, r.src_port), (dst, r.dest_port)), |(s, d)| {
        ((s, i.src_port.unwrap_or(0)), (d, i.dest_port.unwrap_or(0)))
    });
    let flow = Flow {
        protocol: protocol(r.proto.as_deref().unwrap_or("")),
        src,
        dst,
        started: i.start.clone().unwrap_or_else(|| r.timestamp.clone()),
        at: r.timestamp,
    };
    let app = r.app_proto.as_deref().unwrap_or("unknown");
    if r.event_type == "flow" {
        let whole = i.bytes_toserver.saturating_add(i.bytes_toclient) <= MIRRORED_IN_FULL;
        return Ok(Eve::End(flow, whole && !i.alerted && READABLE.contains(&app)));
    }
    let Some(rule) = r.alert.filter(|_| r.event_type == "alert") else {
        return Ok(Eve::Other);
    };
    let id = format!("{:?}{:?}{:?}", r.flow_id, flow.started, (flow.src, flow.dst));
    let id: [u8; 16] = sha256(id.as_bytes())[..16].try_into().expect("16 bytes");
    Ok(Eve::Alert(Box::new(Alert {
        uid: uuid::Builder::from_custom_bytes(id).into_uuid(),
        community_id: clean(r.community_id.as_deref().unwrap_or(""), 64),
        sni: r.tls.sni.map(|s| clean(&s, 255)),
        ja4: r.tls.ja4.as_ref().and_then(Value::as_str).map(|s| clean(s, 64)),
        severity: rule.severity,
        finding: json!({
            "engine": "suricata", "gid": rule.gid, "sid": rule.signature_id, "rev": rule.rev,
            "signature": clean(&rule.signature, 300), "category": clean(&rule.category, 100),
            "severity": rule.severity, "app_proto": clean(app, 30), "at": clean(&flow.at, 40),
        }),
        flow,
    })))
}

fn protocol(name: &str) -> i16 {
    match name {
        "TCP" => 6,
        "UDP" => 17,
        "ICMP" => 1,
        "IPv6-ICMP" => 58,
        "SCTP" => 132,
        "IGMP" => 2,
        "GRE" => 47,
        "ESP" => 50,
        "AH" => 51,
        // Others are written as numbers. 255 is reserved and never on the wire.
        other => other.parse::<u8>().unwrap_or(255).into(),
    }
}

/// PostgreSQL cannot store NUL, and nobody needs control characters.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALERT: &str = r#"{"timestamp":"2026-12-30T19:07:39.800111+0000","flow_id":18184215119592,"in_iface":"dpi1","event_type":"alert","src_ip":"10.2.0.2","src_port":8080,"dest_ip":"10.1.0.2","dest_port":5555,"proto":"TCP","ip_v":4,"community_id":"1:LqvAOdfYi+QtXD+xaALev1kr/8Q=","alert":{"action":"allowed","gid":1,"signature_id":1,"rev":1,"signature":"evil","category":"A Network Trojan was detected","severity":1},"app_proto":"tls","tls":{"sni":"a\u0000b.example"},"direction":"to_client","flow":{"pkts_toserver":3,"pkts_toclient":2,"bytes_toserver":203,"bytes_toclient":108,"start":"2026-12-30T19:07:28.004233+0000","src_ip":"10.1.0.2","dest_ip":"10.2.0.2","src_port":5555,"dest_port":8080}}"#;
    const END: &str = r#"{"timestamp":"2026-12-30T19:07:39.800481+0000","flow_id":18184215119592,"event_type":"flow","src_ip":"10.1.0.2","src_port":5555,"dest_ip":"10.2.0.2","dest_port":8080,"proto":"TCP","app_proto":"http","flow":{"bytes_toserver":203,"bytes_toclient":108,"start":"2026-12-30T19:07:28.004233+0000","end":"2026-12-30T19:07:28.004262+0000","alerted":false}}"#;

    #[test]
    fn alerts() {
        let Ok(Eve::Alert(a)) = parse(ALERT.as_bytes()) else {
            panic!()
        };
        assert_eq!(
            (a.flow.src.1, a.flow.dst.1, a.flow.protocol),
            (5555, 8080, 6),
            "who opened it, not who sent the packet"
        );
        assert_eq!(a.sni.as_deref(), Some("ab.example"));
        assert_eq!((a.severity, &a.finding["sid"]), (1, &json!(1)));
        let Ok(Eve::Alert(b)) = parse(
            ALERT
                .replace("\"signature_id\":1", "\"signature_id\":2")
                .as_bytes(),
        ) else {
            panic!()
        };
        assert_eq!(a.uid, b.uid, "one flow, one event");
    }

    #[test]
    fn only_readable_flows_are_clean() {
        let clean = |from: &str, to: &str| match parse(END.replace(from, to).as_bytes()) {
            Ok(Eve::End(_, clean)) => clean,
            other => panic!("{other:?}"),
        };
        assert!(clean("", ""));
        assert!(!clean("\"http\"", "\"tls\""));
        assert!(!clean("\"app_proto\":\"http\",", ""));
        assert!(!clean("\"alerted\":false", "\"alerted\":true"));
        assert!(!clean("\"bytes_toserver\":203", "\"bytes_toserver\":300000"));
    }

    #[test]
    fn other_records() {
        let stats = r#"{"timestamp":"x","event_type":"stats","stats":{"capture":{"kernel_packets":23,"kernel_drops":2},"detect":{"engines":[{"id":0,"rules_loaded":2}]}}}"#;
        assert!(matches!(
            parse(stats.as_bytes()),
            Ok(Eve::Stats(Stats {
                packets: 23,
                drops: 2,
                rules: 2
            }))
        ));
        assert!(matches!(
            parse(br#"{"timestamp":"x","event_type":"anomaly"}"#),
            Ok(Eve::Other)
        ));
        for bad in [
            "",
            "{",
            "[]",
            "{}",
            r#"{"timestamp":"x","event_type":"alert","src_ip":"nope"}"#,
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(protocol("047"), 47);
    }
}
