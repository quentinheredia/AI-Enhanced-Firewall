//! Payload of an `acl` bundle: ordered rules, zone policy and runtime thresholds.

use crate::{unhex, Error};
use serde::Deserialize;
use std::net::IpAddr;

/// One less than the kernel table holds: sensord adds a rule for its own connection.
pub const MAX_RULES: usize = 1023;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Inspect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

/// IPv4 is stored as `::ffff:a.b.c.d`, so one comparison serves both families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: [u8; 16],
    pub prefix: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub action: Action,
    pub direction: Option<Direction>,
    pub protocol: Option<u8>,
    pub src: Option<Net>,
    pub dst: Option<Net>,
    /// Inclusive ranges.
    pub src_ports: Option<(u16, u16)>,
    pub dst_ports: Option<(u16, u16)>,
}

#[derive(Clone, Debug)]
pub struct RuntimeThresholds {
    pub model_sha256: [u8; 32],
    pub escalate_q16: u32,
    pub drop_q16: u32,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub fail_closed: bool,
    pub thresholds: Option<RuntimeThresholds>,
    /// Highest priority first; the first match decides.
    pub rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    action: Action,
    direction: Option<Direction>,
    protocol: Option<u8>,
    src_net: Option<String>,
    dst_net: Option<String>,
    src_ports: Option<(u16, u16)>,
    dst_ports: Option<(u16, u16)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawThresholds {
    model_sha256: String,
    escalate_q16: u32,
    drop_q16: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    version: u32,
    fail_closed: bool,
    thresholds: Option<RawThresholds>,
    rules: Vec<RawRule>,
}

impl Policy {
    /// Used until the first signed policy arrives.
    pub fn bootstrap() -> Self {
        Self {
            fail_closed: false,
            thresholds: None,
            rules: vec![Rule {
                id: "bootstrap-deny-inbound".into(),
                action: Action::Deny,
                direction: Some(Direction::Inbound),
                protocol: None,
                src: None,
                dst: None,
                src_ports: None,
                dst_ports: None,
            }],
        }
    }

    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        let raw: RawPolicy = serde_json::from_slice(json).map_err(|e| format!("policy: {e}"))?;
        if raw.version != 1 {
            return Err(format!("policy version {} is not supported", raw.version));
        }
        if raw.rules.len() > MAX_RULES {
            return Err(format!(
                "{} rules; the limit is {MAX_RULES}",
                raw.rules.len()
            ));
        }
        let thresholds = raw
            .thresholds
            .map(|t| {
                fw_model::Thresholds::new(t.escalate_q16, t.drop_q16)
                    .ok_or("invalid thresholds")?;
                Ok::<_, Error>(RuntimeThresholds {
                    model_sha256: unhex(&t.model_sha256).ok_or("thresholds: bad model hash")?,
                    escalate_q16: t.escalate_q16,
                    drop_q16: t.drop_q16,
                })
            })
            .transpose()?;
        let rules = raw.rules.into_iter().map(rule).collect::<Result<_, _>>()?;
        Ok(Self {
            fail_closed: raw.fail_closed,
            thresholds,
            rules,
        })
    }
}

fn rule(r: RawRule) -> Result<Rule, Error> {
    let fail = |why: &str| format!("rule {}: {why}", r.id);
    if (r.src_ports.is_some() || r.dst_ports.is_some()) && !matches!(r.protocol, Some(6 | 17 | 132))
    {
        return Err(fail("ports need protocol 6, 17 or 132"));
    }
    if [r.src_ports, r.dst_ports]
        .iter()
        .flatten()
        .any(|(lo, hi)| lo > hi)
    {
        return Err(fail("port range is reversed"));
    }
    let parse = |n: &Option<String>| n.as_deref().map(net).transpose().map_err(|e| fail(&e));
    let (src, dst) = (parse(&r.src_net)?, parse(&r.dst_net)?);
    Ok(Rule {
        src,
        dst,
        id: r.id,
        action: r.action,
        direction: r.direction,
        protocol: r.protocol,
        src_ports: r.src_ports,
        dst_ports: r.dst_ports,
    })
}

fn net(text: &str) -> Result<Net, Error> {
    let bad = || format!("bad network {text:?}");
    let (ip, prefix) = match text.split_once('/') {
        Some((ip, p)) => (ip, Some(p.parse::<u8>().map_err(|_| bad())?)),
        None => (text, None),
    };
    let (addr, width, offset) = match ip.parse().map_err(|_| bad())? {
        IpAddr::V4(a) => (a.to_ipv6_mapped().octets(), 32, 96),
        IpAddr::V6(a) => (a.octets(), 128, 0),
    };
    let prefix = prefix.unwrap_or(width);
    if prefix > width {
        return Err(bad());
    }
    let prefix = prefix + offset;
    let host_bits = u128::from_be_bytes(addr) & u128::MAX.checked_shr(prefix.into()).unwrap_or(0);
    if host_bits != 0 {
        return Err(format!("{text}: host bits are set"));
    }
    Ok(Net { addr, prefix })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(rule: &str) -> Result<Rule, Error> {
        let json =
            format!(r#"{{"version":1,"fail_closed":false,"thresholds":null,"rules":[{rule}]}}"#);
        Policy::parse(json.as_bytes()).map(|p| p.rules[0].clone())
    }

    #[test]
    fn ipv4_is_mapped_into_ipv6() {
        let r = one(r#"{"id":"a","action":"deny","dst_net":"10.1.0.0/16"}"#).unwrap();
        let d = r.dst.unwrap();
        assert_eq!(
            (d.prefix, &d.addr[10..]),
            (112, &[0xff, 0xff, 10, 1, 0, 0][..])
        );
        // "any IPv4" must not also match IPv6
        assert_eq!(
            one(r#"{"id":"a","action":"deny","dst_net":"0.0.0.0/0"}"#)
                .unwrap()
                .dst
                .unwrap()
                .prefix,
            96
        );
        assert_eq!(
            one(r#"{"id":"a","action":"deny","dst_net":"::/0"}"#)
                .unwrap()
                .dst
                .unwrap()
                .prefix,
            0
        );
    }

    #[test]
    fn mistakes_are_errors_not_guesses() {
        for bad in [
            r#"{"id":"a","action":"deny","dst_net":"10.1.0.1/16"}"#,
            r#"{"id":"a","action":"deny","dst_net":"10.1.0.0/33"}"#,
            r#"{"id":"a","action":"deny","dst_ports":[1,2]}"#,
            r#"{"id":"a","action":"deny","protocol":6,"dst_ports":[9,2]}"#,
            r#"{"id":"a","action":"drop"}"#,
            r#"{"id":"a","action":"deny","dst_nets":"10.0.0.0/8"}"#,
        ] {
            assert!(one(bad).is_err(), "{bad}");
        }
    }
}
