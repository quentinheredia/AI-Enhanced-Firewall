//! Rust view of the layouts in `bpf/sensor.h`.

use fw_bundle::policy::{Action, Direction, Net, Rule};
use std::net::{IpAddr, Ipv6Addr};

pub const MAX_RULES: u32 = 1024;
pub const NO_RULE: u32 = u32::MAX;
pub const SOURCE_TIER1: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub lan: [u8; 16],
    pub remote: [u8; 16],
    pub lan_port: u16,
    pub remote_port: u16,
    pub proto: u8,
    pub pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowState {
    pub first_ns: u64,
    pub last_ns: u64,
    pub undecided_ns: u64,
    pub pkts: [u64; 2],
    pub bytes: [u64; 2],
    pub len_sq: [u64; 2],
    pub iat_sum_us: u64,
    pub iat_sq_us: u64,
    pub iat_count: u64,
    pub syn_ns: u64,
    pub next_timer_ns: u64,
    pub mirrored: u64,
    pub iat_min_us: u32,
    pub iat_max_us: u32,
    pub syn: u32,
    pub rst: u32,
    pub fin: u32,
    pub synack_us: u32,
    pub epoch: u32,
    pub rule: u32,
    pub init_window: u16,
    pub ttl: u8,
    pub inbound: u8,
    pub action: u8,
    pub hello: u8,
    pub captures_left: u8,
    pub pad: u8,
    pub hello_seq: u32,
    pub pad2: u32,
}
pub const HELLO_NOT_TLS: u8 = 1;
pub const HELLO_CAPTURED: u8 = 2;

/// Copied packet payload. `len` bytes follow this header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Capture {
    pub key: FlowKey,
    pub first_ns: u64,
    pub now_ns: u64,
    pub offset: u32,
    pub len: u32,
    pub kind: u32,
    pub pad: u32,
}
pub const CAPTURE_TCP: u32 = 1;
pub const CAPTURE_QUIC: u32 = 2;
pub const CAPTURE_DNS: u32 = 3;

/// What a ClientHello said. Kept in a pinned map, so a restart does not lose it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsInfo {
    /// Start of the flow this belongs to; guards against reused ports.
    pub first_ns: u64,
    pub flags: u32,
    pub ja4_bucket: u32,
    pub sni_len: u32,
    pub sni_entropy_q8: u32,
}
pub const NO_SNI: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Event {
    pub key: FlowKey,
    pub flow: FlowState,
    pub trigger_ns: u64,
    pub checkpoint: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowVerdict {
    pub epoch: u32,
    pub suspicious: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Block {
    pub expires_ns: u64,
    pub source: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelRule {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub src_prefix: u8,
    pub dst_prefix: u8,
    pub proto: u8,
    pub any_proto: u8,
    pub direction: u8,
    pub action: u8,
    pub src_lo: u16,
    pub src_hi: u16,
    pub dst_lo: u16,
    pub dst_hi: u16,
    pub any_ports: u8,
    pub pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    pub epoch: u32,
    pub n_rules: u32,
    pub fail_closed: u32,
    pub mirror_ifindex: u32,
}

const _: () = {
    use std::mem::size_of;
    assert!(size_of::<FlowKey>() == 40);
    assert!(size_of::<FlowState>() == 168);
    assert!(size_of::<Event>() == 224);
    assert!(size_of::<Capture>() == 72);
    assert!(size_of::<TlsInfo>() == 24);
    assert!(size_of::<KernelRule>() == 48);
    assert!(size_of::<Block>() == 16);
};

pub const COUNTERS: [&str; 12] = [
    "packets",
    "bytes",
    "drop_acl",
    "drop_blocked",
    "drop_closed",
    "drop_malformed",
    "checkpoints",
    "events_lost",
    "mirrored",
    "mirror_shed",
    "captures",
    "captures_lost",
];
pub const C_CHECKPOINTS: usize = 6;

impl From<&Rule> for KernelRule {
    fn from(r: &Rule) -> Self {
        let net = |n: Option<Net>| n.map_or(([0; 16], 0), |n| (n.addr, n.prefix));
        let ((src, src_prefix), (dst, dst_prefix)) = (net(r.src), net(r.dst));
        let (src_lo, src_hi) = r.src_ports.unwrap_or((0, u16::MAX));
        let (dst_lo, dst_hi) = r.dst_ports.unwrap_or((0, u16::MAX));
        Self {
            src,
            dst,
            src_prefix,
            dst_prefix,
            proto: r.protocol.unwrap_or(0),
            any_proto: r.protocol.is_none().into(),
            direction: match r.direction {
                Some(Direction::Outbound) => 0,
                Some(Direction::Inbound) => 1,
                None => 2,
            },
            action: match r.action {
                Action::Allow => 1,
                Action::Deny => 2,
                Action::Inspect => 3,
            },
            src_lo,
            src_hi,
            dst_lo,
            dst_hi,
            any_ports: (r.src_ports.is_none() && r.dst_ports.is_none()).into(),
            pad: 0,
        }
    }
}

pub fn ip(addr: [u8; 16]) -> IpAddr {
    Ipv6Addr::from(addr).to_canonical()
}
