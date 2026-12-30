//! Kernel flow counters -> feature vector. Integer arithmetic only.

use crate::kernel::{Event, FlowKey, TlsInfo, HELLO_NOT_TLS, NO_SNI};
use crate::wire::fnv;
use fw_model::{Feature, Feature::*, FeatureVector};

/// Features this version extracts. A model that needs another one is refused at load.
pub const EXTRACTED: u64 = (u32::MAX as u64) & !(DstReputation.bit() | PayloadEntropyQ8.bit());

/// What is known about a flow besides its counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct Context {
    pub tls: Option<TlsInfo>,
    /// When a DNS answer last contained the destination.
    pub dns_ns: Option<u64>,
}

const OUT: usize = 0;
const IN: usize = 1;
const LEN: [(Feature, Feature); 2] = [(LenMeanOut, LenStdOut), (LenMeanIn, LenStdIn)];

pub fn vector(e: &Event, context: &Context) -> FeatureVector {
    let (k, f) = (&e.key, &e.flow);
    let mut x = FeatureVector::default();
    x.flow_hash = fnv(&[
        &k.lan,
        &k.remote,
        &k.lan_port.to_le_bytes(),
        &k.remote_port.to_le_bytes(),
        &[k.proto],
    ]);
    x.trigger_ns = e.trigger_ns;

    let inbound = f.inbound != 0;
    let (src_port, dst_port, dst) = if inbound {
        (k.remote_port, k.lan_port, &k.lan)
    } else {
        (k.lan_port, k.remote_port, &k.remote)
    };
    x.set(Proto, k.proto.into());
    if matches!(k.proto, 6 | 17 | 132) {
        x.set(DstPort, dst_port.into());
        x.set(
            SrcPortClass,
            match src_port {
                0..=1023 => 0,
                1024..=49151 => 1,
                _ => 2,
            },
        );
    }
    x.set(Direction, inbound.into());
    x.set(DstNetBucket, net_bucket(dst));
    x.set(
        DurationMs,
        big(f.last_ns.saturating_sub(f.first_ns) / 1_000_000),
    );
    x.set(PktsOut, big(f.pkts[OUT]));
    x.set(PktsIn, big(f.pkts[IN]));
    x.set(BytesOut, big(f.bytes[OUT]));
    x.set(BytesIn, big(f.bytes[IN]));
    for (d, (mean, std)) in LEN.into_iter().enumerate() {
        if f.pkts[d] >= 1 {
            x.set(mean, big(f.bytes[d] / f.pkts[d]));
        }
        if f.pkts[d] >= 2 {
            x.set(std, deviation(f.pkts[d], f.bytes[d], f.len_sq[d]));
        }
    }
    if f.iat_count >= 1 {
        x.set(IatMeanUs, big(f.iat_sum_us / f.iat_count));
        x.set(IatMinUs, f.iat_min_us.into());
        x.set(IatMaxUs, f.iat_max_us.into());
    }
    if f.iat_count >= 2 {
        x.set(IatStdUs, deviation(f.iat_count, f.iat_sum_us, f.iat_sq_us));
    }
    if k.proto == 6 {
        x.set(TcpSyn, f.syn.into());
        x.set(TcpRst, f.rst.into());
        x.set(TcpFin, f.fin.into());
        if f.syn_ns != 0 {
            x.set(TcpInitWindow, f.init_window.into());
        }
        if f.synack_us != 0 {
            x.set(SynSynackUs, f.synack_us.into());
        }
    }
    if f.ttl != 0 {
        x.set(Ttl, f.ttl.into());
    }
    // Zero means "known not to be TLS"; missing means "cannot tell".
    if f.hello == HELLO_NOT_TLS {
        x.set(TlsFlags, 0);
    }
    if let Some(t) = context.tls.filter(|t| t.first_ns == f.first_ns) {
        x.set(TlsFlags, t.flags.into());
        x.set(Ja4Bucket, t.ja4_bucket.into());
        if t.sni_len != NO_SNI {
            x.set(SniLen, t.sni_len.into());
            x.set(SniEntropyQ8, t.sni_entropy_q8.into());
        }
    }
    if let (Some(answered), false) = (context.dns_ns, inbound) {
        x.set(
            DnsAgeMs,
            big(e.trigger_ns.saturating_sub(answered) / 1_000_000),
        );
    }
    x.set(Checkpoint, e.checkpoint.into());
    x
}

fn big(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

/// Population standard deviation from count, sum and sum of squares.
fn deviation(n: u64, sum: u64, squares: u64) -> i64 {
    let (n, sum, squares) = (u128::from(n), u128::from(sum), u128::from(squares));
    big(((n * squares).saturating_sub(sum * sum) / (n * n)).isqrt() as u64)
}

/// Fixed public hash of the destination /24 or /48, so models work in any deployment.
fn net_bucket(ip: &[u8; 16]) -> i64 {
    let v4 = ip[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
    let prefix = if v4 { &ip[12..15] } else { &ip[..6] };
    (fnv(&[prefix]) % 1024) as i64
}

/// Addresses and ports as (protocol, source, destination), source = who opened the flow.
pub fn endpoints(k: &FlowKey, inbound: bool) -> [([u8; 16], u16); 2] {
    let (lan, remote) = ((k.lan, k.lan_port), (k.remote, k.remote_port));
    if inbound {
        [remote, lan]
    } else {
        [lan, remote]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::FlowState;
    use fw_model::abi::MISSING;

    fn event() -> Event {
        let mut key = FlowKey {
            lan_port: 50_000,
            remote_port: 443,
            proto: 6,
            ..Default::default()
        };
        key.lan[10..].copy_from_slice(&[0xff, 0xff, 10, 0, 0, 1]);
        key.remote[10..].copy_from_slice(&[0xff, 0xff, 203, 0, 113, 9]);
        let flow = FlowState {
            pkts: [1, 0],
            bytes: [74, 0],
            len_sq: [74 * 74, 0],
            ttl: 64,
            syn: 1,
            syn_ns: 5,
            ..Default::default()
        };
        Event {
            key,
            flow,
            checkpoint: 1,
            ..Default::default()
        }
    }
    fn get(e: &Event, f: Feature) -> i32 {
        vector(e, &Context::default()).ints()[f as usize]
    }

    #[test]
    fn unknown_values_are_missing_not_zero() {
        let e = event();
        for f in [LenMeanIn, LenStdOut, IatMeanUs, IatStdUs, SynSynackUs] {
            assert_eq!(get(&e, f), MISSING, "{}", f.name());
        }
        assert_eq!((get(&e, PktsIn), get(&e, TcpRst)), (0, 0)); // known to be zero
    }

    #[test]
    fn udp_has_no_tcp_features_and_icmp_no_ports() {
        let mut e = event();
        e.key.proto = 17;
        assert_eq!((get(&e, TcpSyn), get(&e, DstPort)), (MISSING, 443));
        e.key.proto = 1;
        assert_eq!(get(&e, DstPort), MISSING);
    }

    #[test]
    fn destination_is_the_side_that_was_called() {
        let mut e = event();
        assert_eq!(
            (get(&e, DstPort), get(&e, SrcPortClass), get(&e, Direction)),
            (443, 2, 0)
        );
        e.flow.inbound = 1;
        assert_eq!(
            (get(&e, DstPort), get(&e, SrcPortClass), get(&e, Direction)),
            (50_000, 0, 1)
        );
    }

    #[test]
    fn mean_and_deviation() {
        let mut e = event();
        e.flow.pkts[0] = 4; // lengths 100, 100, 200, 200
        e.flow.bytes[0] = 600;
        e.flow.len_sq[0] = 100_000;
        assert_eq!((get(&e, LenMeanOut), get(&e, LenStdOut)), (150, 50));
        assert_eq!(deviation(3, 9, 26), 0); // racy counters must not underflow
    }

    #[test]
    fn declared_features_match_what_is_produced() {
        let mut e = event();
        e.flow = FlowState {
            pkts: [5, 5],
            iat_count: 9,
            synack_us: 7,
            init_window: 1,
            ..e.flow
        };
        let context = Context {
            tls: Some(TlsInfo::default()),
            dns_ns: Some(0),
        };
        assert_eq!(vector(&e, &context).valid(), EXTRACTED);
    }

    #[test]
    fn tls_and_dns_belong_to_this_flow_only() {
        let mut e = event();
        e.trigger_ns = 5_000_000_000;
        let tls = TlsInfo {
            first_ns: 1,
            flags: 9,
            ja4_bucket: 77,
            sni_len: NO_SNI,
            sni_entropy_q8: 0,
        };
        let context = Context {
            tls: Some(tls),
            dns_ns: Some(3_000_000_000),
        };
        let get = |e: &Event, f: Feature| vector(e, &context).ints()[f as usize];
        assert_eq!((get(&e, Ja4Bucket), get(&e, DnsAgeMs)), (MISSING, 2000));
        e.flow.first_ns = 1;
        assert_eq!(
            (get(&e, Ja4Bucket), get(&e, TlsFlags), get(&e, SniLen)),
            (77, 9, MISSING)
        );
        e.flow.inbound = 1;
        assert_eq!(get(&e, DnsAgeMs), MISSING);
        e.flow = FlowState {
            hello: HELLO_NOT_TLS,
            ..Default::default()
        };
        assert_eq!((get(&e, TlsFlags), get(&e, Ja4Bucket)), (0, MISSING));
    }
}
