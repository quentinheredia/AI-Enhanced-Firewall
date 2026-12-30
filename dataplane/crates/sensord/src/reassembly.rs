//! Puts a ClientHello back together from TCP segments or QUIC CRYPTO frames. All memory is
//! allocated at start; when it runs out, the least recently used flow loses its place.

use crate::kernel::{FlowKey, TlsInfo};
use crate::{hello, quic};

pub const MAX_HELLO: usize = 8192;
const SLOTS: usize = 256;

struct Slot {
    key: FlowKey,
    first_ns: u64,
    used: u64,
    done: bool,
    keys: Option<quic::Keys>,
    bytes: [u8; MAX_HELLO],
    have: [u64; MAX_HELLO / 64],
}

impl Slot {
    /// Bytes already present win over later copies.
    fn insert(&mut self, offset: usize, data: &[u8]) {
        for (i, b) in (offset..MAX_HELLO).zip(data) {
            let bit = 1 << (i % 64);
            if self.have[i / 64] & bit == 0 {
                self.have[i / 64] |= bit;
                self.bytes[i] = *b;
            }
        }
    }
    fn prefix(&self) -> &[u8] {
        let full = self.have.iter().take_while(|w| **w == u64::MAX).count();
        let extra = self
            .have
            .get(full)
            .map_or(0, |w| w.trailing_ones() as usize);
        &self.bytes[..full * 64 + extra]
    }
}

pub struct Reassembler {
    slots: Vec<Slot>,
    clock: u64,
    scratch: Box<[u8; MAX_HELLO]>,
}

impl Default for Reassembler {
    fn default() -> Self {
        let empty = || Slot {
            key: FlowKey::default(),
            first_ns: 0,
            used: 0,
            done: true,
            keys: None,
            bytes: [0; MAX_HELLO],
            have: [0; MAX_HELLO / 64],
        };
        Self {
            slots: (0..SLOTS).map(|_| empty()).collect(),
            clock: 0,
            scratch: Box::new([0; MAX_HELLO]),
        }
    }
}

impl Reassembler {
    fn slot(&mut self, key: &FlowKey, first_ns: u64) -> &mut Slot {
        self.clock += 1;
        let found = self
            .slots
            .iter()
            .position(|s| s.first_ns == first_ns && s.key == *key);
        let i = found.unwrap_or_else(|| {
            let oldest = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.used)
                .map_or(0, |(i, _)| i);
            let s = &mut self.slots[oldest];
            (s.key, s.first_ns, s.done, s.keys) = (*key, first_ns, false, None);
            s.have.fill(0);
            oldest
        });
        self.slots[i].used = self.clock;
        &mut self.slots[i]
    }

    /// `offset` counts from the client's first byte. Returns the result once per flow.
    pub fn tcp(
        &mut self,
        key: &FlowKey,
        first_ns: u64,
        offset: usize,
        data: &[u8],
    ) -> Option<TlsInfo> {
        let slot = self.slot(key, first_ns);
        if slot.done {
            return None;
        }
        slot.insert(offset, data);
        let i = self
            .slots
            .iter()
            .position(|s| s.first_ns == first_ns && s.key == *key)?;
        let length = strip_records(self.slots[i].prefix(), &mut self.scratch);
        let info = complete(self.scratch.get(..length)?, false, first_ns);
        self.slots[i].done = info.is_some();
        info
    }

    pub fn quic(&mut self, key: &FlowKey, first_ns: u64, datagram: &[u8]) -> Option<TlsInfo> {
        let n = datagram.len().min(MAX_HELLO);
        let mut copy = [0; MAX_HELLO];
        copy[..n].copy_from_slice(&datagram[..n]);
        let slot = self.slot(key, first_ns);
        if slot.done {
            return None;
        }
        let mut keys = slot.keys;
        quic::crypto_frames(&mut copy[..n], &mut keys, |offset, data| {
            if let Ok(offset) = usize::try_from(offset) {
                slot.insert(offset, data);
            }
        });
        slot.keys = keys;
        let info = complete(slot.prefix(), true, first_ns);
        slot.done = info.is_some();
        info
    }
}

fn complete(handshake: &[u8], quic: bool, first_ns: u64) -> Option<TlsInfo> {
    hello::parse(handshake, quic).map(|(info, _)| TlsInfo { first_ns, ..info })
}

/// Joins the contents of handshake records; a ClientHello may be split over several.
fn strip_records(stream: &[u8], out: &mut [u8; MAX_HELLO]) -> usize {
    let (mut at, mut length) = (0, 0);
    while let Some([0x16, 3, _, hi, lo]) = stream.get(at..at + 5) {
        let size = usize::from(u16::from_be_bytes([*hi, *lo]));
        let body = &stream[at + 5..];
        let body = &body[..size.min(body.len())];
        // The stream is no longer than `out`, and headers only make it shorter.
        out[length..length + body.len()].copy_from_slice(body);
        length += body.len();
        at += 5 + size;
    }
    length
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hello::tests::chrome;
    use crate::quic::tests::initial;

    fn records(message: &[u8], size: usize) -> Vec<u8> {
        message
            .chunks(size)
            .flat_map(|c| [&[0x16, 3, 1, (c.len() >> 8) as u8, c.len() as u8], c].concat())
            .collect()
    }
    fn key(n: u16) -> FlowKey {
        FlowKey {
            lan_port: n,
            ..Default::default()
        }
    }

    #[test]
    fn segments_in_any_order_and_split_records() {
        let whole = chrome(b"example.com", 1800); // larger than one packet, like post-quantum hellos
        let expected = Some(TlsInfo {
            first_ns: 9,
            ..hello::parse(&whole, false).unwrap().0
        });
        for record in [100, 5000] {
            let stream = records(&whole, record);
            let mut r = Reassembler::default();
            let parts: Vec<_> = stream
                .chunks(700)
                .enumerate()
                .map(|(i, c)| (i * 700, c))
                .collect();
            let (last, first) = parts.split_first().unwrap();
            for (offset, data) in first.iter().rev() {
                assert_eq!(r.tcp(&key(1), 9, *offset, data), None);
            }
            assert_eq!(r.tcp(&key(1), 9, last.0, last.1), expected);
            assert_eq!(r.tcp(&key(1), 9, last.0, last.1), None, "reported once");
        }
    }

    #[test]
    fn quic_frames_scattered_over_two_datagrams() {
        let whole = chrome(b"example.com", 900);
        let (a, b) = whole.split_at(600);
        let one = initial(false, b"12345678", 0, &[(700, &b[100..]), (0, &a[..50])]);
        let two = initial(false, b"12345678", 1, &[(50, &a[50..]), (600, &b[..100])]);
        let mut r = Reassembler::default();
        assert_eq!(r.quic(&key(1), 9, &one), None);
        let info = r.quic(&key(1), 9, &two).unwrap();
        assert_eq!(
            (info.flags, info.sni_len),
            (hello::TLS | hello::QUIC | hello::ALPN, 11)
        );
    }

    #[test]
    fn a_reused_port_starts_again_and_floods_only_evict() {
        let stream = records(&chrome(b"example.com", 0), 5000);
        let mut r = Reassembler::default();
        assert!(r.tcp(&key(1), 1, 0, &stream).is_some());
        assert!(r.tcp(&key(1), 2, 0, &stream).is_some());
        r.tcp(&key(2), 3, 0, &stream[..50]);
        for i in 0..1000 {
            r.tcp(&key(i), 100 + u64::from(i), 0, &stream[..50]);
        }
        assert_eq!(r.tcp(&key(2), 3, 50, &stream[50..]), None);
        assert!(r.tcp(&key(3), 5, 0, &stream).is_some());
    }

    /// Release builds abort on panic, so hostile input must never cause one.
    #[test]
    fn hostile_input_never_panics() {
        let hello = chrome(b"example.com", 40);
        let stream = records(&hello, 200);
        let mut dns = vec![0, 7, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        dns.extend(
            b"\x03www\x03com\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\x09\0\x04\x01\x02\x03\x04",
        );
        let mut seed = 1u64;
        let mut random = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };
        let mut r = Reassembler::default();
        for i in 0..60_000u64 {
            let mut damage = |b: &[u8]| {
                let mut b = b.to_vec();
                for _ in 0..random() % 4 + 1 {
                    let at = random() % b.len();
                    b[at] = [0, 0xff, 0x7f, random() as u8][random() % 4];
                }
                b.truncate(random() % (b.len() + 1));
                b
            };
            r.tcp(&key(1), i, 0, &damage(&stream));
            r.tcp(&key(1), i, 8000, &damage(&stream));
            let _ = hello::parse(&damage(&hello), true);
            let _ = crate::dns::addresses(&damage(&dns), |_| ());
            if i % 20 == 0 {
                // Damaged frames under a valid signature, and a damaged packet.
                let inner = damage(&hello);
                let offset = [0, 5, 8190, 9000][(i / 20 % 4) as usize];
                let p = initial(i % 40 == 0, b"12345678", 0, &[(offset, &inner)]);
                r.quic(&key(2), i, &p);
                r.quic(&key(3), i, &damage(&p));
            }
        }
    }
}
