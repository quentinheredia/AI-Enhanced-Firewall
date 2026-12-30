//! Opens QUIC client Initial packets (RFC 9001, RFC 9369). Their keys come from a public
//! connection ID, so any observer can read them; nothing later in the connection can be.

use crate::wire::Reader;
use aes_gcm::aes::cipher::BlockEncrypt;
use aes_gcm::aes::Aes128;
use aes_gcm::{AeadInPlace, Aes128Gcm, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;

struct Version {
    salt: [u8; 20],
    initial: u8,
    retry: u8,
    labels: [&'static [u8]; 3],
}

const V1: Version = Version {
    salt: [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ],
    initial: 0,
    retry: 3,
    labels: [b"quic key", b"quic iv", b"quic hp"],
};
const V2: Version = Version {
    salt: [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ],
    initial: 1,
    retry: 0,
    labels: [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"],
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn expand(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) {
    let head = [0, out.len() as u8, 6 + label.len() as u8];
    // Fails only for outputs above 8160 bytes.
    let _ = prk.expand_multi_info(&[&head, b"tls13 ", label, &[0]], out);
}

impl Keys {
    fn new(v: &Version, dcid: &[u8]) -> Self {
        let mut secret = [0; 32];
        expand(&Hkdf::new(Some(&v.salt), dcid), b"client in", &mut secret);
        // from_prk refuses only keys shorter than 32 bytes.
        let mut k = Self {
            key: [0; 16],
            iv: [0; 12],
            hp: [0; 16],
        };
        if let Ok(prk) = Hkdf::from_prk(&secret) {
            expand(&prk, v.labels[0], &mut k.key);
            expand(&prk, v.labels[1], &mut k.iv);
            expand(&prk, v.labels[2], &mut k.hp);
        }
        k
    }

    /// Decrypts in place and returns the frames. `number` is the offset of the packet
    /// number. The packet is unchanged if the keys do not fit.
    fn open<'a>(&self, packet: &'a mut [u8], number: usize) -> Option<&'a [u8]> {
        let sample: [u8; 16] = packet.get(number + 4..number + 20)?.try_into().ok()?;
        let mut mask = sample.into();
        Aes128::new(&self.hp.into()).encrypt_block(&mut mask);
        let first = *packet.first()? ^ mask[0] & 0x0f;
        let size = usize::from(first & 3) + 1;

        let mut header = [0u8; 5];
        header[0] = *packet.first()?;
        header[1..].copy_from_slice(packet.get(number..number + 4)?);
        *packet.first_mut()? = first;
        let mut nonce = self.iv;
        for i in 0..size {
            let b = packet.get_mut(number + i)?;
            *b ^= mask[1 + i];
            // Initial packet numbers are tiny, so the short form is the full number.
            nonce[12 - size + i] ^= *b;
        }

        let body_at = number + size;
        let tag_at = packet.len().checked_sub(16).filter(|t| *t >= body_at)?;
        let tag: [u8; 16] = packet.get(tag_at..)?.try_into().ok()?;
        let (aad, body) = packet.get_mut(..tag_at)?.split_at_mut_checked(body_at)?;
        let ok = Aes128Gcm::new(&self.key.into())
            .decrypt_in_place_detached(&nonce.into(), aad, body, &tag.into())
            .is_ok();
        if !ok {
            *packet.first_mut()? = header[0];
            packet
                .get_mut(number..number + 4)?
                .copy_from_slice(&header[1..]);
            return None;
        }
        packet.get(body_at..tag_at)
    }
}

/// Reports every CRYPTO frame (offset, data) of the Initial packets in one datagram.
/// `keys` is remembered between datagrams of one flow. The datagram is overwritten.
pub fn crypto_frames(
    datagram: &mut [u8],
    keys: &mut Option<Keys>,
    mut found: impl FnMut(u64, &[u8]),
) {
    let mut at = 0;
    while let Some(n) = datagram
        .get_mut(at..)
        .and_then(|d| packet(d, keys, &mut found))
    {
        at += n;
    }
}

/// Handles one packet and returns its size.
fn packet(
    data: &mut [u8],
    keys: &mut Option<Keys>,
    found: &mut impl FnMut(u64, &[u8]),
) -> Option<usize> {
    let mut r = Reader::new(data);
    let first = r.u8()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let v = match r.u32()? {
        1 => &V1,
        0x6b33_43cf => &V2,
        _ => return None,
    };
    let dcid = r.block8()?.rest();
    if dcid.len() > 20 {
        return None;
    }
    r.block8()?;
    let kind = first >> 4 & 3;
    if kind == v.retry {
        return None;
    }
    if kind == v.initial {
        let token = r.varint()?;
        r.take(usize::try_from(token).ok()?)?;
    }
    let length = usize::try_from(r.varint()?).ok()?;
    let number = r.pos();
    r.take(length)?;
    let end = r.pos();
    if kind != v.initial {
        return Some(end);
    }

    // The keys follow the client's first connection ID, or the new one after a Retry.
    let fresh = Keys::new(v, dcid);
    let packet = data.get_mut(..end)?;
    let used = [keys.unwrap_or(fresh), fresh]
        .into_iter()
        .find(|k| k.open(packet, number).is_some());
    let Some(used) = used else { return Some(end) };
    *keys = Some(used);
    let size = usize::from(*packet.first()? & 3) + 1;
    frames(packet.get(number + size..end.checked_sub(16)?)?, found);
    Some(end)
}

fn frames(data: &[u8], found: &mut impl FnMut(u64, &[u8])) -> Option<()> {
    let mut r = Reader::new(data);
    while !r.is_empty() {
        match r.varint()? {
            0 | 1 => {}
            kind @ (2 | 3) => {
                r.varint()?;
                r.varint()?;
                let ranges = r.varint()?;
                r.varint()?;
                for _ in 0..ranges {
                    r.varint()?;
                    r.varint()?;
                }
                if kind == 3 {
                    for _ in 0..3 {
                        r.varint()?;
                    }
                }
            }
            6 => {
                let offset = r.varint()?;
                let length = usize::try_from(r.varint()?).ok()?;
                found(offset, r.take(length)?);
            }
            _ => return None,
        }
    }
    Some(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use fw_bundle::unhex;

    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    #[test]
    fn keys_match_the_rfc_examples() {
        let keys = |key, iv, hp| Keys {
            key: unhex(key).unwrap(),
            iv: unhex(iv).unwrap(),
            hp: unhex(hp).unwrap(),
        };
        assert_eq!(
            Keys::new(&V1, &DCID),
            keys(
                "1f369613dd76d5467730efcbe3b1a22d",
                "fa044b2f42a3fd3b46fb255c",
                "9f50449e04a0e810283a1e9933adedd2"
            )
        );
        assert_eq!(
            Keys::new(&V2, &DCID),
            keys(
                "8b1a0bc121284290a29e0971b5cd045d",
                "91f73e2351d8fa91660e909f",
                "45b95e15235d6f45a6b19cbcb0294ba9"
            )
        );
    }

    /// Builds a protected client Initial that carries the given CRYPTO frames.
    pub fn initial(v2: bool, dcid: &[u8], number: u8, frames: &[(usize, &[u8])]) -> Vec<u8> {
        let v = if v2 { &V2 } else { &V1 };
        let mut body = vec![1];
        for (offset, data) in frames {
            body.push(6);
            for n in [*offset, data.len()] {
                body.extend((n as u16 | 0x4000).to_be_bytes());
            }
            body.extend(*data);
        }
        body.resize(body.len().max(1100), 0);
        let mut p = vec![0xc0 | v.initial << 4];
        p.extend(if v2 {
            [0x6b, 0x33, 0x43, 0xcf]
        } else {
            [0, 0, 0, 1]
        });
        p.push(dcid.len() as u8);
        p.extend(dcid);
        p.extend([0, 0]);
        p.extend(((1 + body.len() + 16) as u16 | 0x4000).to_be_bytes());
        let at = p.len();
        p.push(number);
        let k = Keys::new(v, dcid);
        let mut nonce = k.iv;
        nonce[11] ^= number;
        let tag = Aes128Gcm::new(&k.key.into())
            .encrypt_in_place_detached(&nonce.into(), &p, &mut body)
            .unwrap();
        p.extend(body);
        p.extend(tag);
        let sample: [u8; 16] = p[at + 4..at + 20].try_into().unwrap();
        let mut mask = sample.into();
        Aes128::new(&k.hp.into()).encrypt_block(&mut mask);
        p[0] ^= mask[0] & 0x0f;
        p[at] ^= mask[1];
        p
    }

    fn read(p: &mut [u8], keys: &mut Option<Keys>) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        crypto_frames(p, keys, |o, d| out.push((o, d.to_vec())));
        out
    }

    #[test]
    fn opens_both_versions_and_coalesced_packets() {
        for v2 in [false, true] {
            let mut two = [
                initial(v2, &DCID, 0, &[(5, b"later")]),
                initial(v2, &DCID, 1, &[(0, b"first")]),
            ]
            .concat();
            assert_eq!(
                read(&mut two, &mut None),
                [(5, b"later".to_vec()), (0, b"first".to_vec())]
            );
        }
    }

    #[test]
    fn a_changed_byte_yields_nothing_and_a_new_id_is_tried() {
        let good = initial(false, &DCID, 0, &[(0, b"hello")]);
        for i in [0, 8, 40, good.len() - 1] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(read(&mut bad, &mut None).is_empty(), "byte {i}");
        }
        let mut keys = None;
        read(&mut good.clone(), &mut keys);
        let mut after_retry = initial(false, b"another id", 1, &[(0, b"again")]);
        assert_eq!(read(&mut after_retry, &mut keys).len(), 1);
    }
}
