//! TLS ClientHello -> fingerprint (JA4) and server name statistics.

use crate::kernel::{TlsInfo, NO_SNI};
use crate::wire::{fnv, Reader};
use sha2::{Digest, Sha256};

pub const TLS: u32 = 1;
pub const QUIC: u32 = 2;
pub const ECH: u32 = 4;
pub const ALPN: u32 = 8;

/// Real clients send fewer than 100 of anything. Longer lists are not fingerprinted.
const MAX_LIST: usize = 256;

struct List {
    items: [u16; MAX_LIST],
    len: usize,
}

impl List {
    fn new() -> Self {
        Self {
            items: [0; MAX_LIST],
            len: 0,
        }
    }
    /// Leaves out GREASE values (0x0a0a, 0x1a1a, ...). None if the list is full.
    fn push(&mut self, v: u16) -> Option<()> {
        if v & 0x0f0f != 0x0a0a || v >> 8 != v & 0xff {
            *self.items.get_mut(self.len)? = v;
            self.len += 1;
        }
        Some(())
    }
    fn read(mut r: Reader) -> Option<Self> {
        let mut list = Self::new();
        while !r.is_empty() {
            list.push(r.u16()?)?;
        }
        Some(list)
    }
    fn get(&self) -> &[u16] {
        self.items.get(..self.len).unwrap_or_default()
    }
    fn sort(&mut self) {
        if let Some(s) = self.items.get_mut(..self.len) {
            s.sort_unstable();
        }
    }
}

/// `message` is the complete handshake message, with its 4-byte header.
pub fn parse(message: &[u8], quic: bool) -> Option<(TlsInfo, [u8; 36])> {
    let mut r = Reader::new(message);
    if r.u8()? != 1 {
        return None;
    }
    let n = r.u24()?;
    let mut r = Reader::new(r.take(n)?);
    let mut version = r.u16()?;
    r.take(32)?;
    r.block8()?;
    let mut ciphers = List::read(r.block16()?)?;
    r.block8()?;
    let mut extensions = List::new();
    let mut signatures = List::new();
    let (mut sni, mut has_sni, mut alpn, mut ech) = (None, false, None, false);
    let mut all = if r.is_empty() {
        Reader::new(&[])
    } else {
        r.block16()?
    };
    while !all.is_empty() {
        let (kind, mut body) = (all.u16()?, all.block16()?);
        extensions.push(kind)?;
        match kind {
            0x0000 => {
                has_sni = true;
                sni = server_name(body);
            }
            0x000d => signatures = List::read(body.block16()?)?,
            0x0010 => {
                alpn = body
                    .block16()?
                    .block8()
                    .map(|p| p.rest())
                    .filter(|p| !p.is_empty())
            }
            0x002b => {
                version = List::read(body.block8()?)?
                    .get()
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(version)
            }
            0xfe0d => ech = true,
            _ => {}
        }
    }

    let mut out = Text {
        text: [b'0'; 36],
        len: 0,
    };
    out.put(if quic { b"q" } else { b"t" });
    out.put(match version {
        0x0304 => b"13",
        0x0303 => b"12",
        0x0302 => b"11",
        0x0301 => b"10",
        0x0300 => b"s3",
        0x0002 => b"s2",
        _ => b"00",
    });
    out.put(if has_sni { b"d" } else { b"i" });
    for n in [ciphers.len, extensions.len] {
        let n = n.min(99) as u8;
        out.put(&[b'0' + n / 10, b'0' + n % 10]);
    }
    out.put(&alpn_code(alpn));
    out.put(b"_");
    ciphers.sort();
    out.put(&digest(ciphers.get().iter(), &[]));
    out.put(b"_");
    extensions.sort();
    let listed = extensions
        .get()
        .iter()
        .filter(|e| !matches!(e, 0x0000 | 0x0010));
    out.put(&digest(listed, signatures.get()));

    let flag = |on: bool, bit| if on { bit } else { 0 };
    let (sni_len, sni_entropy_q8) =
        sni.map_or((NO_SNI, 0), |s: &[u8]| (s.len() as u32, entropy_q8(s)));
    let info = TlsInfo {
        first_ns: 0,
        flags: TLS | flag(quic, QUIC) | flag(ech, ECH) | flag(alpn.is_some(), ALPN),
        ja4_bucket: (fnv(&[&out.text]) % 4096) as u32,
        sni_len,
        sni_entropy_q8,
    };
    Some((info, out.text))
}

fn server_name(mut body: Reader<'_>) -> Option<&[u8]> {
    let mut names = body.block16()?;
    while !names.is_empty() {
        let (kind, name) = (names.u8()?, names.block16()?.rest());
        if kind == 0 && !name.is_empty() {
            return Some(name);
        }
    }
    None
}

struct Text {
    text: [u8; 36],
    len: usize,
}
impl Text {
    fn put(&mut self, s: &[u8]) {
        for b in s {
            if let Some(t) = self.text.get_mut(self.len) {
                *t = *b;
                self.len += 1;
            }
        }
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex(b: u8) -> [u8; 2] {
    [HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]
}

/// First and last character of the first protocol, or of its hexadecimal form.
fn alpn_code(protocol: Option<&[u8]>) -> [u8; 2] {
    match protocol {
        Some([first, .., last]) | Some([first @ last]) => {
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                [*first, *last]
            } else {
                [hex(*first)[0], hex(*last)[1]]
            }
        }
        _ => *b"00",
    }
}

/// First 12 hex digits of SHA-256 over "aaaa,bbbb[_cccc,dddd]"; zeros for an empty list.
fn digest<'a>(list: impl Iterator<Item = &'a u16>, after: &[u16]) -> [u8; 12] {
    let mut sha = Sha256::new();
    let mut any = false;
    let mut add = |v: &u16, separator: Option<u8>| {
        if let Some(s) = separator {
            sha.update([s]);
        }
        let [hi, lo] = v.to_be_bytes();
        sha.update(hex(hi));
        sha.update(hex(lo));
    };
    for v in list {
        add(v, any.then_some(b','));
        any = true;
    }
    if !any {
        return [b'0'; 12];
    }
    for (i, v) in after.iter().enumerate() {
        add(v, Some(if i == 0 { b'_' } else { b',' }));
    }
    let hash = sha.finalize();
    let mut out = [b'0'; 12];
    for (o, b) in out.as_chunks_mut::<2>().0.iter_mut().zip(hash) {
        *o = hex(b);
    }
    out
}

/// log2(n) x 65536, truncated. Integer-only, so every sensor and the training code agree.
const LOG2_Q16: [u32; 256] = {
    let mut table = [0; 256];
    let mut n = 1;
    while n < 256 {
        let whole = (n as u32).ilog2();
        let mut x = (n as u64) << (30 - whole);
        let mut log = whole;
        let mut bit = 0;
        while bit < 16 {
            x = (x * x) >> 30;
            log <<= 1;
            if x >= 2 << 30 {
                x >>= 1;
                log |= 1;
            }
            bit += 1;
        }
        table[n] = log;
        n += 1;
    }
    table
};

/// Shannon entropy in bits per character x 256, ignoring case, over at most 255 characters.
fn entropy_q8(name: &[u8]) -> u32 {
    let mut counts = [0u8; 256];
    let mut n = 0u8;
    for b in name.iter().take(255) {
        counts[usize::from(b.to_ascii_lowercase())] += 1;
        n += 1;
    }
    if n == 0 {
        return 0;
    }
    let weighted = |c: u8| u64::from(c) * u64::from(LOG2_Q16[usize::from(c)]);
    let sum: u64 = counts.iter().map(|c| weighted(*c)).sum();
    ((weighted(n).saturating_sub(sum) / u64::from(n) + 128) >> 8) as u32
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn list(items: &[u16]) -> Vec<u8> {
        items.iter().flat_map(|v| v.to_be_bytes()).collect()
    }
    fn sized(body: &[u8]) -> Vec<u8> {
        [&(body.len() as u16).to_be_bytes(), body].concat()
    }
    /// The Chrome example in the JA4 specification, with GREASE added.
    pub fn chrome(sni: &[u8], padding: usize) -> Vec<u8> {
        let ciphers = [
            0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let signatures = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let mut e = Vec::new();
        for kind in [
            0x3a3a, 0x001b, 0, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023,
            0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015u16,
        ] {
            let body = match kind {
                0 => sized(&[&[0], &sized(sni)[..]].concat()),
                0x10 => sized(b"\x02h2\x08http/1.1"),
                0x0d => sized(&list(&signatures)),
                0x2b => [&[6], &list(&[0x5a5a, 0x0304, 0x0303])[..]].concat(),
                0x15 => vec![0; padding],
                _ => vec![],
            };
            e.extend(kind.to_be_bytes());
            e.extend(sized(&body));
        }
        let mut b = vec![3, 3];
        b.extend([7; 32]);
        b.push(0);
        b.extend(sized(&list(&ciphers)));
        b.extend([1, 0]);
        b.extend(sized(&e));
        let n = b.len();
        [&[1, 0, (n >> 8) as u8, n as u8], &b[..]].concat()
    }

    #[test]
    fn matches_the_published_ja4() {
        let (info, ja4) = parse(&chrome(b"example.com", 9), false).unwrap();
        assert_eq!(
            std::str::from_utf8(&ja4).unwrap(),
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );
        assert_eq!((info.flags, info.sni_len), (TLS | ALPN, 11));
        assert_eq!(parse(&chrome(b"example.com", 9), true).unwrap().1[0], b'q');
    }

    #[test]
    fn alpn_codes() {
        assert_eq!(&alpn_code(Some(b"h2")), b"h2");
        assert_eq!(&alpn_code(Some(b"http/1.1")), b"h1");
        assert_eq!(&alpn_code(Some(b"h")), b"hh");
        assert_eq!(&alpn_code(Some(b"\xab\xcd")), b"ad");
        assert_eq!(&alpn_code(None), b"00");
    }

    #[test]
    fn entropy_matches_floating_point() {
        for name in [
            &b"a"[..],
            b"aaaa",
            b"abcd",
            b"example.com",
            b"x7f3kq9z1m.badsite.net",
            &[b'q'; 300],
        ] {
            let n = name.len() as f64;
            let exact: f64 = (0..=255u8)
                .map(|b| name.iter().filter(|x| **x == b).count() as f64 / n)
                .filter(|p| *p > 0.0)
                .map(|p| -p * p.log2())
                .sum();
            assert!(
                (f64::from(entropy_q8(name)) - exact * 256.0).abs() <= 1.0,
                "{name:?}"
            );
        }
        assert_eq!(entropy_q8(b"EXAMPLE.com"), entropy_q8(b"example.COM"));
    }

    #[test]
    fn a_cut_or_oversized_hello_is_refused() {
        let whole = chrome(b"example.com", 9);
        assert!((0..whole.len()).all(|n| parse(&whole[..n], false).is_none()));
        let mut b = vec![3, 3];
        b.extend([0; 33]);
        b.extend(sized(&[0x13; 2 * (MAX_LIST + 1)]));
        b.extend([1, 0]);
        let n = b.len();
        assert!(parse(&[&[1, 0, (n >> 8) as u8, n as u8], &b[..]].concat(), false).is_none());
    }
}
