//! Addresses in DNS answers.

use crate::wire::Reader;

const MAX_ANSWERS: u16 = 64;

/// Calls `found` for each A and AAAA record of a successful answer. IPv4 is mapped into
/// IPv6. Stops at the first malformed or truncated record.
pub fn addresses(message: &[u8], mut found: impl FnMut([u8; 16])) -> Option<()> {
    let mut r = Reader::new(message);
    r.u16()?; // ID
    let flags = r.u16()?;
    let (questions, answers) = (r.u16()?, r.u16()?);
    r.u32()?;
    // Must be a response to a standard query, without an error.
    if flags & 0xf80f != 0x8000 || questions > 1 {
        return None;
    }
    for _ in 0..questions {
        skip_name(&mut r)?;
        r.u32()?;
    }
    for _ in 0..answers.min(MAX_ANSWERS) {
        skip_name(&mut r)?;
        let (kind, class) = (r.u16()?, r.u16()?);
        r.u32()?; // TTL
        let data = r.block16()?.rest();
        match (kind, class) {
            (1, 1) if data.len() == 4 => {
                let mut ip = [0; 16];
                ip[10] = 0xff;
                ip[11] = 0xff;
                ip[12..].copy_from_slice(data);
                found(ip);
            }
            (28, 1) => {
                if let Ok(ip) = data.try_into() {
                    found(ip);
                }
            }
            _ => {}
        }
    }
    Some(())
}

/// Compression pointers end a name and are not followed.
fn skip_name(r: &mut Reader) -> Option<()> {
    loop {
        match r.u8()? {
            0 => return Some(()),
            n @ 1..=63 => r.take(n.into())?,
            192.. => return r.u8().map(|_| ()),
            _ => return None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(flags: u16, records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut m = vec![0, 7];
        m.extend(flags.to_be_bytes());
        m.extend([0, 1, 0, records.len() as u8, 0, 0, 0, 0]);
        m.extend(b"\x07example\x03com\0\0\x01\0\x01");
        for (kind, data) in records {
            m.extend([0xc0, 12]);
            m.extend(kind.to_be_bytes());
            m.extend([0, 1, 0, 0, 0, 60]);
            m.extend((data.len() as u16).to_be_bytes());
            m.extend(*data);
        }
        m
    }
    fn found(m: &[u8]) -> Vec<[u8; 16]> {
        let mut v = Vec::new();
        addresses(m, |a| v.push(a));
        v
    }

    #[test]
    fn finds_addresses_behind_a_cname() {
        let m = answer(
            0x8180,
            &[
                (5, b"\x03www\xc0\x0c"),
                (1, &[192, 0, 2, 1]),
                (28, &[0x20; 16]),
            ],
        );
        assert_eq!(
            found(&m),
            [
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1],
                [0x20; 16]
            ]
        );
        // A truncated message still gives the records before the cut.
        assert_eq!(found(&m[..m.len() - 1]).len(), 1);
    }

    #[test]
    fn ignores_queries_errors_and_bad_lengths() {
        let ip: &[u8] = &[192, 0, 2, 1];
        for flags in [0x0100, 0x8183, 0xa180] {
            assert!(found(&answer(flags, &[(1, ip)])).is_empty());
        }
        assert!(found(&answer(0x8180, &[(1, &[1, 2, 3]), (28, ip)])).is_empty());
    }
}
