//! Reads the validity period of an X.509 certificate, and nothing else. Whether the
//! certificate is genuine is decided elsewhere.

/// `notBefore` and `notAfter` in Unix time.
pub fn validity(certificate: &[u8]) -> Option<(u64, u64)> {
    let (_, outer, _) = element(certificate)?;
    let (_, mut rest, _) = element(outer)?;
    if element(rest)?.0 == 0xa0 {
        rest = element(rest)?.2; // version
    }
    for _ in 0..3 {
        rest = element(rest)?.2; // serial number, signature algorithm, issuer
    }
    let (tag, period, _) = element(rest)?;
    let (from_tag, from, rest) = element(period)?;
    let (to_tag, to, _) = element(rest)?;
    (tag == 0x30).then_some((time(from_tag, from)?, time(to_tag, to)?))
}

/// One DER element: tag, contents, and what follows it.
fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, b) = b.split_first()?;
    let (length, b) = match first {
        0..=0x7f => (usize::from(first), b),
        0x81..=0x83 => {
            let (digits, b) = b.split_at_checked(usize::from(first & 0x7f))?;
            (digits.iter().fold(0, |n, d| n << 8 | usize::from(*d)), b)
        }
        _ => return None,
    };
    let (contents, rest) = b.split_at_checked(length)?;
    Some((tag, contents, rest))
}

/// `YYMMDDHHMMSSZ` (tag 0x17) or `YYYYMMDDHHMMSSZ` (tag 0x18).
fn time(tag: u8, text: &[u8]) -> Option<u64> {
    let digits = text.strip_suffix(b"Z")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |d: &[u8]| d.iter().fold(0, |n, c| n * 10 + u64::from(c - b'0'));
    let (year, rest) = match (tag, digits.len()) {
        (0x17, 12) => {
            let y = number(&digits[..2]);
            (if y < 50 { 2000 + y } else { 1900 + y }, &digits[2..])
        }
        (0x18, 14) => (number(&digits[..4]), &digits[4..]),
        _ => return None,
    };
    let part = |i: usize| number(&rest[2 * i..2 * i + 2]);
    let (month, day) = (part(0), part(1));
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days since 1970, counting years from March so that a leap day comes last.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    Some(days * 86_400 + part(2) * 3600 + part(3) * 60 + part(4))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(time(0x17, b"240229123456Z"), Some(1_709_210_096));
        assert_eq!(time(0x18, b"21000301000000Z"), Some(4_107_542_400));
        for bad in [
            &b"240229123456"[..],
            b"241329123456Z",
            b"24022912345Z",
            b"2402291234x6Z",
            b"",
        ] {
            assert_eq!(time(0x17, bad), None);
        }
    }

    #[test]
    fn damaged_certificates_are_not_a_problem() {
        let wrap = |tag: u8, b: &[u8]| [&[tag, b.len() as u8], b].concat();
        let period = [wrap(0x17, b"700101000001Z"), wrap(0x17, b"700101000002Z")].concat();
        let fields = [
            wrap(0xa0, &[2, 1, 2]),
            wrap(2, &[1]),
            wrap(0x30, &[]),
            wrap(0x30, &[]),
            wrap(0x30, &period),
        ];
        let good = wrap(0x30, &wrap(0x30, &fields.concat()));
        assert_eq!(validity(&good), Some((1, 2)));
        for i in 0..good.len() {
            validity(&good[..i]);
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[i] ^= 1 << bit;
                validity(&bad);
            }
        }
    }
}
