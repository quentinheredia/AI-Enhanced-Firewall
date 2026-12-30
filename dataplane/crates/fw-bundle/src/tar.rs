//! A deliberately small tar reader: exact file names in an exact order, regular files
//! only, no extensions, nothing written to disk.

use crate::Error;

const BLOCK: usize = 512;

/// Returns the contents of each file in `expected` (name, maximum size), or an error if
/// the archive differs from that list in any way.
pub fn read<'a>(mut data: &'a [u8], expected: &[(&str, usize)]) -> Result<Vec<&'a [u8]>, Error> {
    let mut files = Vec::with_capacity(expected.len());
    for &(name, max) in expected {
        let header = data
            .get(..BLOCK)
            .ok_or_else(|| format!("{name}: archive too short"))?;
        let field = |from: usize, len: usize| {
            let f = &header[from..from + len];
            &f[..f.iter().position(|b| *b == 0).unwrap_or(len)]
        };
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if octal(&header[148..156]) != Some(sum) {
            return Err(format!("{name}: bad header checksum"));
        }
        if field(0, 100) != name.as_bytes() || !field(345, 155).is_empty() {
            return Err(format!(
                "expected {name}, found {:?}",
                String::from_utf8_lossy(field(0, 100))
            ));
        }
        if !matches!(header[156], b'0' | 0) {
            return Err(format!("{name}: not a regular file"));
        }
        let size = octal(&header[124..136])
            .and_then(|s| usize::try_from(s).ok())
            .filter(|s| *s <= max)
            .ok_or_else(|| format!("{name}: larger than {max} bytes"))?;
        let padded = size.next_multiple_of(BLOCK);
        let body = data
            .get(BLOCK..BLOCK + padded)
            .ok_or_else(|| format!("{name}: truncated"))?;
        files.push(&body[..size]);
        data = &data[BLOCK + padded..];
    }
    if data.iter().any(|b| *b != 0) {
        return Err("unexpected data after the last file".into());
    }
    Ok(files)
}

fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?.trim_matches(['\0', ' ']);
    if !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None; // from_str_radix would accept a sign
    }
    u64::from_str_radix(text, 8).ok()
}

pub fn write(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, body) in files {
        let mut h = [0u8; BLOCK];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[108..115].copy_from_slice(b"0000000");
        h[116..123].copy_from_slice(b"0000000");
        h[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
        h[136..147].copy_from_slice(b"00000000000");
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\x0000");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        out.extend(h);
        out.extend(*body);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
    }
    out.extend([0; 2 * BLOCK]);
    out
}
