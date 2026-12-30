// SPDX-License-Identifier: ISC
//! DCR amount helpers. Decred amounts are integer *atoms*; 1 DCR = 10⁸ atoms.

use alloc::string::String;

/// Atoms per DCR.
pub const ATOMS_PER_DCR: i64 = 100_000_000;

/// Format an atom amount for display: `"1.2345 DCR"`, trailing zeros trimmed.
pub fn format_amount(atoms: i64) -> String {
    // Longest possible output is `i64::MIN`: "-92233720368.54775808 DCR" (25 B).
    let mut buf = [0u8; 32];
    let mut pos = 0usize;
    if atoms < 0 {
        buf[pos] = b'-';
        pos += 1;
    }

    let abs = atoms.unsigned_abs();
    let whole = abs / ATOMS_PER_DCR as u64;
    let frac = abs % ATOMS_PER_DCR as u64;

    if whole == 0 {
        buf[pos] = b'0';
        pos += 1;
    } else {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        let mut w = whole;
        while w > 0 {
            tmp[n] = b'0' + (w % 10) as u8;
            w /= 10;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            buf[pos] = tmp[n];
            pos += 1;
        }
    }

    if frac != 0 {
        buf[pos] = b'.';
        pos += 1;
        let mut frac_buf = [b'0'; 8];
        let mut f = frac;
        let mut idx = 8usize;
        while idx > 0 {
            idx -= 1;
            frac_buf[idx] = b'0' + (f % 10) as u8;
            f /= 10;
        }
        let mut end = 8usize;
        while end > 0 && frac_buf[end - 1] == b'0' {
            end -= 1;
        }
        buf[pos..pos + end].copy_from_slice(&frac_buf[..end]);
        pos += end;
    }

    buf[pos..pos + 4].copy_from_slice(b" DCR");
    pos += 4;

    let mut out = String::with_capacity(pos);
    out.push_str(core::str::from_utf8(&buf[..pos]).expect("ascii decimal"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_formatting() {
        assert_eq!(format_amount(0), "0 DCR");
        assert_eq!(format_amount(100_000_000), "1 DCR");
        assert_eq!(format_amount(-100_000_000), "-1 DCR");
        assert_eq!(format_amount(123_456_789), "1.23456789 DCR");
        assert_eq!(format_amount(120_000_000), "1.2 DCR");
        assert_eq!(format_amount(-50_000_000), "-0.5 DCR");
        assert_eq!(format_amount(1), "0.00000001 DCR");
        assert_eq!(format_amount(-1), "-0.00000001 DCR");
        assert_eq!(format_amount(100_000_001), "1.00000001 DCR");
        assert_eq!(format_amount(i64::MAX), "92233720368.54775807 DCR");
        assert_eq!(format_amount(i64::MIN), "-92233720368.54775808 DCR");
        let s = format_amount(123_456_789);
        assert_eq!(s.capacity(), s.len());
    }
}
