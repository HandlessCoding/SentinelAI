/// The caller obtains lexemes from a JSON parser; this does not define JSON grammar.
pub fn unsigned(raw: &str, max: u64) -> Option<u64> {
    if raw == "-0" {
        return Some(0);
    }
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok().filter(|&n| n <= max)
}

pub fn nanoseconds(raw: &str, duration: bool) -> Option<u64> {
    let (negative, body) = raw.strip_prefix('-').map_or((false, raw), |s| (true, s));
    let split = body.find(['e', 'E']);
    let (mantissa, exponent) = if let Some(pos) = split {
        (&body[..pos], body[pos + 1..].parse::<i64>().ok()?)
    } else {
        (body, 0)
    };
    if !(-999_999_999_999_999_999..=999_999_999_999_999_999).contains(&exponent) {
        return None;
    }
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut digits = whole.bytes().chain(fraction.bytes());
    let zeros = digits.clone().take_while(|&b| b == b'0').count();
    let len = whole.len() + fraction.len() - zeros;
    if len == 0 {
        return Some(0);
    }
    if negative {
        return None;
    }
    let pos = i64::try_from(whole.len()).ok()? + exponent + 9 - i64::try_from(zeros).ok()?;
    if pos <= 0 || pos > 19 {
        return None; // Positive number below 1 ns, or above the signed range.
    }
    let integral_digits = usize::try_from(pos).ok()?;
    for _ in 0..zeros {
        digits.next();
    }
    let mut ns = 0_u64;
    for _ in 0..integral_digits {
        ns = ns
            .checked_mul(10)?
            .checked_add(u64::from(digits.next().unwrap_or(b'0') - b'0'))?;
    }
    if digits.any(|digit| digit != b'0') {
        if !duration {
            return None;
        }
        ns = ns.checked_add(1)?;
    }
    (ns <= i64::MAX as u64).then_some(ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_precision_without_floats() {
        assert_eq!(
            nanoseconds("9223372036.854775807", false),
            Some(i64::MAX as u64)
        );
        assert_eq!(nanoseconds("9223372036.854775808", false), None);
        assert_eq!(nanoseconds("1.0000000001", false), None);
        assert_eq!(nanoseconds("1.0000000001", true), Some(1_000_000_001));
        assert_eq!(nanoseconds("0.0000000009", true), None);
        assert_eq!(nanoseconds("100e-11", false), Some(1));
        assert_eq!(nanoseconds("-0e-9999", true), Some(0));
        assert_eq!(nanoseconds("1e9999", true), None);
    }
}
