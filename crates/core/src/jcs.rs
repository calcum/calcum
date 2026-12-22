//! RFC 8785 JSON Canonicalization Scheme (JCS) writer and SHA-256 content hasher.
//!
//! Enforces UTF-16 code-unit property ordering (RFC 8785 Section 3.2.3),
//! strict JSON string escaping, and ECMAScript IEEE-754 number formatting
//! (RFC 8785 Section 3.2.2.3).

use crate::types::EvidenceBundle;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
mod finite;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    SerializeFailed(String),
    NonFiniteFloat,
}

/// Serialize any `Serialize` value to canonical RFC 8785 JCS UTF-8 bytes.
pub fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
    encode(&finite::value(value)?)
}

/// SPEC §5: omit only the top-level signature, not nulls or nested keys.
pub fn unsigned_evidence_jcs(ev: &EvidenceBundle) -> Result<Vec<u8>, JcsError> {
    let mut val = finite::value(ev)?;
    val.as_object_mut()
        .ok_or_else(|| JcsError::SerializeFailed("expected evidence object".into()))?
        .remove("signature");
    encode(&val)
}

fn encode(val: &Value) -> Result<Vec<u8>, JcsError> {
    let mut out = String::new();
    write_value(val, &mut out)?;
    Ok(out.into_bytes())
}

/// Compute `sha256:<64 lowercase hex>` over the RFC 8785 JCS bytes of `value`.
pub fn sha256_jcs<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let bytes = to_jcs_bytes(value)?;
    Ok(sha256_prefixed(&bytes))
}

/// Compute `sha256:<64 lowercase hex>` over raw bytes.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Compare two UTF-8 strings by their UTF-16 code units per RFC 8785 Section 3.2.3.
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => match ca.cmp(&cb) {
                Ordering::Equal => continue,
                ord => return ord,
            },
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        }
    }
}

fn write_value(val: &Value, out: &mut String) -> Result<(), JcsError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_es_f64(n.as_f64().ok_or(JcsError::NonFiniteFloat)?, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(ka, _), (kb, _)| cmp_utf16(ka, kb));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Format an IEEE-754 `f64` according to ECMAScript `Number::toString` (RFC 8785 Section 3.2.2.3).
pub fn write_es_f64(x: f64, out: &mut String) -> Result<(), JcsError> {
    if !x.is_finite() {
        return Err(JcsError::NonFiniteFloat);
    }
    if x == 0.0 {
        out.push('0');
        return Ok(());
    }
    let neg = x.is_sign_negative();
    let v = if neg { -x } else { x };
    if neg {
        out.push('-');
    }

    // Use ryu to obtain the exact shortest round-trip decimal representation,
    // then normalize into ECMAScript's (digits, decimal_exp) form.
    let mut buf = ryu::Buffer::new();
    let raw = buf.format_finite(v);
    let (digits, n) = parse_decimal_scientific(raw);
    let k = digits.len() as i32;

    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push_str(&format!("e{:+}", n - 1));
    }
    Ok(())
}

/// Parse a finite positive decimal string from `ryu` into `(significant_digits_without_trailing_zeros, n)`
/// such that value = 0.<digits> * 10^n (matching ECMAScript spec notation).
fn parse_decimal_scientific(s: &str) -> (String, i32) {
    let (mantissa, exp) = match s.find(['e', 'E']) {
        Some(idx) => {
            let e: i32 = s[idx + 1..].parse().expect("valid ryu exponent");
            (&s[..idx], e)
        }
        None => (s, 0),
    };

    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => (&mantissa[..idx], &mantissa[idx + 1..]),
        None => (mantissa, ""),
    };

    let mut combined = String::with_capacity(int_part.len() + frac_part.len());
    combined.push_str(int_part);
    combined.push_str(frac_part);

    let leading_zeros = combined.bytes().take_while(|&b| b == b'0').count();
    let trimmed = combined[leading_zeros..].trim_end_matches('0');
    let n = (int_part.len() as i32) - (leading_zeros as i32) + exp;
    (String::from(trimmed), n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_nested_nonfinite_before_conversion_and_uses_binary64() {
        assert_eq!(
            to_jcs_bytes(&Some([1.0, f64::NAN])),
            Err(JcsError::NonFiniteFloat)
        );
        assert_eq!(
            to_jcs_bytes(&(1, [f32::INFINITY])),
            Err(JcsError::NonFiniteFloat)
        );
        assert_eq!(
            to_jcs_bytes(&9007199254740993_u64).unwrap(),
            b"9007199254740992"
        );
        assert_eq!(
            sha256_jcs(&9007199254740993_u64),
            sha256_jcs(&9007199254740993.0_f64)
        );
    }

    #[test]
    fn rfc8785_numbers_golden() {
        let cases = [
            (0.0_f64, "0"),
            (-0.0_f64, "0"),
            (1.0_f64, "1"),
            (55.0_f64, "55"),
            (1e-6_f64, "0.000001"),
            (1e-7_f64, "1e-7"),
            (1.25e-7_f64, "1.25e-7"),
            (1e20_f64, "100000000000000000000"),
            (1e21_f64, "1e+21"),
            (1.25e21_f64, "1.25e+21"),
            (
                "333333333.33333329".parse::<f64>().unwrap(),
                "333333333.3333333",
            ),
            (1e30_f64, "1e+30"),
            (4.50_f64, "4.5"),
            (2e-3_f64, "0.002"),
            (0.000000000000000000000000001_f64, "1e-27"),
        ];
        for (input, expected) in cases {
            let mut out = String::new();
            write_es_f64(input, &mut out).unwrap();
            assert_eq!(out, expected, "failed on {input}");
        }
        assert_eq!(
            write_es_f64(f64::NAN, &mut String::new()),
            Err(JcsError::NonFiniteFloat)
        );
        assert_eq!(
            write_es_f64(f64::INFINITY, &mut String::new()),
            Err(JcsError::NonFiniteFloat)
        );
    }

    #[test]
    fn rfc8785_utf16_key_sorting_golden() {
        // RFC 8785 Section 3.2.3 sorting vector:
        // U+1F600 (surrogate pair D83D DE00) MUST sort BEFORE U+FB33 (FB33)!
        let val = json!({
            "\u{20ac}": "Euro Sign",
            "\r": "Carriage Return",
            "1": "One",
            "\u{0080}": "Control",
            "\u{f600}": "Private Use",
            "\u{1f600}": "Emoji",
            "\u{00f6}": "Latin Small Letter O With Diaeresis"
        });
        let got = String::from_utf8(to_jcs_bytes(&val).unwrap()).unwrap();
        let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{0080}\":\"Control\",\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji\",\"\u{f600}\":\"Private Use\"}";
        assert_eq!(got, expected);
    }

    #[test]
    fn rfc8785_object_hash_determinism() {
        let a = json!({"b": 1.0, "a": [true, null, -0.0]});
        let b = json!({"a": [true, null, 0], "b": 1});
        assert_eq!(to_jcs_bytes(&a).unwrap(), to_jcs_bytes(&b).unwrap());
        assert_eq!(sha256_jcs(&a).unwrap(), sha256_jcs(&b).unwrap());
    }

    #[test]
    fn serde_json_float_roundtrip_preserves_jcs_signature_bytes() {
        // Real QE 7.2 smearing_ts_ev value where serde_json without `float_roundtrip`
        // loses 1 ULP (-5.9153597266560555e-16 -> -5.915359726656055e-16) and breaks signatures.
        let raw = r#"{"smearing_ts_ev":-5.9153597266560555e-16}"#;
        let parsed: Value = serde_json::from_str(raw).unwrap();
        let reencoded = String::from_utf8(to_jcs_bytes(&parsed).unwrap()).unwrap();
        assert_eq!(reencoded, raw);
    }
}
