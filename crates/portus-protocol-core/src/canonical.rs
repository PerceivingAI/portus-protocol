//! RFC 8785 (JCS) deterministic JSON canonicalization and strict canonical base64url.

use std::cmp::Ordering;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;

use crate::errors::CoreError;

/// Compares two strings lexicographically by UTF-16 code units, as required by RFC 8785 Section 3.2.3.
#[must_use]
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => match ca.cmp(&cb) {
                Ordering::Equal => {}
                ord => return ord,
            },
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
}

/// Formats a finite `f64` according to ECMA-262 Section 7.1.12.1 / RFC 8785 Section 3.2.2.3.
///
/// # Errors
/// Returns `CoreError::Canonicalization` if `value` is `NaN`, `Infinity`, or `-Infinity`.
pub fn canonicalize_f64(value: f64) -> Result<String, CoreError> {
    if !value.is_finite() {
        return Err(CoreError::Canonicalization(
            "RFC 8785 canonicalization does not allow non-finite numbers (NaN or Infinity)."
                .to_owned(),
        ));
    }
    if value == 0.0 {
        return Ok("0".to_owned());
    }

    let negative = value.is_sign_negative();
    let abs_val = value.abs();

    // Use ryu to obtain the shortest exact decimal representation.
    let mut buf = ryu::Buffer::new();
    let raw = buf.format_finite(abs_val);

    // Parse ryu's output into significant digits and base-10 exponent `n`
    // such that value = 0.<digits> * 10^n (matching ECMA-262 notation: s * 10^(n - k)).
    let (digits, n) = parse_ryu_decimal(raw);
    let k = i32::try_from(digits.len()).unwrap_or(0);

    let mut out = String::with_capacity(32);
    if negative {
        out.push('-');
    }

    if k <= n && n <= 21 {
        // Case 1: integer with trailing zeros, e.g. 1e20 -> "100000000000000000000"
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        // Case 2: decimal point inside digits, e.g. 12.34
        let split = usize::try_from(n).unwrap_or(0);
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        // Case 3: small fixed decimal, e.g. 0.000001
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if k == 1 {
        // Case 4: single digit in scientific notation, e.g. 1e+21, 1e-7
        out.push_str(&digits);
        out.push('e');
        let exp = n - 1;
        if exp >= 0 {
            out.push('+');
        }
        out.push_str(&exp.to_string());
    } else {
        // Case 5: multiple digits in scientific notation, e.g. 1.23e+21
        out.push_str(&digits[..1]);
        out.push('.');
        out.push_str(&digits[1..]);
        out.push('e');
        let exp = n - 1;
        if exp >= 0 {
            out.push('+');
        }
        out.push_str(&exp.to_string());
    }

    Ok(out)
}

/// Parses a finite positive `ryu` formatted decimal string (e.g. `"1.5"`, `"1e21"`, `"0.000001"`,
/// `"100.0"`) into `(significant_digits_without_trailing_zeros, n)` where `val = 0.<digits> * 10^n`.
fn parse_ryu_decimal(raw: &str) -> (String, i32) {
    let (mantissa, exp): (&str, i32) = match raw.find(['e', 'E']) {
        Some(idx) => {
            let e = raw[idx + 1..].parse::<i32>().unwrap_or(0);
            (&raw[..idx], e)
        }
        None => (raw, 0),
    };

    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => (&mantissa[..idx], &mantissa[idx + 1..]),
        None => (mantissa, ""),
    };

    // Combine all digits and compute exponent relative to first non-zero digit.
    let combined = format!("{int_part}{frac_part}");
    let int_len = i32::try_from(int_part.len()).unwrap_or(0);

    let first_nonzero = combined.bytes().position(|b| b != b'0').unwrap_or(0);
    let trimmed_leading = &combined[first_nonzero..];
    let trimmed = trimmed_leading.trim_end_matches('0');
    let digits = if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    };

    let n = int_len - i32::try_from(first_nonzero).unwrap_or(0) + exp;
    (digits, n)
}

/// Escapes a JSON string per RFC 8785 Section 3.2.2.2 (matching `JSON.stringify`).
fn write_canonical_string(s: &str, out: &mut String) {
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
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical_value(value: &Value, out: &mut String) -> Result<(), CoreError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                // Fast path: integers within exact IEEE-754 double range (-2^53..=2^53)
                // and up to 20 digits serialize directly; larger integers go through ES6 f64 formatting.
                if (-9_007_199_254_740_991_i64..=9_007_199_254_740_991_i64).contains(&i) {
                    out.push_str(&i.to_string());
                } else {
                    let f = num.as_f64().ok_or_else(|| {
                        CoreError::Canonicalization(
                            "RFC 8785 canonicalization does not allow non-finite numbers (NaN or Infinity)."
                                .to_owned(),
                        )
                    })?;
                    out.push_str(&canonicalize_f64(f)?);
                }
            } else if let Some(u) = num.as_u64() {
                if u <= 9_007_199_254_740_991_u64 {
                    out.push_str(&u.to_string());
                } else {
                    let f = num.as_f64().ok_or_else(|| {
                        CoreError::Canonicalization(
                            "RFC 8785 canonicalization does not allow non-finite numbers (NaN or Infinity)."
                                .to_owned(),
                        )
                    })?;
                    out.push_str(&canonicalize_f64(f)?);
                }
            } else {
                let f = num.as_f64().ok_or_else(|| {
                    CoreError::Canonicalization(
                        "RFC 8785 canonicalization does not allow non-finite numbers (NaN or Infinity)."
                            .to_owned(),
                    )
                })?;
                out.push_str(&canonicalize_f64(f)?);
            }
        }
        Value::String(s) => write_canonical_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_by(|a, b| cmp_utf16(a, b));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_string(key, out);
                out.push(':');
                if let Some(val) = map.get(*key) {
                    write_canonical_value(val, out)?;
                }
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Serializes a `serde_json::Value` into deterministic RFC 8785 (JCS) canonical JSON.
///
/// # Errors
/// Returns `CoreError::Canonicalization` if any numeric value is non-finite.
pub fn canonicalize_json(value: &Value) -> Result<String, CoreError> {
    let mut out = String::with_capacity(128);
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

/// Serializes any `Serialize` type into deterministic RFC 8785 (JCS) canonical JSON.
///
/// # Errors
/// Returns `CoreError::Canonicalization` if serialization fails or encounters non-finite numbers.
pub fn canonicalize_serializable<T: serde::Serialize>(value: &T) -> Result<String, CoreError> {
    let json = serde_json::to_value(value)
        .map_err(|e| CoreError::Canonicalization(format!("Failed to serialize value: {e}")))?;
    canonicalize_json(&json)
}

/// Encodes raw bytes as canonical unpadded base64url (RFC 4648 Section 5).
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes a canonical unpadded base64url string strictly.
/// Rejects padding (`=`), whitespace, non-base64url alphabets (`+`, `/`), and non-zero trailing bits.
///
/// # Errors
/// Returns `CoreError::Base64Url` if the input is not strictly canonical unpadded base64url.
pub fn decode_base64url_strict(input: &str) -> Result<Vec<u8>, CoreError> {
    if input.is_empty() {
        return Err(CoreError::Base64Url(
            "Base64url input must not be empty.".to_owned(),
        ));
    }
    if !input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::Base64Url(
            "Base64url input contains invalid characters.".to_owned(),
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| CoreError::Base64Url(format!("Invalid base64url encoding: {e}")))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != input {
        return Err(CoreError::Base64Url(
            "Non-canonical base64url encoding (trailing bits or padding).".to_owned(),
        ));
    }
    Ok(decoded)
}

/// Decodes a canonical 3,309-byte ML-DSA-65 signature encoded as a 4,412-character unpadded base64url string.
///
/// # Errors
/// Returns `CoreError::Base64Url` if the signature is not 4,412 canonical base64url characters decoding to 3,309 bytes.
pub fn decode_base64url_signature(
    signature: &str,
) -> Result<Box<[u8; crate::did::ML_DSA_65_SIGNATURE_LEN]>, CoreError> {
    if signature.len() != crate::did::ML_DSA_65_SIGNATURE_B64URL_LEN {
        return Err(CoreError::Base64Url(format!(
            "Invalid ML-DSA-65 base64url signature length: expected {}, got {}.",
            crate::did::ML_DSA_65_SIGNATURE_B64URL_LEN,
            signature.len()
        )));
    }
    let bytes = decode_base64url_strict(signature)?;
    let arr: Box<[u8; crate::did::ML_DSA_65_SIGNATURE_LEN]> = bytes
        .into_boxed_slice()
        .try_into()
        .map_err(|_| {
            CoreError::Base64Url(format!(
                "Decoded ML-DSA-65 signature must be exactly {} bytes.",
                crate::did::ML_DSA_65_SIGNATURE_LEN
            ))
        })?;
    Ok(arr)
}
