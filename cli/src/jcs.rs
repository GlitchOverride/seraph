//! Deterministic RFC 8785 JSON Canonicalization Scheme (JCS) matching Seraph's
//! TypeScript verifier (UTF-16 code-unit key sorting and ECMAScript §6.1.6.1.20
//! / RFC 8785 §3.2.2.3 IEEE-754 double number serialization).

use serde_json::Value;

fn compare_utf16(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

pub fn canonicalize(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

/// Formats a finite IEEE-754 `f64` using ECMAScript `Number::toString` / RFC 8785 §3.2.2.3.
fn format_es_number(val: f64, out: &mut String) -> Result<(), String> {
    if !val.is_finite() {
        return Err("Canonical JSON does not permit non-finite numbers".to_string());
    }
    if val == 0.0 {
        out.push('0');
        return Ok(());
    }
    let abs = if val.is_sign_negative() {
        out.push('-');
        -val
    } else {
        val
    };

    let raw = serde_json::to_string(&abs)
        .map_err(|err| format!("failed to format JSON number: {err}"))?;
    let (mantissa, base_exp) = match raw.find(['e', 'E']) {
        Some(pos) => {
            let exp: i32 = raw[pos + 1..]
                .parse()
                .map_err(|err| format!("failed to parse number exponent: {err}"))?;
            (&raw[..pos], exp)
        }
        None => (raw.as_str(), 0),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let combined = format!("{int_part}{frac_part}");
    let first_nz = combined
        .bytes()
        .position(|b| b != b'0')
        .ok_or_else(|| "unexpected zero mantissa for non-zero float".to_string())?;
    let last_nz = combined
        .bytes()
        .rposition(|b| b != b'0')
        .ok_or_else(|| "unexpected zero mantissa for non-zero float".to_string())?;
    let digits = &combined[first_nz..=last_nz];

    let int_len =
        i32::try_from(int_part.len()).map_err(|_| "number length overflow".to_string())?;
    let first_nz_i32 = i32::try_from(first_nz).map_err(|_| "number offset overflow".to_string())?;
    let k = i32::try_from(digits.len()).map_err(|_| "digit length overflow".to_string())?;
    let n = int_len - first_nz_i32 + base_exp;

    if k <= n && n <= 21 {
        out.push_str(digits);
        let zeros = usize::try_from(n - k).unwrap_or(0);
        for _ in 0..zeros {
            out.push('0');
        }
    } else if n > 0 && n <= 21 {
        let split = usize::try_from(n).unwrap_or(0);
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if n > -6 && n <= 0 {
        out.push_str("0.");
        let zeros = usize::try_from(-n).unwrap_or(0);
        for _ in 0..zeros {
            out.push('0');
        }
        out.push_str(digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let exp = n - 1;
        out.push('e');
        if exp >= 0 {
            out.push('+');
            out.push_str(&exp.to_string());
        } else {
            out.push_str(&exp.to_string());
        }
    }
    Ok(())
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(num) => {
            let val = num
                .as_f64()
                .ok_or_else(|| "Unsupported JSON number in canonicalization".to_string())?;
            format_es_number(val, out)?;
        }
        Value::String(text) => {
            let encoded = serde_json::to_string(text)
                .map_err(|err| format!("failed to format JSON string: {err}"))?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| compare_utf16(a, b));
            out.push('{');
            for (index, (key, val)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key)
                    .map_err(|err| format!("failed to format JSON key: {err}"))?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
