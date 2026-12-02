//! Deterministic RFC 8785-compatible JSON Canonicalization Scheme (JCS)
//! matching Seraph's TypeScript verifier (UTF-16 code-unit key sorting).

use serde_json::Value;

fn compare_utf16(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

pub fn canonicalize(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(num) => {
            if let Some(val) = num.as_i64() {
                out.push_str(&val.to_string());
            } else if let Some(val) = num.as_u64() {
                out.push_str(&val.to_string());
            } else if let Some(val) = num.as_f64() {
                if !val.is_finite() {
                    return Err("Canonical JSON does not permit non-finite numbers".to_string());
                }
                if val == 0.0 {
                    out.push('0');
                } else {
                    let encoded = serde_json::to_string(&val)
                        .map_err(|err| format!("failed to format JSON number: {err}"))?;
                    out.push_str(&encoded);
                }
            } else {
                return Err("Unsupported JSON number in canonicalization".to_string());
            }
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
