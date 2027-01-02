//! `JCS-Ket-v1` canonical JSON serialization, strict duplicate-key/number parsing,
//! and canonical hex/Base64 primitive validation (`docs/change-sets/spec-v1.md` §3).

use super::{ChangeSetError, ChangeSetErrorCode};
use crate::{fast_sha512, ActorKeyPair};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use fips204::ml_dsa_87;
use serde::de::{DeserializeOwned, DeserializeSeed, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;
use std::fmt;

/// Inclusive safe JSON integer bound (`2^53 - 1`) required by `JCS-Ket-v1` §3.1.
pub const MAX_SAFE_JSON_INT: i64 = (1_i64 << 53) - 1;

/// Validate that a JSON value contains only safe integers (`[-2^53+1, 2^53-1]`) with no floats
/// and return a canonically key-sorted `serde_json::Value`.
fn canonicalize_value(value: Value) -> Result<Value, ChangeSetError> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(value),
        Value::Number(num) => {
            let is_safe_int = num
                .as_i64()
                .is_some_and(|i| i.unsigned_abs() <= MAX_SAFE_JSON_INT as u64);
            if !is_safe_int {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::NonCanonicalEncoding,
                    "JCS-Ket-v1 requires integer-only numbers within [-9007199254740991, 9007199254740991]",
                ));
            }
            Ok(Value::Number(num))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut ordered = BTreeMap::new();
            for (k, v) in map {
                ordered.insert(k, canonicalize_value(v)?);
            }
            let mut out = Map::with_capacity(ordered.len());
            for (k, v) in ordered {
                out.insert(k, v);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Serialize a `serde_json::Value` to canonical `JCS-Ket-v1` UTF-8 bytes.
pub fn jcs_encode_value(value: &Value) -> Result<Vec<u8>, ChangeSetError> {
    let canonical = canonicalize_value(value.clone())?;
    serde_json::to_vec(&canonical).map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            format!("JCS-Ket-v1 serialization failed: {e}"),
        )
    })
}

/// Serialize any `Serialize` protocol value to canonical `JCS-Ket-v1` UTF-8 bytes.
pub fn jcs_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, ChangeSetError> {
    let raw = serde_json::to_value(value).map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            format!("JCS-Ket-v1 value conversion failed: {e}"),
        )
    })?;
    let canonical = canonicalize_value(raw)?;
    serde_json::to_vec(&canonical).map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            format!("JCS-Ket-v1 serialization failed: {e}"),
        )
    })
}

/// Build a domain-separated canonical signing/hashing input: `domain_tag || JCS(value)`.
pub fn domain_jcs_payload<T: Serialize>(
    domain_tag: &[u8],
    value: &T,
) -> Result<Vec<u8>, ChangeSetError> {
    if domain_tag.is_empty() || !domain_tag.ends_with(b":") {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "Domain-separation tag must be non-empty and end with ':'",
        ));
    }
    let body = jcs_encode(value)?;
    let mut out = Vec::with_capacity(domain_tag.len() + body.len());
    out.extend_from_slice(domain_tag);
    out.extend_from_slice(&body);
    Ok(out)
}

struct StrictJsonSeed;

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("strict JCS-Ket-v1 JSON value")
    }

    fn visit_bool<E: DeError>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: DeError>(self, v: i64) -> Result<Value, E> {
        if v.unsigned_abs() > MAX_SAFE_JSON_INT as u64 {
            return Err(E::custom("integer outside safe JSON range"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: DeError>(self, v: u64) -> Result<Value, E> {
        if v > MAX_SAFE_JSON_INT as u64 {
            return Err(E::custom("integer outside safe JSON range"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: DeError>(self, _v: f64) -> Result<Value, E> {
        Err(E::custom("floating-point numbers are forbidden"))
    }

    fn visit_str<E: DeError>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: DeError>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E: DeError>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: DeError>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictJsonSeed)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(A::Error::custom(format!("duplicate JSON key '{key}'")));
            }
            let val = map.next_value_seed(StrictJsonSeed)?;
            entries.insert(key, val);
        }
        let mut out = Map::with_capacity(entries.len());
        for (k, v) in entries {
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// Parse raw UTF-8 JSON enforcing `JCS-Ket-v1` canonicality (no BOM, no duplicate keys,
/// no floats, safe integer bounds, sorted keys, minimal escapes, zero insignificant whitespace).
pub fn parse_canonical_json(raw: &str) -> Result<Value, ChangeSetError> {
    if raw.starts_with('\u{FEFF}') {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "UTF-8 BOM is forbidden in JCS-Ket-v1",
        ));
    }
    let mut de = serde_json::Deserializer::from_str(raw);
    let parsed = StrictJsonSeed.deserialize(&mut de).map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            format!("Invalid or non-canonical JSON: {e}"),
        )
    })?;
    de.end().map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            format!("Trailing bytes after JSON value: {e}"),
        )
    })?;
    let reencoded = jcs_encode_value(&parsed)?;
    if reencoded != raw.as_bytes() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "Raw JSON does not match JCS-Ket-v1 canonical bytes",
        ));
    }
    Ok(parsed)
}

/// Parse a strongly typed protocol struct from raw canonical `JCS-Ket-v1` JSON wire bytes.
///
/// Rejects duplicate keys, unknown fields (`deny_unknown_fields`), floats, insignificant
/// whitespace, unsorted keys, and null placeholders for omitted optional fields.
pub fn parse_canonical_struct<T: DeserializeOwned + Serialize>(
    raw: &str,
) -> Result<T, ChangeSetError> {
    let value = parse_canonical_json(raw)?;
    let parsed: T = serde_json::from_value(value).map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            format!("Protocol struct deserialization failed: {e}"),
        )
    })?;
    let reencoded = jcs_encode(&parsed)?;
    if reencoded != raw.as_bytes() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "Deserialized protocol struct does not round-trip to identical JCS-Ket-v1 bytes",
        ));
    }
    Ok(parsed)
}

/// Return `true` iff `s` is strictly lowercase ASCII hexadecimal of exact length `expected_len`.
pub fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate that `s` is strictly lowercase ASCII hexadecimal of length `expected_len`.
pub fn validate_lower_hex(
    s: &str,
    expected_len: usize,
    code: ChangeSetErrorCode,
    label: &str,
) -> Result<(), ChangeSetError> {
    if !is_lower_hex(s, expected_len) {
        return Err(ChangeSetError::new(
            code,
            format!("Invalid {label}: expected {expected_len} lowercase hex characters"),
        ));
    }
    Ok(())
}

/// Decode a validated 128-character lowercase hex SHA-512 string into 64 raw bytes.
pub fn decode_sha512_hex(s: &str, code: ChangeSetErrorCode) -> Result<[u8; 64], ChangeSetError> {
    validate_lower_hex(s, 128, code, "SHA-512 hex digest")?;
    let raw = hex::decode(s)
        .map_err(|e| ChangeSetError::new(code, format!("Invalid SHA-512 hex: {e}")))?;
    raw.try_into()
        .map_err(|_| ChangeSetError::new(code, "Decoded SHA-512 length != 64"))
}

/// Decode a strictly canonical RFC 4648 padded standard Base64 payload of exact decoded byte length.
pub fn decode_canonical_b64(
    value: &str,
    expected_len: usize,
) -> Result<Vec<u8>, ChangeSetError> {
    if value.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            "Empty base64 payload",
        ));
    }
    let raw = B64.decode(value).map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!("Invalid base64 payload: {e}"),
        )
    })?;
    if B64.encode(&raw) != value {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "Non-canonical base64 padding or alphabet",
        ));
    }
    if raw.len() != expected_len {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!(
                "Decoded base64 length {} != expected {expected_len}",
                raw.len()
            ),
        ));
    }
    Ok(raw)
}

/// Validate a stable member `patchId` (`1..=128` ASCII characters in `[A-Za-z0-9_.:-]`).
pub fn validate_patch_id(patch_id: &str) -> Result<(), ChangeSetError> {
    if patch_id.is_empty()
        || patch_id.len() > 128
        || !patch_id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
        })
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            format!("Invalid patchId '{patch_id}': expected 1..=128 chars in [A-Za-z0-9_.:-]"),
        ));
    }
    Ok(())
}

/// Compute `hex_lower(SHA-512(raw2592(pk)))` for a validated `ML-DSA-87` [`ActorKeyPair`].
pub fn public_key_sha512_hex(kp: &ActorKeyPair) -> Result<String, ChangeSetError> {
    if kp.algorithm != super::ML_DSA_ALGORITHM {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!("Unsupported key algorithm '{}': expected ML-DSA-87", kp.algorithm),
        ));
    }
    let raw = decode_canonical_b64(&kp.public_key_b64, ml_dsa_87::PK_LEN)?;
    Ok(hex::encode(fast_sha512(&raw)))
}
