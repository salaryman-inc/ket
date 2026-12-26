//! Disk metadata is deliberately outside canonical patch, log hash and sync payloads.

use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use std::path::Path;

pub const VERSION: u32 = 1;

#[derive(Deserialize)]
struct Header {
    #[serde(rename = "schemaVersion", default, deserialize_with = "check_version")]
    current: bool,
}

/// Serde field deserializer validating an optional `schemaVersion` field in a single pass.
pub fn check_version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    let version = serde_json::Value::deserialize(deserializer)?;
    if version.as_u64() == Some(u64::from(VERSION)) {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(format!(
            "Unsupported schemaVersion {version}. Upgrade ket before opening this store (supported: {VERSION})."
        )))
    }
}

/// Only absence denotes the legacy format. Reject explicit null, duplicates and unknown versions.
pub fn current(bytes: &[u8]) -> Result<bool, serde_json::Error> {
    serde_json::from_slice::<Header>(bytes).map(|h| h.current)
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    current(bytes).map_err(|e| e.to_string())?;
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Insert the header without parsing and re-serializing any of the original fields.
pub fn upgrade(value: &str) -> Result<String, String> {
    if current(value.as_bytes()).map_err(|e| e.to_string())? {
        return Ok(value.to_owned());
    }
    let mut result = value.to_owned();
    let i = value.find('{').ok_or("Expected a JSON object")? + 1;
    let comma = if value[i..].trim_start().starts_with('}') {
        ""
    } else {
        ","
    };
    result.insert_str(i, &format!(r#""schemaVersion":{VERSION}{comma}"#));
    Ok(result)
}

pub fn encode(value: &impl Serialize) -> Result<String, String> {
    #[derive(Serialize)]
    struct Record<'a, T> {
        #[serde(rename = "schemaVersion")]
        version: u32,
        #[serde(flatten)]
        body: &'a T,
    }
    serde_json::to_string(&Record {
        version: VERSION,
        body: value,
    })
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_is_strict_and_only_missing_is_legacy() {
        for bad in ["null", "0", "2", "1.0", r#""1""#, "1,\"schemaVersion\":1"] {
            assert!(upgrade(&format!(r#"{{"schemaVersion":{bad}}}"#)).is_err());
        }
        let legacy = " { \"patch\": {\"escaped\":\"\\u0041\"} }\n";
        let v1 = upgrade(legacy).unwrap();
        assert_eq!(upgrade(&v1).unwrap(), v1);
        assert_eq!(v1.replace("\"schemaVersion\":1,", ""), legacy);
    }
}
