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

struct SchemaPrefixWriter {
    buf: Vec<u8>,
    state: u8,
}

impl SchemaPrefixWriter {
    const fn new() -> Self {
        Self {
            buf: Vec::new(),
            state: 0,
        }
    }

    fn finish(self) -> Result<String, String> {
        if self.state != 2 || !self.buf.ends_with(b"}") {
            return Err("can only flatten structs and maps".into());
        }
        String::from_utf8(self.buf).map_err(|e| e.to_string())
    }
}

impl std::io::Write for SchemaPrefixWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.state == 2 {
            self.buf.extend_from_slice(data);
            return Ok(data.len());
        }
        let idx = if self.state == 0 {
            if data[0] != b'{' {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "can only flatten structs and maps",
                ));
            }
            self.buf
                .extend_from_slice(format!(r#"{{"schemaVersion":{VERSION}"#).as_bytes());
            self.state = 1;
            1
        } else {
            0
        };
        if self.state == 1 && idx < data.len() {
            if data[idx] != b'}' {
                self.buf.push(b',');
            }
            self.state = 2;
            self.buf.extend_from_slice(&data[idx..]);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn encode(value: &impl Serialize) -> Result<String, String> {
    let mut writer = SchemaPrefixWriter::new();
    serde_json::to_writer(&mut writer, value).map_err(|e| e.to_string())?;
    writer.finish()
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

    #[test]
    fn encode_matches_flatten_output_for_empty_and_non_empty_objects_and_rejects_non_objects() {
        #[derive(Serialize)]
        struct Record<'a, T> {
            #[serde(rename = "schemaVersion")]
            version: u32,
            #[serde(flatten)]
            body: &'a T,
        }
        let empty = serde_json::json!({});
        assert_eq!(
            encode(&empty).unwrap(),
            serde_json::to_string(&Record {
                version: VERSION,
                body: &empty,
            })
            .unwrap()
        );
        let nested = serde_json::json!({"a": 1, "b": ["x", {"c": true}]});
        assert_eq!(
            encode(&nested).unwrap(),
            serde_json::to_string(&Record {
                version: VERSION,
                body: &nested,
            })
            .unwrap()
        );
        for invalid in [
            serde_json::json!([1, 2]),
            serde_json::json!("text"),
            serde_json::json!(42),
            serde_json::json!(null),
        ] {
            assert!(encode(&invalid).is_err());
        }
    }
}
