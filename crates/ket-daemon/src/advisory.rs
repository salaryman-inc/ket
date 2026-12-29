use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lease {
    pub path: String,
    pub holder: String,
    pub expires_at: u64,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub path: Option<String>,
    #[serde(default)]
    pub seconds: u64,
}
pub fn cached(root: &Path) -> Vec<Lease> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    std::fs::read(root.join(".ket/advisory.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<Lease>>(&b).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|l| l.expires_at > now)
        .collect()
}
