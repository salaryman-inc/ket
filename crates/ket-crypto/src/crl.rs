//! Signed Certificate Revocation Lists (CRLs) using ML-DSA-87 signatures.
//!
//! CRLs are published by a Certificate Authority (such as `ket-server`) and verified
//! completely offline by both hosted servers and local `ket` workspaces.

use crate::{verify_signed_cert_offline, ActorKeyPair, CertDecision, ShortLivedCert};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Individual revocation record inside a [`SignedCrl`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlEntry {
    pub cert_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    pub revoked_at: u64,
    pub reason: String,
}

/// ML-DSA-87 signed Certificate Revocation List published by a Ket CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedCrl {
    pub version: u32,
    pub issuer_id: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub next_update: u64,
    #[serde(default)]
    pub entries: Vec<CrlEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_signature: Option<String>,
}

/// Produce the canonical signing bytes for a [`SignedCrl`].
pub fn canonical_crl_payload(crl: &SignedCrl) -> Vec<u8> {
    let mut unsigned = crl.clone();
    unsigned.issuer_signature = None;
    let mut out = b"ket-crl-v1:".to_vec();
    out.extend_from_slice(&serde_json::to_vec(&unsigned).unwrap_or_default());
    out
}

/// Sign a [`SignedCrl`] with the CA's ML-DSA-87 private key.
pub fn sign_crl(ca_keys: &ActorKeyPair, mut crl: SignedCrl) -> Result<SignedCrl, String> {
    if crl.version != 1 {
        return Err(format!("Unsupported CRL version {}", crl.version));
    }
    if crl.issuer_id != ca_keys.actor_id {
        return Err("CRL issuer_id does not match CA actor_id".into());
    }
    let payload = canonical_crl_payload(&crl);
    let sig = ca_keys.sign_bytes(&payload)?;
    if !ca_keys.verify_bytes(&payload, &sig) {
        return Err("CA private key does not match public key".into());
    }
    crl.issuer_signature = Some(sig);
    Ok(crl)
}

/// Verify a [`SignedCrl`]'s ML-DSA-87 signature against the CA public key.
pub fn verify_crl_signature(ca_pub: &ActorKeyPair, crl: &SignedCrl) -> bool {
    if crl.version != 1 || crl.issuer_id != ca_pub.actor_id {
        return false;
    }
    let Some(sig) = crl.issuer_signature.as_deref() else {
        return false;
    };
    ca_pub.verify_bytes(&canonical_crl_payload(crl), sig)
}

/// Verify a [`SignedCrl`] completely offline against a map of trusted CA public keys.
pub fn verify_crl_offline(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    crl: &SignedCrl,
) -> Result<(), String> {
    if crl.version != 1 {
        return Err(format!("Unsupported CRL version {}", crl.version));
    }
    let Some(ca) = trusted_cas.get(&crl.issuer_id) else {
        return Err(format!("Untrusted CRL issuer '{}'", crl.issuer_id));
    };
    if !verify_crl_signature(ca, crl) {
        return Err(format!(
            "Invalid ML-DSA-87 signature on CRL sequence {} from '{}'",
            crl.sequence, crl.issuer_id
        ));
    }
    Ok(())
}

/// Verify a [`ShortLivedCert`] offline against trusted CAs, local revoked IDs, and signed CRLs.
pub fn verify_signed_cert_with_crl(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    local_revoked_cert_ids: &[String],
    crls: &[SignedCrl],
    now: u64,
    cert: &ShortLivedCert,
) -> CertDecision {
    let mut combined_revoked: Vec<String> = local_revoked_cert_ids.to_vec();
    for crl in crls {
        if verify_crl_offline(trusted_cas, crl).is_ok() && crl.issuer_id == cert.issuer_id {
            for entry in &crl.entries {
                if entry.cert_id == cert.cert_id
                    || entry
                        .actor_id
                        .as_deref()
                        .is_some_and(|revoked_actor| revoked_actor == cert.actor_id)
                {
                    combined_revoked.push(cert.cert_id.clone());
                } else {
                    combined_revoked.push(entry.cert_id.clone());
                }
            }
        }
    }
    verify_signed_cert_offline(trusted_cas, &combined_revoked, now, cert)
}
