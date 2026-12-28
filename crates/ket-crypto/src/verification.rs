//! Portable verifier statements. Trust and the expected subject always come from the consumer.
use crate::{ActorKeyPair, KeyRegistry};
use ket_core::{SandboxViolationKind, SemanticGraph, VerificationResult, VerificationTier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384, Sha512};
use std::collections::BTreeSet;

pub fn digest(value: &impl Serialize) -> Result<String, String> {
    Ok(hex::encode(Sha512::digest(
        serde_json::to_vec(value).map_err(|e| e.to_string())?,
    )))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Subject {
    pub repository: String,
    pub frontier_id: String,
    pub merkle_root_hex: String,
    pub authors: BTreeSet<String>,
    pub state_sha512: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Checks {
    pub typecheck: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_failure: Option<String>,
    pub witness_ids: BTreeSet<String>,
    pub red_to_green: Option<bool>,
    pub loop2: Option<bool>,
    pub passed: bool,
    pub infrastructure_unavailable: bool,
    pub violations: Vec<SandboxViolationKind>,
}

impl Checks {
    pub fn from_result(r: &VerificationResult, unavailable: bool) -> Self {
        let mut violations = vec![];
        for s in r
            .sandbox
            .iter()
            .chain(r.witness_results.iter().filter_map(|w| w.sandbox.as_ref()))
        {
            for v in &s.violations {
                if !violations.contains(v) {
                    violations.push(v.clone());
                }
            }
        }
        let mut probes = r
            .witness_results
            .iter()
            .filter(|w| w.witness_id.starts_with("probe:"))
            .peekable();
        Self {
            typecheck: r.type_errors.is_empty() && !unavailable,
            first_failure: if unavailable {
                Some("infrastructure".into())
            } else if !r.type_errors.is_empty() {
                Some("typecheck".into())
            } else {
                r.witness_results
                    .iter()
                    .find(|w| !w.passed)
                    .map(|w| w.witness_id.clone())
            },
            witness_ids: r
                .witness_results
                .iter()
                .filter(|w| w.passed)
                .map(|w| w.witness_id.clone())
                .collect(),
            red_to_green: None,
            loop2: probes.peek().is_some().then(|| probes.all(|w| w.passed)),
            passed: r.ok && r.witness_results.iter().all(|w| w.passed),
            infrastructure_unavailable: unavailable,
            violations,
        }
    }
    pub fn success(&self) -> bool {
        self.passed
            && self.first_failure.is_none()
            && self.typecheck
            && !self.infrastructure_unavailable
            && self.loop2 != Some(false)
            && self.red_to_green != Some(false)
            && self.violations.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Statement {
    pub subject: Subject,
    pub verifier: String,
    pub builder_id: String,
    pub env_fingerprint: String,
    pub sandbox_mode: String,
    pub verification_result: Checks,
    pub lease: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationAttestation {
    pub statement: Statement,
    pub signature: String,
}

pub fn fingerprint(graph: &SemanticGraph, toolchain: &str) -> String {
    let mut h = Sha384::new();
    h.update(toolchain);
    for node in graph.nodes.values() {
        if let Some(path) = node.file_path.as_deref().filter(|p| {
            std::path::Path::new(p)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lock"))
                || p.contains("lock.")
                || p.contains("toolchain")
                || p.ends_with("go.sum")
                || p.ends_with("requirements.txt")
        }) {
            h.update((path.len() as u64).to_be_bytes());
            h.update(path);
            h.update(Sha384::digest(
                node.blob_ref
                    .as_ref()
                    .map_or(node.body.as_bytes(), |b| b.sha512.as_bytes()),
            ));
        }
    }
    hex::encode(h.finalize())
}

impl Statement {
    fn payload(&self) -> Result<Vec<u8>, String> {
        Ok(format!("ket.verifier/v1:{}", digest(self)?).into_bytes())
    }
    pub fn sign(self, key: &ActorKeyPair) -> Result<VerificationAttestation, String> {
        if self.verifier != key.actor_id || key.algorithm != "ML-DSA-87" {
            return Err("Wrong verifier identity".into());
        }
        Ok(VerificationAttestation {
            signature: key.sign_bytes(&self.payload()?)?,
            statement: self,
        })
    }
}

impl VerificationAttestation {
    pub fn verify(
        &self,
        expected: &Subject,
        keys: &KeyRegistry,
        enrolled: bool,
        builders: &[String],
    ) -> Result<VerificationTier, String> {
        let s = &self.statement;
        let key = keys.get(&s.verifier).ok_or("Unknown verifier")?;
        if &s.subject != expected
            || s.env_fingerprint.len() != 96
            || hex::decode(&s.env_fingerprint).is_err()
            || s.builder_id.is_empty()
            || (!builders.is_empty() && !crate::allows_pattern(builders, &s.builder_id))
            || key.algorithm != "ML-DSA-87"
            || !key.verify_bytes(&s.payload()?, &self.signature)
        {
            return Err("Invalid verification signature, builder or stale subject".into());
        }
        if expected.authors.contains(&s.verifier) {
            return Ok(VerificationTier::SelfAttested);
        }
        if !enrolled
            || !matches!(
                s.sandbox_mode.as_str(),
                "os_network_denied" | "microvm_network_denied"
            )
            || expected.authors.iter().any(|a| {
                keys.get(a)
                    .is_none_or(|k| k.public_key_b64 == key.public_key_b64)
            })
        {
            return Err("Independent enrolled verifier required".into());
        }
        Ok(VerificationTier::RunnerAttested)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trusted_identity_alone_cannot_promote_an_author() {
        let mut keys = KeyRegistry::default();
        let alice = keys.generate_for("alice").unwrap();
        let runner = keys.generate_for("independent").unwrap();
        let mut alias = alice.clone();
        alias.actor_id = "alias".into();
        keys.register_public_key("alias", &alias.public_key_b64);
        let subject = Subject {
            repository: "ket://org/app".into(),
            frontier_id: "F1".into(),
            merkle_root_hex: "aa".repeat(64),
            authors: ["alice".into()].into(),
            state_sha512: "bb".repeat(64),
        };
        let sign = |key: &ActorKeyPair| {
            Statement {
                subject: subject.clone(),
                verifier: key.actor_id.clone(),
                builder_id: "ket-runner://org/agent".into(),
                env_fingerprint: "aa".repeat(48),
                sandbox_mode: "os_network_denied".into(),
                verification_result: Checks {
                    passed: true,
                    typecheck: true,
                    first_failure: None,
                    infrastructure_unavailable: false,
                    witness_ids: BTreeSet::new(),
                    red_to_green: None,
                    loop2: None,
                    violations: vec![],
                },
                lease: "nonce".into(),
            }
            .sign(key)
            .unwrap()
        };
        assert_eq!(
            sign(&alice).verify(&subject, &keys, true, &[]),
            Ok(VerificationTier::SelfAttested)
        );
        assert!(sign(&alias).verify(&subject, &keys, true, &[]).is_err());
        let mut proof = sign(&runner);
        assert!(proof.verify(&subject, &keys, false, &[]).is_err());
        assert!(proof
            .verify(&subject, &keys, true, &["ket-runner://elsewhere/*".into()])
            .is_err());
        assert_eq!(
            proof.verify(&subject, &keys, true, &["ket-runner://org/*".into()]),
            Ok(VerificationTier::RunnerAttested)
        );
        let mut stale = subject.clone();
        stale.state_sha512 = "cd".repeat(64);
        assert!(proof.verify(&stale, &keys, true, &[]).is_err());
        proof.statement.verification_result.red_to_green = Some(true);
        assert!(proof.verify(&subject, &keys, true, &[]).is_err());
    }
}
