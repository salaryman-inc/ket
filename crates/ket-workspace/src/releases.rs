//! Append-only release records. The signed history commitment includes the exact batch
//! boundaries so that a Track need never be consulted again after issuance.
use crate::{range::History, KetWorkspaceServer};
use ket_core::{SemanticGraph, TrackManager};
use ket_crypto::{
    verify_lms_release_attestation, ActorKeyPair, KeyRegistry, LmsReleaseAttestation,
    LmsReleasePublicKey, ReleaseManifest, ReleaseTrustRoot, ReleaseTrustRootStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub type Releases = BTreeMap<String, Release>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Details {
    pub title: Option<String>,
    pub notes: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub repository: String,
    pub track: Option<String>,
    pub batches: Vec<Vec<String>>,
    pub history_sha512: String,
    pub details: Details,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Proof {
    pub issuer: String,
    pub public_key: LmsReleasePublicKey,
    pub attestation: LmsReleaseAttestation,
    pub actor_signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Withdrawal {
    pub reason: String,
    pub proof: Proof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Release {
    pub snapshot: Snapshot,
    pub proof: Proof,
    pub withdrawal: Option<Withdrawal>,
}

fn bytes(value: &impl Serialize) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| e.to_string())
}

fn digest(value: &impl Serialize) -> Result<String, String> {
    Ok(ket_lang::sha512_hex(&bytes(value)?))
}

fn commitment(
    snapshot: &Snapshot,
    issuer: &str,
    public: &LmsReleasePublicKey,
    withdrawal: Option<(&Proof, &str)>,
) -> Result<String, String> {
    digest(&(
        "ket-repository-release-v1",
        snapshot,
        issuer,
        public,
        withdrawal,
    ))
}

fn actor_payload(att: &LmsReleaseAttestation) -> Result<Vec<u8>, String> {
    bytes(&("ket-release-authorization-v1", att))
}

impl Proof {
    pub fn trust(&self, roots: &[ReleaseTrustRoot]) -> Option<ReleaseTrustRootStatus> {
        roots
            .iter()
            .find(|r| {
                r.key_id == self.public_key.key_id
                    && r.hss_public_key_hex == self.public_key.hss_public_key_hex
            })
            .map(|r| r.status)
    }

    pub fn require_active(&self, roots: &[ReleaseTrustRoot]) -> Result<(), String> {
        if self.trust(roots) != Some(ReleaseTrustRootStatus::Active) {
            return Err("Release signing requires an active pinned release root".into());
        }
        Ok(())
    }

    fn validate(
        &self,
        keys: &KeyRegistry,
        snapshot: &Snapshot,
        withdrawal: Option<(&Self, &str)>,
    ) -> Result<(), String> {
        if self.attestation.manifest.log_tip_sha512
            != commitment(snapshot, &self.issuer, &self.public_key, withdrawal)?
            || self.attestation.algorithm != self.public_key.algorithm
            || !verify_lms_release_attestation(&self.public_key, &self.attestation)
            || !keys
                .get(&self.issuer)
                .ok_or("Unknown release issuer")?
                .verify_bytes(&actor_payload(&self.attestation)?, &self.actor_signature)
        {
            return Err("Invalid release signature or history commitment".into());
        }
        Ok(())
    }
}

impl Release {
    pub fn validate(&self, label: &str, keys: &KeyRegistry) -> Result<(), String> {
        validate_label(label)?;
        let m = &self.proof.attestation.manifest;
        if m.release_tag != label {
            return Err("Release label mismatch".into());
        }
        if m.sha512_sums_sha512
            .as_deref()
            .is_some_and(|s| ket_lang::validate_sha512_hex(s).is_err())
        {
            return Err("Invalid SHA512SUMS digest".into());
        }
        let count = self.snapshot.batches.len();
        let valid_frontier = match &self.snapshot.track {
            Some(track) => {
                m.frontier_id
                    .strip_prefix(&format!("{track}@F"))
                    .is_some_and(|s| s.parse::<usize>().is_ok_and(|n| n.to_string() == s))
                    && self.snapshot.batches.iter().all(|b| b.len() == 1)
            }
            None => m.frontier_id == format!("F{count}"),
        };
        if !valid_frontier {
            return Err("Release frontier mismatch".into());
        }
        self.proof.validate(keys, &self.snapshot, None)?;
        if let Some(w) = &self.withdrawal {
            let wm = &w.proof.attestation.manifest;
            if w.reason.trim().is_empty()
                || wm.release_tag != label
                || wm.frontier_id != m.frontier_id
                || wm.graph_sha512 != m.graph_sha512
                || wm.sha512_sums_sha512 != m.sha512_sums_sha512
            {
                return Err("Invalid withdrawal target or reason".into());
            }
            w.proof
                .validate(keys, &self.snapshot, Some((&self.proof, &w.reason)))?;
        }
        Ok(())
    }

    pub fn summary(&self, roots: &[ReleaseTrustRoot]) -> Value {
        let m = &self.proof.attestation.manifest;
        json!({
            "label": m.release_tag,
            "frontier": m.frontier_id,
            "issuer": self.proof.issuer,
            "graphSha512": m.graph_sha512,
            "issuedAtUnix": m.issued_at_unix,
            "keyId": self.proof.public_key.key_id,
            "signerTrust": self.proof.trust(roots),
            "withdrawn": self.withdrawal.is_some(),
            "withdrawalTrust": self.withdrawal.as_ref().and_then(|w|w.proof.trust(roots))
        })
    }

    pub fn inspect(&self, roots: &[ReleaseTrustRoot]) -> Value {
        let mut view = self.summary(roots);
        view["record"] = json!(self);
        view
    }
}

fn validate_label(label: &str) -> Result<(), String> {
    if label.is_empty()
        || label.contains("..")
        || label.trim() != label
        || label.len() > 256
        || label.chars().any(char::is_control)
    {
        return Err("Invalid release label".into());
    }
    Ok(())
}

pub fn lookup<'a>(
    records: &'a Releases,
    tracks: &TrackManager,
    name: &str,
) -> Result<Option<&'a Release>, String> {
    if let Some(label) = name.strip_prefix("release:") {
        return records
            .get(label)
            .map(Some)
            .ok_or_else(|| "Unknown release".into());
    }
    if let Some(r) = records.get(name) {
        if tracks.tracks.contains_key(name)
            || name.starts_with("track:")
            || name.starts_with("proposal:")
            || name.contains('@')
            || name
                .strip_prefix('F')
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(format!("Ambiguous reference; use release:{name}"));
        }
        return Ok(Some(r));
    }
    Ok(None)
}

pub fn merge(local: &Releases, incoming: &Releases) -> Result<Releases, String> {
    let mut merged = local.clone();
    for (label, next) in incoming {
        if let Some(old) = local.get(label) {
            if old.snapshot != next.snapshot
                || old.proof != next.proof
                || (old.withdrawal.is_some()
                    && next.withdrawal.is_some()
                    && old.withdrawal != next.withdrawal)
            {
                return Err(format!("Conflicting immutable release '{label}'"));
            }
            if old.withdrawal.is_some() {
                continue;
            }
        }
        merged.insert(label.clone(), next.clone());
    }
    Ok(merged)
}

pub fn ensure_extension(previous: &Releases, next: &Releases) -> Result<(), String> {
    if &merge(previous, next)? != next {
        return Err("Push would erase release history; pull first".into());
    }
    Ok(())
}

pub fn additions<'a>(
    previous: &'a Releases,
    next: &'a Releases,
) -> impl Iterator<Item = (&'static str, &'a str, &'a Proof)> {
    next.iter().flat_map(move |(label, r)| {
        let old = previous.get(label);
        let created = old.is_none().then_some((
            ket_core::event_types::RELEASE_CREATED,
            label.as_str(),
            &r.proof,
        ));
        let withdrawn = r
            .withdrawal
            .as_ref()
            .filter(|_| old.is_none_or(|o| o.withdrawal.is_none()))
            .map(|w| {
                (
                    ket_core::event_types::RELEASE_WITHDRAWN,
                    label.as_str(),
                    &w.proof,
                )
            });
        created.into_iter().chain(withdrawn)
    })
}

impl KetWorkspaceServer {
    pub const fn releases(&self) -> &Releases {
        &self.releases
    }

    pub(crate) fn history(&self) -> Result<History<'_>, String> {
        Ok(History {
            registry: &self.registry,
            tracks: &self.tracks,
            genesis: &self.genesis_graph,
            entries: self.log.entries_from(0)?,
            tips: &self.repo.frontier_tips,
            latest: self.repo.frontier_index,
            excised: &self.excised_patch_ids,
        })
    }

    pub fn release_graph(&self, name: &str) -> Result<Option<SemanticGraph>, String> {
        let Some(r) = lookup(&self.releases, &self.tracks, name)? else {
            return Ok(None);
        };
        r.validate(&r.proof.attestation.manifest.release_tag, &self.keys)?;
        Ok(Some(self.history()?.recover(r, &mut |_| {})?.graph))
    }

    fn release_authority(&self) -> Result<ActorKeyPair, String> {
        let actor = self.local_signer()?;
        if !self
            .effective_actor_policy(&actor.actor_id)
            .is_some_and(|p| p.can_manage_policy)
        {
            return Err(
                "Release issuance and withdrawal require repository policy authority".into(),
            );
        }
        if !self.log.verify_integrity(Some(&self.keys)).ok {
            return Err("Invalid repository audit log".into());
        }
        Ok(actor)
    }

    pub fn create_release(
        &mut self,
        label: &str,
        source: &str,
        details: Details,
        sums: Option<String>,
        public: &LmsReleasePublicKey,
        sign: impl FnOnce(ReleaseManifest) -> Result<LmsReleaseAttestation, String>,
    ) -> Result<Release, String> {
        self.mutate(true, |ws| {
            validate_label(label)?;
            if ws.releases.contains_key(label) {
                return Err(format!("Release '{label}' already exists"));
            }
            let actor = ws.release_authority()?;
            let (snapshot, graph, frontier) = ws.history()?.freeze(source, details)?;
            ws.check_release_gates(&snapshot, &graph)?;
            let mut m = ws.release_manifest(label, sums);
            m.frontier_id = frontier;
            m.graph_sha512 = graph_digest(&graph);
            m.log_tip_sha512 = commitment(&snapshot, &actor.actor_id, public, None)?;
            let proof = ws.sign_record(&actor, public, &m, sign)?;
            let record = Release {
                snapshot,
                proof,
                withdrawal: None,
            };
            record.validate(label, &ws.keys)?;
            ws.releases.insert(label.to_owned(), record.clone());
            Ok(record)
        })
    }

    fn sign_record(
        &self,
        actor: &ActorKeyPair,
        public: &LmsReleasePublicKey,
        m: &ReleaseManifest,
        sign: impl FnOnce(ReleaseManifest) -> Result<LmsReleaseAttestation, String>,
    ) -> Result<Proof, String> {
        if !self.release_trust_roots.iter().any(|r| {
            r.status == ReleaseTrustRootStatus::Active
                && r.key_id == public.key_id
                && r.hss_public_key_hex == public.hss_public_key_hex
        }) {
            return Err("Release signing requires an active pinned release root".into());
        }
        let attestation = sign(m.clone())?;
        if &attestation.manifest != m || !verify_lms_release_attestation(public, &attestation) {
            return Err("Signer returned invalid release attestation".into());
        }
        Ok(Proof {
            issuer: actor.actor_id.clone(),
            public_key: public.clone(),
            actor_signature: actor.sign_bytes(&actor_payload(&attestation)?)?,
            attestation,
        })
    }

    pub fn withdraw_release(
        &mut self,
        label: &str,
        reason: &str,
        public: &LmsReleasePublicKey,
        sign: impl FnOnce(ReleaseManifest) -> Result<LmsReleaseAttestation, String>,
    ) -> Result<Release, String> {
        self.mutate(true, |ws| {
            let actor = ws.release_authority()?;
            let mut record = ws.releases.get(label).ok_or("Unknown release")?.clone();
            record.validate(label, &ws.keys)?;
            if record.withdrawal.is_some() || reason.trim().is_empty() {
                return Err("Already withdrawn or missing withdrawal reason".into());
            }
            let mut m = record.proof.attestation.manifest.clone();
            m.issued_at_unix = ws.release_manifest(label, None).issued_at_unix;
            m.log_tip_sha512 = commitment(
                &record.snapshot,
                &actor.actor_id,
                public,
                Some((&record.proof, reason)),
            )?;
            let proof = ws.sign_record(&actor, public, &m, sign)?;
            record.withdrawal = Some(Withdrawal {
                reason: reason.to_owned(),
                proof,
            });
            record.validate(label, &ws.keys)?;
            ws.releases.insert(label.to_owned(), record.clone());
            Ok(record)
        })
    }
}

pub(crate) fn graph_digest(graph: &SemanticGraph) -> String {
    ket_lang::sha512_hex(format!("ket-merkle-frontier-v1:{}", graph.merkle_root_hex()).as_bytes())
}

pub fn discovery(
    records: &Releases,
    roots: &[ReleaseTrustRoot],
    args: &Value,
) -> Result<Value, String> {
    let summary = |r: &Release| r.summary(roots);
    if let Some(label) = args.get("label").filter(|v| !v.is_null()) {
        return Ok(summary(
            records
                .get(label.as_str().ok_or("Invalid release label")?)
                .ok_or("Unknown release")?,
        ));
    }
    let limit = match args.get("limit") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "limit must be a positive integer".to_string())?;
            if n == 0 {
                return Err("limit must be at least 1".to_string());
            }
            Some((n as usize).min(crate::workspace::MAX_STATUS_NODE_LIMIT))
        }
    };
    let cursor = match args.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                let num_str = trimmed.strip_prefix("offset:").unwrap_or(trimmed);
                let parsed = num_str
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid cursor '{trimmed}': expected 'offset:<n>'"))?;
                Some(parsed)
            }
        }
        Some(_) => return Err("cursor must be a string".to_string()),
    };
    let include_details = match args.get("includeDetails") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("includeDetails must be a boolean".to_string()),
    };

    let mut ordered: Vec<&Release> = records.values().collect();
    ordered.sort_by(|a, b| {
        b.proof
            .attestation
            .manifest
            .issued_at_unix
            .cmp(&a.proof.attestation.manifest.issued_at_unix)
            .then_with(|| {
                b.proof
                    .attestation
                    .manifest
                    .release_tag
                    .cmp(&a.proof.attestation.manifest.release_tag)
            })
    });
    let total = ordered.len();
    let offset = cursor.unwrap_or(0);
    let page_limit = limit.unwrap_or_else(|| {
        if include_details {
            total.max(1)
        } else {
            crate::workspace::DEFAULT_STATUS_HISTORY_LIMIT
        }
    });
    let start = offset.min(total);
    let end = start.saturating_add(page_limit).min(total);
    let truncated = end < total;
    let next_cursor = truncated.then(|| format!("offset:{end}"));
    let releases: Vec<Value> = ordered[start..end].iter().map(|r| summary(r)).collect();

    Ok(json!({
        "releases": releases,
        "releaseCount": total,
        "returnedCount": releases.len(),
        "historyLimit": crate::workspace::DEFAULT_STATUS_HISTORY_LIMIT,
        "releasesTruncated": truncated,
        "truncated": truncated,
        "nextCursor": next_cursor,
    }))
}
