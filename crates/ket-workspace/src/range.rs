//! Resolve both endpoints against one immutable audit and Track snapshot.
mod interpret;
pub mod inventory;
use crate::{
    releases::{self, Details, Release, Releases, Snapshot},
    KetWorkspaceServer,
};
use interpret::{View, Visibility};
use ket_core::diff::{diff_filtered, public_node, DiffQuery, TextReader};
use ket_core::{CausalPatch, SemanticFrontierDiff, SemanticGraph, SemanticNode, TrackManager};
use ket_crypto::LogEntry;
use ket_lang::{
    replay_frontier_batch_on_graph, text_merge, ChunkResolver, LanguageRegistry, StorageRecipe,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeDiff {
    pub from: String,
    pub to: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interpretation: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub migrations: Vec<String>,
    #[serde(flatten)]
    pub diff: SemanticFrontierDiff,
}

#[derive(Debug)]
pub struct History<'a> {
    pub registry: &'a LanguageRegistry,
    pub tracks: &'a TrackManager,
    pub genesis: &'a SemanticGraph,
    pub entries: &'a [LogEntry],
    pub tips: &'a BTreeMap<String, Vec<String>>,
    pub latest: usize,
    pub excised: &'a BTreeSet<String>,
}

pub(crate) struct Endpoint<'a> {
    batches: Vec<Vec<String>>,
    label: String,
    pub(crate) graph: SemanticGraph,
    patches: BTreeMap<&'a str, &'a CausalPatch>,
}

impl<'a> History<'a> {
    /// Release lookup must return a canonical numbered Frontier in this same repository.
    pub fn compare(
        &self,
        query: &DiffQuery,
        release: impl Fn(&str) -> Option<String>,
        allowed: impl Fn(&SemanticNode) -> bool,
        read: &TextReader<'_>,
    ) -> Result<RangeDiff, String> {
        self.compare_inner(
            query,
            release,
            &Releases::new(),
            View::shared(&allowed, read),
        )
    }

    pub fn compare_releases(
        &self,
        query: &DiffQuery,
        records: &Releases,
        allowed: impl Fn(&SemanticNode) -> bool,
        read: &TextReader<'_>,
    ) -> Result<RangeDiff, String> {
        self.compare_inner(query, |_| None, records, View::shared(&allowed, read))
    }

    fn compare_inner(
        &self,
        query: &DiffQuery,
        release: impl Fn(&str) -> Option<String>,
        records: &Releases,
        view: View<'_>,
    ) -> Result<RangeDiff, String> {
        let mut visibility = Visibility::default();
        let mut inspect = |n: &SemanticNode| visibility.inspect(n, view.allowed);
        for n in self.genesis.nodes.values() {
            inspect(n);
        }
        let mut resolve = |name: &str| {
            if !records.is_empty() {
                if let Some(record) = releases::lookup(records, self.tracks, name)? {
                    return self.recover(record, &mut inspect);
                }
            }
            self.resolve(name, &release, &mut inspect)
        };
        let from = resolve(&query.from)?;
        let to = resolve(&query.to)?;
        for node in from.graph.nodes.values().chain(to.graph.nodes.values()) {
            inspect(node);
        }
        view.compare(query, &from, &to, &visibility)
    }

    pub(crate) fn freeze(
        &self,
        source: &str,
        details: Details,
    ) -> Result<(Snapshot, SemanticGraph, String), String> {
        let track = source.strip_prefix("track:").map(str::to_owned);
        if !source.starts_with('F') && track.is_none() {
            return Err("Expected F<number> or track:<name>".into());
        }
        if track
            .as_ref()
            .is_some_and(|t| !self.tracks.tracks.contains_key(t))
            || (track.is_none() && !source[1..].bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("Unknown release source".into());
        }
        let endpoint = self.resolve(source, &|_| None, &mut |_| {})?;
        let snapshot = Snapshot {
            repository: self.genesis.merkle_root_hex(),
            track,
            batches: endpoint.batches,
            history_sha512: Self::history_digest(&endpoint.patches)?,
            details,
        };
        let replay = self.replay(&snapshot, &mut |_| {})?;
        if replay.graph != endpoint.graph {
            return Err("Track differs from audited history".into());
        }
        Ok((snapshot, endpoint.graph, endpoint.label))
    }

    fn history_digest(patches: &BTreeMap<&str, &CausalPatch>) -> Result<String, String> {
        Ok(ket_lang::sha512_hex(
            &serde_json::to_vec(patches).map_err(|e| e.to_string())?,
        ))
    }

    fn replay(
        &self,
        snapshot: &Snapshot,
        inspect: &mut impl FnMut(&SemanticNode),
    ) -> Result<Endpoint<'a>, String> {
        if snapshot.repository != self.genesis.merkle_root_hex() {
            return Err("Release belongs to another repository".into());
        }
        let catalog: BTreeMap<_, _> = self
            .entries
            .iter()
            .filter(|e| !self.excised.contains(&e.patch.id))
            .map(|e| (&e.patch.id, &e.patch))
            .collect();
        let mut endpoint = Endpoint {
            batches: vec![],
            label: String::new(),
            graph: self.genesis.clone(),
            patches: BTreeMap::new(),
        };
        for ids in &snapshot.batches {
            if ids.is_empty() {
                return Err("Invalid empty release batch".into());
            }
            let batch = ids
                .iter()
                .map(|id| {
                    catalog
                        .get(id)
                        .copied()
                        .ok_or("Missing or excised release patch")
                })
                .collect::<Result<Vec<_>, _>>()?;
            self.advance(&mut endpoint, batch, inspect)?;
        }
        if Self::history_digest(&endpoint.patches)? != snapshot.history_sha512 {
            return Err("Release history mismatch".into());
        }
        Ok(endpoint)
    }

    pub(crate) fn recover(
        &self,
        r: &Release,
        inspect: &mut impl FnMut(&SemanticNode),
    ) -> Result<Endpoint<'a>, String> {
        let mut endpoint = self.replay(&r.snapshot, inspect)?;
        let manifest = &r.proof.attestation.manifest;
        if releases::graph_digest(&endpoint.graph) != manifest.graph_sha512 {
            return Err("Release graph mismatch".into());
        }
        endpoint.label = format!("release:{}", manifest.release_tag);
        Ok(endpoint)
    }

    pub fn verify_release(&self, r: &Release) -> Result<(), String> {
        if r.snapshot.track.is_none() {
            let endpoint = self.resolve(
                &r.proof.attestation.manifest.frontier_id,
                &|_| None,
                &mut |_| {},
            )?;
            if endpoint.batches != r.snapshot.batches {
                return Err("Release does not match numbered frontier".into());
            }
        }
        self.recover(r, &mut |_| {}).map(|_| ())
    }

    fn numbered_batches(&self, index: usize) -> Result<Vec<Vec<&'a CausalPatch>>, String> {
        let mut batches = Vec::new();
        let mut entries = self
            .entries
            .iter()
            .map(|e| &e.patch)
            .filter(|p| !self.excised.contains(&p.id));
        for i in 1..=index {
            let tips = self.tips.get(&format!("F{i}")).filter(|v| !v.is_empty());
            let mut batch = Vec::new();
            if let Some(tips) = tips {
                for id in tips {
                    batch.push(
                        entries
                            .next()
                            .filter(|p| p.id == *id)
                            .ok_or("Inconsistent frontier boundary")?,
                    );
                }
            } else if self.entries.len() == self.latest && self.excised.is_empty() {
                batch.push(entries.next().ok_or("Missing audit entry")?);
            } else {
                return Err("Missing frontier boundary".into());
            }
            batches.push(batch);
        }
        if index == self.latest && entries.next().is_some() {
            return Err("Incomplete frontier history".into());
        }
        Ok(batches)
    }

    fn resolve(
        &self,
        name: &str,
        release: &impl Fn(&str) -> Option<String>,
        inspect: &mut impl FnMut(&SemanticNode),
    ) -> Result<Endpoint<'a>, String> {
        let mut endpoint = Endpoint {
            batches: Vec::new(),
            label: name.to_owned(),
            graph: self.genesis.clone(),
            patches: BTreeMap::new(),
        };
        if let Some(label) = name.strip_prefix("release:") {
            endpoint.label = release(label).ok_or("Unknown release")?;
        }
        let numbered = endpoint
            .label
            .strip_prefix('F')
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()) || s.starts_with(['+', '-']));
        if let Some(s) = numbered {
            let index = s
                .parse::<usize>()
                .ok()
                .filter(|n| *n <= self.latest && format!("F{n}") == endpoint.label)
                .ok_or("Unknown frontier")?;
            for batch in self.numbered_batches(index)? {
                self.advance(&mut endpoint, batch, inspect)?;
            }
            return Ok(endpoint);
        }
        if name.starts_with("release:") {
            return Err("Invalid release frontier".into());
        }
        let proposal = name
            .strip_prefix("proposal:")
            .map(|slug| self.tracks.proposals.get(slug).ok_or("Unknown proposal"))
            .transpose()?;
        let track_name = proposal.map_or_else(
            || name.strip_prefix("track:").unwrap_or(name),
            |p| p.base_track.as_str(),
        );
        let (track_name, expected) = track_name
            .rsplit_once('@')
            .map_or((track_name, None), |(name, version)| (name, Some(version)));
        let track = self.tracks.tracks.get(track_name).ok_or("Unknown track")?;
        if expected.is_some_and(|v| v != format!("F{}", track.frontier_index)) {
            return Err("Track frontier does not match".into());
        }
        if proposal.is_some_and(|p| {
            !p.clean || p.conflict_count != 0 || p.base_frontier != track.frontier_label()
        }) {
            return Err("Conflicted or stale proposal".into());
        }
        let patch = |id: &String| {
            self.tracks
                .patch_catalog
                .get(id)
                .or_else(|| {
                    self.entries
                        .iter()
                        .find(|e| e.patch.id == *id)
                        .map(|e| &e.patch)
                })
                .filter(|p| p.id == *id && !self.excised.contains(id))
                .ok_or("Missing track patch")
        };
        for id in &track.patch_ids {
            self.advance(&mut endpoint, vec![patch(id)?], inspect)?;
        }
        endpoint.label = track.frontier_label();
        if let Some(p) = proposal {
            let pending = p
                .patch_ids
                .iter()
                .filter(|id| !endpoint.patches.contains_key(id.as_str()))
                .map(patch)
                .collect::<Result<Vec<_>, _>>()?;
            self.advance(&mut endpoint, pending, inspect)?;
            endpoint.label = format!(
                "proposal:{}@{}:{}",
                p.slug,
                endpoint.label,
                p.patch_ids_digest()
            );
        }
        Ok(endpoint)
    }

    fn advance(
        &self,
        endpoint: &mut Endpoint<'a>,
        batch: Vec<&'a CausalPatch>,
        inspect: &mut impl FnMut(&SemanticNode),
    ) -> Result<(), String> {
        if !batch.is_empty() {
            endpoint
                .batches
                .push(batch.iter().map(|p| p.id.clone()).collect());
        }
        let mut owned = Vec::with_capacity(batch.len());
        for p in batch {
            if endpoint.patches.insert(&p.id, p).is_some() {
                return Err("Duplicate patch".into());
            }
            owned.push(p.clone());
        }
        endpoint.graph = replay_frontier_batch_on_graph(self.registry, &endpoint.graph, &owned)
            .map_err(|_| "Cannot replay frontier cleanly")?
            .0;
        for op in owned.iter().flat_map(|p| &p.mutates) {
            if let ket_core::GraphOp::AddNode { node } = op {
                inspect(node);
            }
            if let Some(n) = endpoint.graph.get_node(op.target_node_id()) {
                inspect(n);
            }
        }
        Ok(())
    }
}

impl KetWorkspaceServer {
    pub fn range_diff(&self, query: &DiffQuery) -> Result<RangeDiff, String> {
        let policy = self.history_policy()?;
        self.range_diff_for_policy(query, &policy)
    }

    /// Compute a range diff under an explicit caller [`ket_crypto::CapabilityPolicy`].
    pub fn range_diff_for_policy(
        &self,
        query: &DiffQuery,
        policy: &ket_crypto::CapabilityPolicy,
    ) -> Result<RangeDiff, String> {
        let history = self.history()?;
        let redaction = self.redaction_snapshot();
        let read = |n: &SemanticNode| {
            self.check_text_path(n.file_path.as_deref().ok_or("opaque")?)
                .map_err(|_| "opaque")?;
            let text = read_text(&self.registry, self.object_store.chunk_store(), n)?;
            if redaction.redact_text(&text) != text {
                return Err("restricted");
            }
            Ok(text)
        };
        let allowed = |n: &SemanticNode| policy.allows_read_module(&n.module);
        history.compare_inner(
            query,
            |_| None,
            &self.releases,
            View {
                workspace: Some(self),
                ..View::shared(&allowed, &read)
            },
        )
    }

    fn history_policy(&self) -> Result<ket_crypto::CapabilityPolicy, String> {
        self.effective_actor_policy(&self.local_signer()?.actor_id)
            .ok_or_else(|| "Historical read unavailable for this actor".into())
    }
}

/// Bound the whole reconstruction chain, including dictionaries for small delta targets.
pub fn read_text(
    registry: &LanguageRegistry,
    resolver: &dyn ChunkResolver,
    node: &SemanticNode,
) -> Result<String, &'static str> {
    let path = node.file_path.as_deref().ok_or("opaque")?;
    let bytes = source_bytes(resolver, node)?;
    if registry.claims_tracked_asset(path, &bytes) {
        return Err("handler");
    }
    validate_text(&bytes)
}

fn source_bytes(
    resolver: &dyn ChunkResolver,
    node: &SemanticNode,
) -> Result<Vec<u8>, &'static str> {
    let bytes = if let Some(blob) = &node.blob_ref {
        blob.validate().map_err(|_| "unavailable")?;
        let mut digest = blob.chunk_manifest.clone().ok_or("unavailable")?;
        let mut remaining = 8 * 1024 * 1024u64;
        for depth in 0.. {
            if depth > ket_lang::DEFAULT_MAX_DELTA_CHAIN_DEPTH {
                return Err("inputLimit");
            }
            let manifest = resolver.get_manifest(&digest).map_err(|_| "unavailable")?;
            manifest.validate_structure().map_err(|_| "unavailable")?;
            if depth == 0 {
                manifest
                    .verify_matches_blob_ref(&digest, blob)
                    .map_err(|_| "unavailable")?;
            }
            remaining = remaining
                .checked_sub(manifest.byte_len)
                .ok_or("inputLimit")?;
            match manifest.recipe {
                StorageRecipe::ZstdCausalDelta {
                    parent_manifest,
                    delta_byte_len,
                    ..
                } => {
                    remaining = remaining.checked_sub(delta_byte_len).ok_or("inputLimit")?;
                    digest = parent_manifest;
                }
                StorageRecipe::Custom { .. } => return Err("handler"),
                StorageRecipe::FastCdc { chunks, .. } if chunks.len() > 1024 => {
                    return Err("inputLimit")
                }
                _ => break,
            }
        }
        resolver.reconstruct_blob(blob).map_err(|_| "unavailable")?
    } else {
        node.body.as_bytes().to_vec()
    };
    Ok(bytes)
}

fn validate_text(bytes: &[u8]) -> Result<String, &'static str> {
    text_merge::validate(bytes).map(str::to_owned).map_err(|e| {
        if e.contains("budget") {
            "lineLimit"
        } else {
            "binary"
        }
    })
}
