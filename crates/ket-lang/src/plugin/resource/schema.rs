use super::{document, layout, node_id, Handler};
use crate::{ResourceAdapter, ResourceDiffSummary};
use ket_core::SemanticGraph;
use std::collections::BTreeMap;

impl Handler {
    pub(super) fn schema_diff(
        &self,
        before: &SemanticGraph,
        after: &SemanticGraph,
        path: &str,
    ) -> Result<Option<ResourceDiffSummary>, String> {
        let fields = |g: &SemanticGraph| -> Result<BTreeMap<String, String>, String> {
            let mut out = BTreeMap::new();
            if let Some(doc) = document(g, self.id(), path) {
                let layout = layout(doc)?;
                if !layout.schema.is_empty() {
                    for key in layout.schema.into_iter().chain(layout.keys) {
                        let n = g
                            .get_node(&node_id(self.id(), path, &key))
                            .filter(|n| !n.is_confidential())
                            .ok_or("Missing public schema")?;
                        let value = n.blob_ref.as_ref().map_or_else(
                            || n.body.clone(),
                            |b| format!("{} bytes ({})", b.byte_len, b.sha512),
                        );
                        out.insert(key, value);
                    }
                }
            }
            Ok(out)
        };
        let a = fields(before)?;
        let b = fields(after)?;
        if a.is_empty() && b.is_empty() {
            return Ok(None);
        }
        let mut diff = ResourceDiffSummary {
            file_path: path.into(),
            adapter_id: self.id().into(),
            ..Default::default()
        };
        let mut changes = vec![];
        for (k, t) in &a {
            match b.get(k) {
                None => {
                    diff.removed.push(k.clone());
                    changes.push(format!("- {k} {t}"));
                }
                Some(u) if u != t => {
                    diff.modified.push(k.clone());
                    changes.push(format!("{k}: {t} → {u}"));
                }
                _ => (),
            }
        }
        for (k, t) in &b {
            if !a.contains_key(k) {
                diff.added.push(k.clone());
                changes.push(format!("+ {k} {t}"));
            }
        }
        diff.summary = changes.join(", ");
        Ok(Some(diff))
    }
}
