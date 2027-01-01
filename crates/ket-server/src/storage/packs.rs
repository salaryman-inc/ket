//! An immutable pack is addressed by its index digest, which commits to each member digest.
//! GC publishes the verified survivors before deleting a partially live pack.

use super::{unix_now, BatchDeleteResult, ObjectStore, S3ObjectStore, StorageError};
use ket_workspace::remote::pack::{self, Index};
use ket_lang::sha512_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

type Result<T> = std::result::Result<T, StorageError>;
const PREFIX: &str = "kcp-";
#[derive(Default)]
struct Catalog {
    packs: BTreeMap<String, Arc<Index>>,
    locations: BTreeMap<String, Arc<str>>,
}

#[derive(Default)]
pub(super) struct Cache {
    catalog: Option<(String, i64, Arc<Catalog>)>,
    revision: i64,
    indexes: BTreeMap<String, Arc<Index>>,
    hot: Option<(String, String, Arc<Vec<u8>>)>,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PackCache")
    }
}

fn address(bytes: &[u8], count: usize) -> String {
    format!(
        "{PREFIX}{count}-{}",
        sha512_hex(&bytes[..pack::HEADER + pack::ENTRY * count])
    )
}

impl S3ObjectStore {
    fn read_index(&self, ns: &str, name: &str, size: u64) -> Result<Arc<Index>> {
        let invalid = || StorageError::Codec("invalid S3 pack index".into());
        let count = name
            .strip_prefix(PREFIX)
            .and_then(|s| s.split_once('-'))
            .and_then(|(n, _)| n.parse::<usize>().ok())
            .filter(|n| (1..=pack::MAX_COUNT).contains(n))
            .ok_or_else(invalid)?;
        let cached = self
            .packs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .indexes
            .get(name)
            .cloned();
        if let Some(index) = cached {
            if index.values().map(|r| r.end as u64).max() != Some(size) {
                return Err(invalid());
            }
            return Ok(index);
        }
        let len = pack::HEADER + pack::ENTRY * count;
        let (url, uri, host) = self.build_url_and_uri(&self.full_key(ns, name)?)?;
        let mut req = self
            .agent
            .get(url)
            .header("Range", format!("bytes=0-{}", len - 1));
        for (k, v) in self.sign_sigv4_headers("GET", &uri, "", &host, &[], unix_now())? {
            req = req.header(k, v);
        }
        let mut resp = req
            .call()
            .map_err(|e| StorageError::Remote(e.to_string()))?;
        if resp.status().as_u16() != 206 {
            return Err(invalid());
        }
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(len as u64)
            .read_to_vec()
            .map_err(|_| invalid())?;
        if bytes.len() != len || address(&bytes, count) != name {
            return Err(invalid());
        }
        let index = Arc::new(
            pack::index(&bytes, usize::try_from(size).map_err(|_| invalid())?)
                .map_err(StorageError::Codec)?,
        );
        if index.len() != count {
            return Err(invalid());
        }
        let mut cache = self
            .packs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.indexes.len() >= 128 {
            cache.indexes.clear();
        }
        cache.indexes.insert(name.to_owned(), index.clone());
        Ok(index)
    }

    pub(crate) fn bind_metadata(&self, metadata: &Arc<dyn super::MetadataStore>) {
        let _ = self.metadata.set(Arc::downgrade(metadata));
    }

    fn revision(&self, ns: &str, advance: bool) -> Result<Option<i64>> {
        let Some(metadata) = self.metadata.get().and_then(std::sync::Weak::upgrade) else {
            return Ok(None);
        };
        if let Some(shared) = metadata.coordination() {
            return shared.pack_revision(ns, advance).map(Some);
        }
        let mut cache = self
            .packs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if advance {
            cache.revision += 1;
        }
        Ok(Some(cache.revision))
    }

    fn catalog(&self, ns: &str) -> Result<Arc<Catalog>> {
        let version = self.revision(ns, false)?;
        if let Some(rev) = version {
            let cache = self
                .packs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((tenant, cached_rev, indexes)) = &cache.catalog {
                if tenant == ns && *cached_rev == rev {
                    return Ok(indexes.clone());
                }
            }
        }
        let mut catalog = Catalog::default();
        for (name, size) in self.raw_list_objects_with_sizes(ns, PREFIX)? {
            let index = self.read_index(ns, &name, size)?;
            let location: Arc<str> = Arc::from(name.as_str());
            for key in index.keys() {
                catalog.locations.insert(key.clone(), location.clone());
            }
            catalog.packs.insert(name, index);
        }
        let catalog = Arc::new(catalog);
        if let Some(rev) = version {
            self.packs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .catalog = Some((ns.into(), rev, catalog.clone()));
        }
        Ok(catalog)
    }

    fn read_pack(&self, ns: &str, name: &str) -> Result<Arc<Vec<u8>>> {
        if let Some((tenant, key, bytes)) = &self
            .packs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hot
        {
            if tenant == ns && key == name {
                return Ok(bytes.clone());
            }
        }
        let bytes = Arc::new(
            self.raw_get_object(ns, name)?
                .ok_or_else(|| StorageError::NotFound(name.into()))?,
        );
        let entries = pack::verify(&bytes).map_err(StorageError::Codec)?;
        if address(&bytes, entries.len()) != name {
            return Err(StorageError::Codec("pack index digest mismatch".into()));
        }
        self.packs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hot = Some((ns.into(), name.into(), bytes.clone()));
        Ok(bytes)
    }

    /// Verify the complete batch before making any member visible.
    pub fn put_pack(&self, ns: &str, bytes: &[u8]) -> Result<bool> {
        let index = pack::verify(bytes).map_err(StorageError::Codec)?;
        let name = address(bytes, index.len());
        let created = self.raw_put_object(ns, &name, bytes)?;
        if !created && self.raw_get_object(ns, &name)?.as_deref() != Some(bytes) {
            return Err(StorageError::Codec("corrupt existing pack".into()));
        }
        self.revision(ns, true)?;
        Ok(created)
    }

    fn sweep_members(&self, ns: &str, keys: &[String]) -> Result<()> {
        let dead: BTreeSet<_> = keys.iter().collect();
        for (name, index) in &self.catalog(ns)?.packs {
            if !index.keys().any(|key| dead.contains(key)) {
                continue;
            }
            if index.keys().any(|key| !dead.contains(key)) {
                let bytes = self.read_pack(ns, name)?;
                let live: Vec<_> = index
                    .iter()
                    .filter(|(key, _)| !dead.contains(key))
                    .map(|(key, r)| (key[6..134].to_string(), bytes[r.clone()].to_vec()))
                    .collect();
                self.put_pack(ns, &pack::encode(&live).map_err(StorageError::Codec)?)?;
            }
            self.raw_delete_object(ns, name)?;
            self.revision(ns, true)?;
        }
        Ok(())
    }
}

impl ObjectStore for S3ObjectStore {
    fn s3(&self) -> Option<&S3ObjectStore> {
        Some(self)
    }
    fn put_object(&self, ns: &str, key: &str, bytes: &[u8]) -> Result<bool> {
        if key.starts_with("chunk-") && bytes.len() < pack::SMALL {
            let hash = sha512_hex(bytes);
            if key != format!("chunk-{hash}.bin") {
                return Err(StorageError::Codec("invalid SHA-512 chunk".into()));
            }
            if self.has_object(ns, key)? {
                return Ok(false);
            }
            return self.put_pack(
                ns,
                &pack::encode(&[(hash, bytes.to_vec())]).map_err(StorageError::Codec)?,
            );
        }
        self.raw_put_object(ns, key, bytes)
    }
    fn get_object(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        if key.starts_with("chunk-") {
            let catalog = self.catalog(ns)?;
            if let Some(name) = catalog.locations.get(key) {
                let range = &catalog.packs[name.as_ref()][key];
                let bytes = self.read_pack(ns, name)?;
                return Ok(Some(bytes[range.clone()].to_vec()));
            }
        }
        self.raw_get_object(ns, key)
    }
    fn has_object(&self, ns: &str, key: &str) -> Result<bool> {
        Ok(self.object_size(ns, key)?.is_some())
    }
    fn object_size(&self, ns: &str, key: &str) -> Result<Option<u64>> {
        if key.starts_with("chunk-") {
            let catalog = self.catalog(ns)?;
            if let Some(name) = catalog.locations.get(key) {
                return Ok(Some(catalog.packs[name.as_ref()][key].len() as u64));
            }
        }
        self.raw_object_size(ns, key)
    }
    fn list_objects(&self, ns: &str, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .list_objects_with_sizes(ns, prefix)?
            .into_iter()
            .map(|(key, _)| key)
            .collect())
    }
    fn list_objects_with_sizes(&self, ns: &str, prefix: &str) -> Result<Vec<(String, u64)>> {
        let filter = if "chunk-".starts_with(prefix) || prefix.starts_with("chunk-") {
            ""
        } else {
            prefix
        };
        let mut out = BTreeMap::new();
        for (key, size) in self.raw_list_objects_with_sizes(ns, filter)? {
            if key.starts_with(PREFIX) {
                for (member, range) in self.read_index(ns, &key, size)?.iter() {
                    if member.starts_with(prefix) {
                        out.insert(member.clone(), range.len() as u64);
                    }
                }
            } else if key.starts_with(prefix) {
                out.insert(key, size);
            }
        }
        Ok(out.into_iter().collect())
    }
    fn delete_object(&self, ns: &str, key: &str) -> Result<()> {
        if key.starts_with("chunk-") {
            self.sweep_members(ns, &[key.to_string()])?;
        }
        self.raw_delete_object(ns, key)
    }
    fn delete_objects(&self, ns: &str, keys: &[String]) -> Result<BatchDeleteResult> {
        if keys.iter().any(|key| key.starts_with("chunk-")) {
            self.sweep_members(ns, keys)?;
        }
        self.raw_delete_objects(ns, keys)
    }
}
