//! Workspace- and generation-scoped string and import-list sharing primitives.
//!
//! All interners in this module are strictly owned and scoped to an ingest batch,
//! block decode, graph build, or workspace generation. No process-global interner
//! retains deleted strings or shares private content across tenants or workspaces.

use crate::types::{ExternalImport, SemanticNode, SemanticNodeMeta, SymbolRefTarget};
use serde::de::{Error as DeError, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::{Borrow, Cow};
use std::collections::HashSet;
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, OnceLock};

static EMPTY_STR: OnceLock<Arc<str>> = OnceLock::new();
static EMPTY_EXT_IMPORTS: OnceLock<Arc<[ExternalImport]>> = OnceLock::new();

#[inline]
fn empty_arc_str() -> Arc<str> {
    Arc::clone(EMPTY_STR.get_or_init(|| Arc::from("")))
}

#[inline]
fn empty_arc_ext_imports() -> Arc<[ExternalImport]> {
    Arc::clone(EMPTY_EXT_IMPORTS.get_or_init(|| Arc::from(Vec::new())))
}

/// Immutable, `Arc<str>`-backed string preserving exact UTF-8, case, ordering,
/// and canonical JSON wire serialization while enabling zero-allocation sharing
/// within a bounded workspace or generation scope.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct SharedStr(Arc<str>);

impl SharedStr {
    /// Create a new `SharedStr` from a borrowed string slice.
    #[inline]
    pub fn new(value: &str) -> Self {
        if value.is_empty() {
            Self(empty_arc_str())
        } else {
            Self(Arc::from(value))
        }
    }

    /// Wrap an existing `Arc<str>` without copying.
    #[inline]
    pub const fn from_arc(arc: Arc<str>) -> Self {
        Self(arc)
    }

    /// Borrow the underlying `&str`.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the underlying `Arc<str>`.
    #[inline]
    pub const fn as_arc(&self) -> &Arc<str> {
        &self.0
    }

    /// Consume `self` and return the underlying `Arc<str>`.
    #[inline]
    pub fn into_arc(self) -> Arc<str> {
        self.0
    }

    /// Return `true` if `self` and `other` point to the exact same heap allocation.
    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Return the current strong reference count of the underlying `Arc<str>`.
    #[inline]
    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Return the byte length of the string.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` if the string is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Default for SharedStr {
    #[inline]
    fn default() -> Self {
        Self(empty_arc_str())
    }
}

impl Deref for SharedStr {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SharedStr {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for SharedStr {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl AsRef<std::path::Path> for SharedStr {
    #[inline]
    fn as_ref(&self) -> &std::path::Path {
        std::path::Path::new(&*self.0)
    }
}

impl AsRef<std::ffi::OsStr> for SharedStr {
    #[inline]
    fn as_ref(&self) -> &std::ffi::OsStr {
        std::ffi::OsStr::new(&*self.0)
    }
}

impl Borrow<str> for SharedStr {
    #[inline]
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SharedStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for SharedStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl From<&str> for SharedStr {
    #[inline]
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for SharedStr {
    #[inline]
    fn from(value: String) -> Self {
        if value.is_empty() {
            Self(empty_arc_str())
        } else {
            Self(Arc::from(value))
        }
    }
}

impl From<&String> for SharedStr {
    #[inline]
    fn from(value: &String) -> Self {
        Self::new(value.as_str())
    }
}

impl From<Arc<str>> for SharedStr {
    #[inline]
    fn from(value: Arc<str>) -> Self {
        Self(value)
    }
}

impl From<Box<str>> for SharedStr {
    #[inline]
    fn from(value: Box<str>) -> Self {
        if value.is_empty() {
            Self(empty_arc_str())
        } else {
            Self(Arc::from(value))
        }
    }
}

impl From<Cow<'_, str>> for SharedStr {
    #[inline]
    fn from(value: Cow<'_, str>) -> Self {
        match value {
            Cow::Borrowed(s) => Self::new(s),
            Cow::Owned(s) => Self::from(s),
        }
    }
}

impl From<SharedStr> for String {
    #[inline]
    fn from(value: SharedStr) -> Self {
        value.as_str().to_owned()
    }
}

impl From<&SharedStr> for String {
    #[inline]
    fn from(value: &SharedStr) -> Self {
        value.as_str().to_owned()
    }
}

impl From<SharedStr> for Arc<str> {
    #[inline]
    fn from(value: SharedStr) -> Self {
        value.0
    }
}

impl PartialEq<str> for SharedStr {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for SharedStr {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for SharedStr {
    #[inline]
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<&String> for SharedStr {
    #[inline]
    fn eq(&self, other: &&String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<SharedStr> for str {
    #[inline]
    fn eq(&self, other: &SharedStr) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<SharedStr> for &str {
    #[inline]
    fn eq(&self, other: &SharedStr) -> bool {
        *self == other.as_str()
    }
}

impl PartialEq<SharedStr> for String {
    #[inline]
    fn eq(&self, other: &SharedStr) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Serialize for SharedStr {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SharedStr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SharedStrVisitor;
        impl Visitor<'_> for SharedStrVisitor {
            type Value = SharedStr;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string")
            }

            #[inline]
            fn visit_str<E: DeError>(self, v: &str) -> Result<Self::Value, E> {
                Ok(SharedStr::new(v))
            }

            #[inline]
            fn visit_string<E: DeError>(self, v: String) -> Result<Self::Value, E> {
                Ok(SharedStr::from(v))
            }
        }
        deserializer.deserialize_str(SharedStrVisitor)
    }
}

/// Immutable, `Arc<[ExternalImport]>`-backed slice allowing all nodes in a module
/// to share identical external import lists with `O(1)` clones while preserving
/// exact JSON array wire serialization.
#[derive(Clone, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct SharedExternalImports(Arc<[ExternalImport]>);

impl SharedExternalImports {
    /// Return a shared empty import list with zero heap allocation.
    #[inline]
    pub fn empty() -> Self {
        Self(empty_arc_ext_imports())
    }

    /// Borrow the underlying slice.
    #[inline]
    pub fn as_slice(&self) -> &[ExternalImport] {
        &self.0
    }

    /// Return `true` when the list contains no imports.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Return the number of external imports.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` if `self` and `other` share the exact same underlying slice allocation.
    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Return the current strong reference count of the underlying `Arc`.
    #[inline]
    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Return an owned `Vec<ExternalImport>` copy.
    #[inline]
    pub fn to_vec(&self) -> Vec<ExternalImport> {
        self.0.to_vec()
    }
}

impl Default for SharedExternalImports {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl Deref for SharedExternalImports {
    type Target = [ExternalImport];

    #[inline]
    fn deref(&self) -> &[ExternalImport] {
        &self.0
    }
}

impl AsRef<[ExternalImport]> for SharedExternalImports {
    #[inline]
    fn as_ref(&self) -> &[ExternalImport] {
        &self.0
    }
}

impl fmt::Debug for SharedExternalImports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

impl From<Vec<ExternalImport>> for SharedExternalImports {
    #[inline]
    fn from(value: Vec<ExternalImport>) -> Self {
        if value.is_empty() {
            Self::empty()
        } else {
            Self(Arc::from(value))
        }
    }
}

impl From<Arc<[ExternalImport]>> for SharedExternalImports {
    #[inline]
    fn from(value: Arc<[ExternalImport]>) -> Self {
        if value.is_empty() {
            Self::empty()
        } else {
            Self(value)
        }
    }
}

impl From<&[ExternalImport]> for SharedExternalImports {
    #[inline]
    fn from(value: &[ExternalImport]) -> Self {
        if value.is_empty() {
            Self::empty()
        } else {
            Self(Arc::from(value))
        }
    }
}

impl FromIterator<ExternalImport> for SharedExternalImports {
    fn from_iter<T: IntoIterator<Item = ExternalImport>>(iter: T) -> Self {
        Self::from(iter.into_iter().collect::<Vec<_>>())
    }
}

impl<'a> IntoIterator for &'a SharedExternalImports {
    type Item = &'a ExternalImport;
    type IntoIter = std::slice::Iter<'a, ExternalImport>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl Serialize for SharedExternalImports {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SharedExternalImports {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Vec::<ExternalImport>::deserialize(deserializer)?;
        Ok(Self::from(items))
    }
}

/// Accounting snapshot for a [`ScopedStringInterner`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InternerStats {
    pub lookups: u64,
    pub hits: u64,
    pub misses: u64,
    pub bypassed: u64,
    pub distinct_entries: usize,
    pub distinct_bytes: usize,
    pub avoided_bytes: u64,
    pub est_table_overhead_bytes: usize,
}

/// Bounded, non-global string interner scoped to an owning ingest, decode, or build pass.
///
/// When `max_entries` is reached, subsequent distinct strings bypass the table and are
/// returned un-interned so high-cardinality input cannot grow interner memory unboundedly.
#[derive(Debug, Default)]
pub struct ScopedStringInterner {
    table: HashSet<SharedStr>,
    max_entries: Option<usize>,
    lookups: u64,
    hits: u64,
    misses: u64,
    bypassed: u64,
    distinct_bytes: usize,
    avoided_bytes: u64,
}

impl ScopedStringInterner {
    /// Construct an unbounded scoped interner.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a scoped interner with preallocated capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            table: HashSet::with_capacity(capacity),
            ..Self::default()
        }
    }

    /// Construct a scoped interner capped at `max_entries` distinct values.
    pub fn with_max_entries(capacity: usize, max_entries: usize) -> Self {
        Self {
            table: HashSet::with_capacity(capacity.min(max_entries)),
            max_entries: Some(max_entries),
            ..Self::default()
        }
    }

    /// Intern `value`, returning a shared handle if already present in this scope.
    #[inline]
    pub fn intern(&mut self, value: &str) -> SharedStr {
        if value.is_empty() {
            return SharedStr::default();
        }
        self.lookups += 1;
        if let Some(existing) = self.table.get(value) {
            self.hits += 1;
            self.avoided_bytes += value.len() as u64;
            return existing.clone();
        }
        if self
            .max_entries
            .is_some_and(|limit| self.table.len() >= limit)
        {
            self.bypassed += 1;
            return SharedStr::new(value);
        }
        self.misses += 1;
        self.distinct_bytes += value.len();
        let shared = SharedStr::new(value);
        self.table.insert(shared.clone());
        shared
    }

    /// Deduplicate an already-allocated [`SharedStr`] against this scope without allocating on miss.
    #[inline]
    pub fn intern_shared(&mut self, value: &SharedStr) -> SharedStr {
        if value.is_empty() {
            return SharedStr::default();
        }
        self.lookups += 1;
        if let Some(existing) = self.table.get(value.as_str()) {
            self.hits += 1;
            if !existing.ptr_eq(value) {
                self.avoided_bytes += value.len() as u64;
            }
            return existing.clone();
        }
        if self
            .max_entries
            .is_some_and(|limit| self.table.len() >= limit)
        {
            self.bypassed += 1;
            return value.clone();
        }
        self.misses += 1;
        self.distinct_bytes += value.len();
        self.table.insert(value.clone());
        value.clone()
    }

    /// Intern an optional string slice.
    #[inline]
    pub fn intern_opt(&mut self, value: Option<&str>) -> Option<SharedStr> {
        value.map(|v| self.intern(v))
    }

    /// Deduplicate an optional [`SharedStr`] in place.
    #[inline]
    pub fn intern_shared_opt(&mut self, value: &mut Option<SharedStr>) {
        if let Some(s) = value {
            *s = self.intern_shared(s);
        }
    }

    /// Return current interner statistics and estimated hash-table overhead.
    pub fn stats(&self) -> InternerStats {
        let cap = self.table.capacity();
        InternerStats {
            lookups: self.lookups,
            hits: self.hits,
            misses: self.misses,
            bypassed: self.bypassed,
            distinct_entries: self.table.len(),
            distinct_bytes: self.distinct_bytes,
            avoided_bytes: self.avoided_bytes,
            est_table_overhead_bytes: cap * (std::mem::size_of::<SharedStr>() + 1),
        }
    }

    /// Release all interned references held by this table.
    pub fn clear(&mut self) {
        self.table.clear();
        self.table.shrink_to_fit();
        self.distinct_bytes = 0;
    }
}

/// Per-field-family interner accounting snapshot for [`ScopedNodeInterner`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeInternerStats {
    pub languages: InternerStats,
    pub modules: InternerStats,
    pub file_paths: InternerStats,
    pub node_ids: InternerStats,
    pub import_strings: InternerStats,
    pub short_tokens: InternerStats,
    pub import_list_hits: u64,
    pub import_list_misses: u64,
    pub import_list_distinct: usize,
    pub import_list_avoided_entries: u64,
}

const MAX_SHORT_TOKEN_LEN: usize = 64;
const DEFAULT_MAX_LANGUAGES: usize = 256;
const DEFAULT_MAX_SHORT_TOKENS: usize = 4_096;
const DEFAULT_MAX_IMPORT_LISTS: usize = 131_072;
const DEFAULT_MAX_IMPORT_STRINGS: usize = 262_144;
const DEFAULT_MAX_MODULES: usize = 262_144;
const DEFAULT_MAX_FILE_PATHS: usize = 262_144;
const DEFAULT_MAX_NODE_IDS: usize = 524_288;

/// Scoped, bounded deduplicator for empirically high-benefit fields of [`SemanticNode`]
/// and [`SemanticNodeMeta`].
///
/// Intentionally skips high-cardinality/low-benefit fields (`body`, `name`,
/// `contract.signature`, `leading_trivia`, `file_header`, and projection digests)
/// where hash-table overhead exceeds duplication savings.
#[derive(Debug)]
pub struct ScopedNodeInterner {
    languages: ScopedStringInterner,
    modules: ScopedStringInterner,
    file_paths: ScopedStringInterner,
    node_ids: ScopedStringInterner,
    import_strings: ScopedStringInterner,
    short_tokens: ScopedStringInterner,
    import_lists: HashSet<SharedExternalImports>,
    max_import_lists: usize,
    import_list_hits: u64,
    import_list_misses: u64,
    import_list_avoided_entries: u64,
}

impl Default for ScopedNodeInterner {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedNodeInterner {
    /// Create a scoped node interner sized for an ingest batch or block decode.
    pub fn new() -> Self {
        Self {
            languages: ScopedStringInterner::with_max_entries(16, DEFAULT_MAX_LANGUAGES),
            modules: ScopedStringInterner::with_max_entries(256, DEFAULT_MAX_MODULES),
            file_paths: ScopedStringInterner::with_max_entries(256, DEFAULT_MAX_FILE_PATHS),
            node_ids: ScopedStringInterner::with_max_entries(512, DEFAULT_MAX_NODE_IDS),
            import_strings: ScopedStringInterner::with_max_entries(512, DEFAULT_MAX_IMPORT_STRINGS),
            short_tokens: ScopedStringInterner::with_max_entries(32, DEFAULT_MAX_SHORT_TOKENS),
            import_lists: HashSet::with_capacity(256),
            max_import_lists: DEFAULT_MAX_IMPORT_LISTS,
            import_list_hits: 0,
            import_list_misses: 0,
            import_list_avoided_entries: 0,
        }
    }

    /// Create a small scoped node interner sized for decoding a single metadata block.
    pub fn for_block() -> Self {
        Self {
            languages: ScopedStringInterner::with_max_entries(8, DEFAULT_MAX_LANGUAGES),
            modules: ScopedStringInterner::with_max_entries(32, 4_096),
            file_paths: ScopedStringInterner::with_max_entries(32, 4_096),
            node_ids: ScopedStringInterner::with_max_entries(128, 16_384),
            import_strings: ScopedStringInterner::with_max_entries(64, 8_192),
            short_tokens: ScopedStringInterner::with_max_entries(8, 256),
            import_lists: HashSet::with_capacity(32),
            max_import_lists: 4_096,
            import_list_hits: 0,
            import_list_misses: 0,
            import_list_avoided_entries: 0,
        }
    }

    /// Intern a language identifier.
    #[inline]
    pub fn intern_language(&mut self, lang: &str) -> SharedStr {
        self.languages.intern(lang)
    }

    /// Intern a module name.
    #[inline]
    pub fn intern_module(&mut self, module: &str) -> SharedStr {
        self.modules.intern(module)
    }

    /// Intern a workspace-relative file path.
    #[inline]
    pub fn intern_file_path(&mut self, path: &str) -> SharedStr {
        self.file_paths.intern(path)
    }

    /// Intern a referenced node ID.
    #[inline]
    pub fn intern_node_id(&mut self, id: &str) -> SharedStr {
        self.node_ids.intern(id)
    }

    /// Intern an import specifier or clause string.
    #[inline]
    pub fn intern_import_str(&mut self, value: &str) -> SharedStr {
        self.import_strings.intern(value)
    }

    /// Intern a short repeated formatting or directive token (capped at `MAX_SHORT_TOKEN_LEN`).
    #[inline]
    pub fn intern_short_token(&mut self, value: &str) -> SharedStr {
        if value.len() <= MAX_SHORT_TOKEN_LEN {
            self.short_tokens.intern(value)
        } else {
            SharedStr::new(value)
        }
    }

    /// Deduplicate an external import list and its inner specifier/clause strings.
    pub fn intern_external_imports(
        &mut self,
        imports: &SharedExternalImports,
    ) -> SharedExternalImports {
        if imports.is_empty() {
            return SharedExternalImports::empty();
        }
        if let Some(existing) = self.import_lists.get(imports) {
            self.import_list_hits += 1;
            if !existing.ptr_eq(imports) {
                self.import_list_avoided_entries += imports.len() as u64;
            }
            return existing.clone();
        }
        let deduped: Vec<ExternalImport> = imports
            .iter()
            .map(|ei| ExternalImport {
                specifier: self.import_strings.intern_shared(&ei.specifier),
                clause: self.import_strings.intern_shared(&ei.clause),
                is_type_only: ei.is_type_only,
            })
            .collect();
        let shared = SharedExternalImports::from(deduped);
        self.import_list_misses += 1;
        if self.import_lists.len() < self.max_import_lists {
            self.import_lists.insert(shared.clone());
        }
        shared
    }

    /// Deduplicate an external import vector into a shared slice.
    pub fn intern_external_imports_vec(
        &mut self,
        imports: Vec<ExternalImport>,
    ) -> SharedExternalImports {
        if imports.is_empty() {
            return SharedExternalImports::empty();
        }
        let shared = SharedExternalImports::from(imports);
        self.intern_external_imports(&shared)
    }

    /// Intern high-benefit fields of `node` in place within this scope.
    pub fn intern_node(&mut self, node: &mut SemanticNode) {
        node.language = self.languages.intern_shared(&node.language);
        node.module = self.modules.intern_shared(&node.module);
        self.file_paths.intern_shared_opt(&mut node.file_path);
        if let Some(ref mut d) = node.directive {
            if d.len() <= MAX_SHORT_TOKEN_LEN {
                *d = self.short_tokens.intern_shared(d);
            }
        }
        if !node.external_imports.is_empty() {
            node.external_imports = self.intern_external_imports(&node.external_imports);
        }
        for edge in &mut node.edges {
            edge.to = self.node_ids.intern_shared(&edge.to);
        }
        for span in &mut node.symbol_spans {
            if let SymbolRefTarget::Node { ref mut node_id } = span.target {
                *node_id = self.node_ids.intern_shared(node_id);
            }
        }
        for span in &mut node.contract.signature_spans {
            if let SymbolRefTarget::Node { ref mut node_id } = span.target {
                *node_id = self.node_ids.intern_shared(node_id);
            }
        }
        if let Some(ref mut layout) = node.source_layout {
            self.modules.intern_shared_opt(&mut layout.module);
            self.file_paths.intern_shared_opt(&mut layout.file_path);
            if let Some(ref mut sep) = layout.header_sep {
                if sep.len() <= MAX_SHORT_TOKEN_LEN {
                    *sep = self.short_tokens.intern_shared(sep);
                }
            }
            if let Some(ref mut suf) = layout.file_suffix {
                if suf.len() <= MAX_SHORT_TOKEN_LEN {
                    *suf = self.short_tokens.intern_shared(suf);
                }
            }
            for mid in &mut layout.module_node_ids {
                *mid = self.node_ids.intern_shared(mid);
            }
            for dep in &mut layout.import_deps {
                dep.node_id = self.node_ids.intern_shared(&dep.node_id);
                dep.module = self.modules.intern_shared(&dep.module);
                self.file_paths.intern_shared_opt(&mut dep.file_path);
                self.import_strings.intern_shared_opt(&mut dep.specifier);
            }
        }
    }

    /// Intern high-benefit fields of `meta` in place within this scope.
    pub fn intern_node_meta(&mut self, meta: &mut SemanticNodeMeta) {
        meta.language = self.languages.intern_shared(&meta.language);
        meta.module = self.modules.intern_shared(&meta.module);
        self.file_paths.intern_shared_opt(&mut meta.file_path);
        if let Some(ref mut d) = meta.directive {
            if d.len() <= MAX_SHORT_TOKEN_LEN {
                *d = self.short_tokens.intern_shared(d);
            }
        }
        if !meta.external_imports.is_empty() {
            meta.external_imports = self.intern_external_imports(&meta.external_imports);
        }
        for edge in &mut meta.edges {
            edge.to = self.node_ids.intern_shared(&edge.to);
        }
        for span in &mut meta.contract.signature_spans {
            if let SymbolRefTarget::Node { ref mut node_id } = span.target {
                *node_id = self.node_ids.intern_shared(node_id);
            }
        }
        for br in &mut meta.body_refs {
            *br = self.node_ids.intern_shared(br);
        }
    }

    /// Return aggregated accounting statistics across all interned field families.
    pub fn stats(&self) -> NodeInternerStats {
        NodeInternerStats {
            languages: self.languages.stats(),
            modules: self.modules.stats(),
            file_paths: self.file_paths.stats(),
            node_ids: self.node_ids.stats(),
            import_strings: self.import_strings.stats(),
            short_tokens: self.short_tokens.stats(),
            import_list_hits: self.import_list_hits,
            import_list_misses: self.import_list_misses,
            import_list_distinct: self.import_lists.len(),
            import_list_avoided_entries: self.import_list_avoided_entries,
        }
    }
}

/// Contiguous byte-arena string table storing immutable UTF-8 slices with a single
/// backing allocation instead of thousands of scattered per-string heap allocations.
#[derive(Debug, Clone, Default)]
pub struct CompactStrArena {
    bytes: Box<[u8]>,
}

/// Span `(offset, len)` addressing a UTF-8 slice inside a [`CompactStrArena`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArenaSpan {
    pub offset: u32,
    pub len: u32,
}

/// Builder that appends UTF-8 strings into a contiguous buffer and freezes it into
/// an immutable [`CompactStrArena`].
#[derive(Debug, Default)]
pub struct CompactStrArenaBuilder {
    buf: Vec<u8>,
}

impl CompactStrArenaBuilder {
    /// Create a builder with preallocated byte capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Append `s` and return its [`ArenaSpan`].
    #[inline]
    pub fn push(&mut self, s: &str) -> Result<ArenaSpan, String> {
        let offset = u32::try_from(self.buf.len())
            .map_err(|_| "CompactStrArena exceeded u32 byte offset".to_string())?;
        let len = u32::try_from(s.len())
            .map_err(|_| "CompactStrArena string exceeded u32 length".to_string())?;
        self.buf.extend_from_slice(s.as_bytes());
        Ok(ArenaSpan { offset, len })
    }

    /// Freeze the accumulated bytes into a compact `Box<[u8]>`.
    pub fn finish(self) -> CompactStrArena {
        CompactStrArena {
            bytes: self.buf.into_boxed_slice(),
        }
    }
}

impl CompactStrArena {
    /// Resolve `span` back to its UTF-8 string slice.
    #[inline]
    pub fn get(&self, span: ArenaSpan) -> &str {
        let start = span.offset as usize;
        let end = start + span.len as usize;
        std::str::from_utf8(&self.bytes[start..end]).unwrap_or("")
    }

    /// Return the total byte length of the backing arena.
    #[inline]
    pub const fn byte_len(&self) -> usize {
        self.bytes.len()
    }
}
