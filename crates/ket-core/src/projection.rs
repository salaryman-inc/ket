//! Versioned project-configurable canonical projection settings, validation, and
//! visibility-context keys shared across checkout, export, lenses, and future personal
//! projection (`#323`, `#324`).

use crate::info_flow::BodyOnlyExportPolicy;
use crate::{NodeKind, SemanticGraph};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeSet;
use std::fmt;

/// Current schema version for [`CanonicalProjectionConfig`].
pub const CANONICAL_PROJECTION_SCHEMA_VERSION: u32 = 1;

/// Tracked repository filename carrying versioned project canonical projection settings.
pub const CANONICAL_PROJECTION_FILE: &str = "ket.projection.json";

/// Versioned JSON-RPC sub-protocol used between the host and language plugins for formatting.
pub const CANONICAL_FORMAT_PROTOCOL: &str = "ket.format/v1";

/// Pinned identifier for the built-in Rust canonical formatter inside `ket-lang-rust`.
pub const RUST_BUILTIN_FORMATTER_VERSION: &str = "ket-rust-fmt-v1";

/// Pinned identifier for the built-in TypeScript canonical formatter inside `ket-lang-ts`.
pub const TS_BUILTIN_FORMATTER_VERSION: &str = "ket-ts-fmt-v1";

const fn default_schema_version() -> u32 {
    CANONICAL_PROJECTION_SCHEMA_VERSION
}

const fn default_line_width() -> u32 {
    100
}

const fn default_rust_indent_width() -> u8 {
    4
}

const fn default_ts_indent_width() -> u8 {
    2
}

fn default_rust_edition() -> String {
    "2021".to_owned()
}

/// Explicit projection mode selected for checkout, export, Git bridge, or lenses.
///
/// Unconfigured repositories default to [`ProjectionMode::Preserved`] so Git round trips
/// keep minimal `#322` diffs and existing behavior remains unchanged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectionMode {
    #[default]
    Preserved,
    Canonical,
}

impl ProjectionMode {
    /// Parse a CLI flag or configuration value into a [`ProjectionMode`].
    pub fn parse_mode(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "preserved" => Ok(Self::Preserved),
            "canonical" => Ok(Self::Canonical),
            other => Err(format!(
                "Unsupported projection mode '{other}'. Expected 'preserved' or 'canonical'."
            )),
        }
    }

    /// Stable machine-readable label for this projection mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preserved => "preserved",
            Self::Canonical => "canonical",
        }
    }

    /// Returns `true` when this mode is [`ProjectionMode::Canonical`].
    pub const fn is_canonical(self) -> bool {
        matches!(self, Self::Canonical)
    }
}

impl fmt::Display for ProjectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Indentation character style for canonical projection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndentStyle {
    #[default]
    Spaces,
    Tabs,
}

impl IndentStyle {
    /// Stable label for this indentation style.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spaces => "spaces",
            Self::Tabs => "tabs",
        }
    }
}

/// Line ending style for canonical projection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LineEnding {
    #[default]
    Lf,
    Crlf,
}

impl LineEnding {
    /// Concrete line terminator string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }

    /// Stable config label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Lf => "lf",
            Self::Crlf => "crlf",
        }
    }
}

/// Pinned formatter backend for Rust (`rs`) canonical projection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RustFormatterBackend {
    #[default]
    Builtin,
    Rustfmt,
}

impl RustFormatterBackend {
    /// Stable backend identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Rustfmt => "rustfmt",
        }
    }
}

/// Trailing comma policy for Rust canonical formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RustTrailingComma {
    #[default]
    Vertical,
    Always,
    Never,
}

impl RustTrailingComma {
    /// Stable label for this trailing comma policy.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vertical => "vertical",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

/// Project-level canonical formatting configuration for Rust (`rs`) modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RustCanonicalFormatConfig {
    #[serde(default)]
    pub backend: RustFormatterBackend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_sha512: Option<String>,
    #[serde(default = "default_rust_edition")]
    pub edition: String,
    #[serde(default = "default_line_width")]
    pub line_width: u32,
    #[serde(default)]
    pub indent_style: IndentStyle,
    #[serde(default = "default_rust_indent_width")]
    pub indent_width: u8,
    #[serde(default)]
    pub line_ending: LineEnding,
    #[serde(default)]
    pub trailing_comma: RustTrailingComma,
}

impl Default for RustCanonicalFormatConfig {
    fn default() -> Self {
        Self {
            backend: RustFormatterBackend::Builtin,
            backend_version: None,
            backend_path: None,
            backend_sha512: None,
            edition: default_rust_edition(),
            line_width: default_line_width(),
            indent_style: IndentStyle::Spaces,
            indent_width: default_rust_indent_width(),
            line_ending: LineEnding::Lf,
            trailing_comma: RustTrailingComma::Vertical,
        }
    }
}

impl RustCanonicalFormatConfig {
    /// Effective pinned formatter version string used for cache keys and verification.
    pub fn effective_version(&self) -> Result<&str, String> {
        match self.backend {
            RustFormatterBackend::Builtin => Ok(self
                .backend_version
                .as_deref()
                .unwrap_or(RUST_BUILTIN_FORMATTER_VERSION)),
            RustFormatterBackend::Rustfmt => self
                .backend_version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    "canonicalProjection.rust.backendVersion must be explicitly pinned when backend is 'rustfmt'".to_owned()
                }),
        }
    }

    /// Validate all Rust canonical formatting options and detect conflicts.
    pub fn validate(&self) -> Result<(), String> {
        validate_common_layout(
            "canonicalProjection.rust",
            self.line_width,
            self.indent_width,
        )?;
        if !matches!(self.edition.as_str(), "2018" | "2021" | "2024") {
            return Err(format!(
                "Unsupported canonicalProjection.rust.edition '{}'. Supported editions: 2018, 2021, 2024.",
                self.edition
            ));
        }
        validate_backend_pin(
            "canonicalProjection.rust",
            self.backend == RustFormatterBackend::Builtin,
            RUST_BUILTIN_FORMATTER_VERSION,
            self.backend.as_str(),
            self.backend_version.as_deref(),
            self.backend_path.as_deref(),
            self.backend_sha512.as_deref(),
        )?;
        if self.backend == RustFormatterBackend::Rustfmt
            && self.trailing_comma != RustTrailingComma::Vertical
        {
            let ver = self.effective_version()?;
            if !ver.to_ascii_lowercase().contains("nightly") {
                return Err(format!(
                    "Conflicting Rust canonical projection options: trailingComma='{}' is not supported on stable rustfmt ('{ver}'). Use trailingComma='vertical', pin a nightly rustfmt version, or use backend='builtin'.",
                    self.trailing_comma.as_str()
                ));
            }
        }
        Ok(())
    }

    /// Return the single indentation step string for the built-in Rust formatter.
    pub fn indent_unit(&self) -> String {
        match self.indent_style {
            IndentStyle::Spaces => " ".repeat(usize::from(self.indent_width)),
            IndentStyle::Tabs => "\t".to_owned(),
        }
    }
}

/// Pinned formatter backend for TypeScript (`ts`) canonical projection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TsFormatterBackend {
    #[default]
    Builtin,
    Prettier,
}

impl TsFormatterBackend {
    /// Stable backend identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Prettier => "prettier",
        }
    }
}

/// Statement-terminating semicolon policy for TypeScript canonical formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TsSemicolons {
    #[default]
    Always,
    AsNeeded,
}

impl TsSemicolons {
    /// Stable config label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::AsNeeded => "as-needed",
        }
    }
}

/// Quote normalization policy for TypeScript canonical formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TsQuoteStyle {
    #[default]
    Preserve,
    Double,
    Single,
}

impl TsQuoteStyle {
    /// Stable config label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preserve => "preserve",
            Self::Double => "double",
            Self::Single => "single",
        }
    }
}

/// Trailing comma policy for TypeScript canonical formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TsTrailingComma {
    #[default]
    All,
    Es5,
    None,
}

impl TsTrailingComma {
    /// Stable config label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Es5 => "es5",
            Self::None => "none",
        }
    }
}

/// Single-parameter arrow function parenthesization policy for TypeScript canonical formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TsArrowParens {
    #[default]
    Always,
    Avoid,
}

impl TsArrowParens {
    /// Stable config label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Avoid => "avoid",
        }
    }
}

/// Project-level canonical formatting configuration for TypeScript/TSX/JS (`ts`) modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TsCanonicalFormatConfig {
    #[serde(default)]
    pub backend: TsFormatterBackend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_sha512: Option<String>,
    #[serde(default = "default_line_width")]
    pub line_width: u32,
    #[serde(default)]
    pub indent_style: IndentStyle,
    #[serde(default = "default_ts_indent_width")]
    pub indent_width: u8,
    #[serde(default)]
    pub line_ending: LineEnding,
    #[serde(default)]
    pub semicolons: TsSemicolons,
    #[serde(default)]
    pub quote_style: TsQuoteStyle,
    #[serde(default)]
    pub trailing_comma: TsTrailingComma,
    #[serde(default)]
    pub arrow_parens: TsArrowParens,
}

impl Default for TsCanonicalFormatConfig {
    fn default() -> Self {
        Self {
            backend: TsFormatterBackend::Builtin,
            backend_version: None,
            backend_path: None,
            backend_sha512: None,
            line_width: default_line_width(),
            indent_style: IndentStyle::Spaces,
            indent_width: default_ts_indent_width(),
            line_ending: LineEnding::Lf,
            semicolons: TsSemicolons::Always,
            quote_style: TsQuoteStyle::Preserve,
            trailing_comma: TsTrailingComma::All,
            arrow_parens: TsArrowParens::Always,
        }
    }
}

impl TsCanonicalFormatConfig {
    /// Effective pinned formatter version string used for cache keys and verification.
    pub fn effective_version(&self) -> Result<&str, String> {
        match self.backend {
            TsFormatterBackend::Builtin => Ok(self
                .backend_version
                .as_deref()
                .unwrap_or(TS_BUILTIN_FORMATTER_VERSION)),
            TsFormatterBackend::Prettier => self
                .backend_version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    "canonicalProjection.typescript.backendVersion must be explicitly pinned when backend is 'prettier'".to_owned()
                }),
        }
    }

    /// Validate all TypeScript canonical formatting options and detect conflicts.
    pub fn validate(&self) -> Result<(), String> {
        validate_common_layout(
            "canonicalProjection.typescript",
            self.line_width,
            self.indent_width,
        )?;
        validate_backend_pin(
            "canonicalProjection.typescript",
            self.backend == TsFormatterBackend::Builtin,
            TS_BUILTIN_FORMATTER_VERSION,
            self.backend.as_str(),
            self.backend_version.as_deref(),
            self.backend_path.as_deref(),
            self.backend_sha512.as_deref(),
        )?;
        if self.backend == TsFormatterBackend::Prettier && self.quote_style == TsQuoteStyle::Preserve
        {
            return Err(
                "Conflicting TypeScript canonical projection options: backend='prettier' does not support quoteStyle='preserve'. Set quoteStyle to 'double' or 'single', or use backend='builtin'."
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Return the single indentation step string for the built-in TypeScript formatter.
    pub fn indent_unit(&self) -> String {
        match self.indent_style {
            IndentStyle::Spaces => " ".repeat(usize::from(self.indent_width)),
            IndentStyle::Tabs => "\t".to_owned(),
        }
    }
}

fn validate_common_layout(prefix: &str, line_width: u32, indent_width: u8) -> Result<(), String> {
    if !(40..=320).contains(&line_width) {
        return Err(format!(
            "Invalid {prefix}.lineWidth={line_width}: must be between 40 and 320."
        ));
    }
    if !(1..=16).contains(&indent_width) {
        return Err(format!(
            "Invalid {prefix}.indentWidth={indent_width}: must be between 1 and 16."
        ));
    }
    if line_width < u32::from(indent_width).saturating_mul(4) {
        return Err(format!(
            "Conflicting {prefix} layout options: lineWidth ({line_width}) must be at least 4 * indentWidth ({indent_width})."
        ));
    }
    Ok(())
}

fn validate_backend_pin(
    prefix: &str,
    is_builtin: bool,
    builtin_version: &str,
    backend_name: &str,
    backend_version: Option<&str>,
    backend_path: Option<&str>,
    backend_sha512: Option<&str>,
) -> Result<(), String> {
    if is_builtin {
        if let Some(ver) = backend_version {
            if ver.trim() != builtin_version {
                return Err(format!(
                    "Pinned {prefix}.backendVersion '{ver}' does not match available builtin formatter version '{builtin_version}'."
                ));
            }
        }
        if backend_path.is_some() {
            return Err(format!(
                "Conflicting {prefix} options: backendPath cannot be set when backend is 'builtin'."
            ));
        }
        if backend_sha512.is_some() {
            return Err(format!(
                "Conflicting {prefix} options: backendSha512 cannot be set when backend is 'builtin'."
            ));
        }
        return Ok(());
    }

    let ver = backend_version.map_or_default(str::trim);
    if ver.is_empty() {
        return Err(format!(
            "{prefix}.backendVersion must be explicitly pinned when backend is '{backend_name}'."
        ));
    }
    if ver.len() > 128 || ver.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!(
            "Invalid {prefix}.backendVersion: must be 1..=128 printable characters."
        ));
    }
    if let Some(path) = backend_path {
        let trimmed = path.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return Err(format!(
                "Invalid {prefix}.backendPath: must be a non-empty path without control characters."
            ));
        }
        if !std::path::Path::new(trimmed).is_absolute() {
            return Err(format!(
                "Invalid {prefix}.backendPath '{trimmed}': pinned external formatter path must be absolute."
            ));
        }
    }
    if let Some(digest) = backend_sha512 {
        let valid = digest.len() == 128 && digest.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid {
            return Err(format!(
                "Invalid {prefix}.backendSha512: expected 128 hexadecimal characters."
            ));
        }
    }
    Ok(())
}

/// Versioned project configuration governing deterministic canonical projection (`#323`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalProjectionConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub default_mode: ProjectionMode,
    #[serde(default)]
    pub rust: RustCanonicalFormatConfig,
    #[serde(default)]
    pub typescript: TsCanonicalFormatConfig,
}

impl Default for CanonicalProjectionConfig {
    fn default() -> Self {
        Self {
            schema_version: CANONICAL_PROJECTION_SCHEMA_VERSION,
            default_mode: ProjectionMode::Preserved,
            rust: RustCanonicalFormatConfig::default(),
            typescript: TsCanonicalFormatConfig::default(),
        }
    }
}

impl CanonicalProjectionConfig {
    /// Returns `true` when this configuration equals the compiled default configuration.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Validate schema version and all per-language formatting options and conflicts.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != CANONICAL_PROJECTION_SCHEMA_VERSION {
            return Err(format!(
                "Unsupported canonicalProjection.schemaVersion {}. Expected {CANONICAL_PROJECTION_SCHEMA_VERSION}.",
                self.schema_version
            ));
        }
        self.rust.validate()?;
        self.typescript.validate()?;
        Ok(())
    }

    /// Validate configuration loaded from a tracked repository asset (`ket.projection.json`).
    ///
    /// Tracked repository files may never specify host-local `backendPath` executables.
    pub fn validate_tracked(&self) -> Result<(), String> {
        self.validate()?;
        if self.rust.backend_path.is_some() {
            return Err(format!(
                "Tracked {CANONICAL_PROJECTION_FILE} cannot specify rust.backendPath; pin rust.backendVersion (and optional rust.backendSha512) instead."
            ));
        }
        if self.typescript.backend_path.is_some() {
            return Err(format!(
                "Tracked {CANONICAL_PROJECTION_FILE} cannot specify typescript.backendPath; pin typescript.backendVersion (and optional typescript.backendSha512) instead."
            ));
        }
        Ok(())
    }

    /// Parse and strictly validate a JSON [`CanonicalProjectionConfig`].
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let cfg: Self = serde_json::from_str(raw)
            .map_err(|e| format!("Invalid canonical projection configuration: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse and strictly validate a tracked repository `ket.projection.json` asset.
    pub fn from_tracked_json_str(raw: &str) -> Result<Self, String> {
        let cfg: Self = serde_json::from_str(raw)
            .map_err(|e| format!("Invalid {CANONICAL_PROJECTION_FILE}: {e}"))?;
        cfg.validate_tracked()?;
        Ok(cfg)
    }

    /// Load a tracked `ket.projection.json` configuration from a committed [`SemanticGraph`].
    ///
    /// Ignores working-directory ambient files so projection remains deterministic across
    /// clean machines and independent of local working directories.
    pub fn from_graph(graph: &SemanticGraph) -> Result<Option<Self>, String> {
        let mut found: Option<&str> = None;
        for node in graph.nodes.values() {
            if node.is_opaque_scope() {
                continue;
            }
            if node.kind == NodeKind::Asset
                && node.file_path.as_deref() == Some(CANONICAL_PROJECTION_FILE)
            {
                if node.blob_ref.is_some() {
                    return Err(format!(
                        "{CANONICAL_PROJECTION_FILE} must be stored inline as UTF-8 JSON"
                    ));
                }
                if found.replace(node.body.as_str()).is_some() {
                    return Err(format!(
                        "Duplicate {CANONICAL_PROJECTION_FILE} asset nodes in graph"
                    ));
                }
            }
        }
        found.map(Self::from_tracked_json_str).transpose()
    }

    /// Serialize to deterministic JSON bytes.
    pub fn to_canonical_json(&self) -> Result<String, String> {
        self.validate()?;
        serde_json::to_string(self)
            .map_err(|e| format!("Serialize canonical projection config: {e}"))
    }

    /// Compute the deterministic `SHA-512` digest of the effective configuration for `language`.
    pub fn effective_config_digest(&self, language: &str) -> Result<String, String> {
        self.validate()?;
        let serialized = match language {
            "rs" => serde_json::to_vec(&serde_json::json!({
                "schemaVersion": self.schema_version,
                "language": "rs",
                "backend": self.rust.backend.as_str(),
                "backendVersion": self.rust.effective_version()?,
                "backendSha512": self.rust.backend_sha512.as_deref().map(str::to_ascii_lowercase),
                "edition": self.rust.edition,
                "lineWidth": self.rust.line_width,
                "indentStyle": self.rust.indent_style.as_str(),
                "indentWidth": self.rust.indent_width,
                "lineEnding": self.rust.line_ending.label(),
                "trailingComma": self.rust.trailing_comma.as_str(),
            }))
            .map_err(|e| e.to_string())?,
            "ts" => serde_json::to_vec(&serde_json::json!({
                "schemaVersion": self.schema_version,
                "language": "ts",
                "backend": self.typescript.backend.as_str(),
                "backendVersion": self.typescript.effective_version()?,
                "backendSha512": self.typescript.backend_sha512.as_deref().map(str::to_ascii_lowercase),
                "lineWidth": self.typescript.line_width,
                "indentStyle": self.typescript.indent_style.as_str(),
                "indentWidth": self.typescript.indent_width,
                "lineEnding": self.typescript.line_ending.label(),
                "semicolons": self.typescript.semicolons.as_str(),
                "quoteStyle": self.typescript.quote_style.as_str(),
                "trailingComma": self.typescript.trailing_comma.as_str(),
                "arrowParens": self.typescript.arrow_parens.as_str(),
            }))
            .map_err(|e| e.to_string())?,
            other => {
                return Err(format!(
                    "Canonical projection configuration is only defined for 'rs' and 'ts', not '{other}'"
                ));
            }
        };
        Ok(hex::encode(Sha512::digest(&serialized)))
    }
}

/// Visibility and confidentiality boundary key for rendered-output canonical caches.
///
/// Ensures public, redacted, authorized-decrypted, private-lens, and personal projections
/// never share cache entries across visibility boundaries and never persist confidential
/// output into shared disk caches.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalVisibilityContext {
    pub scope: String,
    pub allow_shared_disk_cache: bool,
}

impl Default for CanonicalVisibilityContext {
    fn default() -> Self {
        Self::checkout_standard()
    }
}

impl CanonicalVisibilityContext {
    /// Visibility context for public-surface exports (`git-export`, `git-sync`).
    pub fn public(body_only_policy: BodyOnlyExportPolicy) -> Self {
        let label = match body_only_policy {
            BodyOnlyExportPolicy::ContractStubs => "public:contract-stubs",
            BodyOnlyExportPolicy::Omit => "public:omit-body-only",
        };
        Self {
            scope: label.to_owned(),
            allow_shared_disk_cache: true,
        }
    }

    /// Visibility context for standard non-confidential checkouts and exports.
    pub fn checkout_standard() -> Self {
        Self {
            scope: "checkout:standard".to_owned(),
            allow_shared_disk_cache: true,
        }
    }

    /// Visibility context for an authorized lens materialization.
    ///
    /// Any private lens or file containing decrypted confidential nodes gets a distinct
    /// scope digest and disables shared disk caching.
    pub fn authorized_lens(
        decrypted_confidential: bool,
        private_lens: bool,
        decrypted_node_ids: &BTreeSet<String>,
    ) -> Self {
        if !decrypted_confidential && !private_lens && decrypted_node_ids.is_empty() {
            return Self {
                scope: "lens:public".to_owned(),
                allow_shared_disk_cache: true,
            };
        }
        let mut hasher = Sha512::new();
        hasher.update(if private_lens {
            b"private-lens\0".as_slice()
        } else {
            b"authorized-lens\0".as_slice()
        });
        for id in decrypted_node_ids {
            hasher.update(id.as_bytes());
            hasher.update(b"\0");
        }
        let digest = hex::encode(hasher.finalize());
        let prefix = if private_lens {
            "private-lens"
        } else {
            "authorized-confidential"
        };
        Self {
            scope: format!("{prefix}:{}", &digest[..32]),
            allow_shared_disk_cache: false,
        }
    }

    /// Isolated visibility context reserved for local personal projection overrides (`#324`).
    pub fn personal(profile_digest: &str) -> Self {
        Self {
            scope: format!("personal:{profile_digest}"),
            allow_shared_disk_cache: false,
        }
    }

    /// Stable string identifier included in canonical cache keys.
    pub fn key_string(&self) -> &str {
        &self.scope
    }
}

/// Complete options governing a single projection invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanonicalProjectionOptions {
    pub mode: ProjectionMode,
    pub config: CanonicalProjectionConfig,
    pub visibility: CanonicalVisibilityContext,
}

impl CanonicalProjectionOptions {
    /// Construct explicit preserved-mode projection options.
    pub fn preserved() -> Self {
        Self::default()
    }

    /// Construct explicit canonical-mode projection options with validated config and visibility.
    pub fn canonical(
        config: CanonicalProjectionConfig,
        visibility: CanonicalVisibilityContext,
    ) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            mode: ProjectionMode::Canonical,
            config,
            visibility,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_preserve_existing_behavior_and_validate() {
        let cfg = CanonicalProjectionConfig::default();
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.default_mode, ProjectionMode::Preserved);
        assert!(cfg.is_default());
        assert!(cfg.validate().is_ok());
        assert!(cfg.validate_tracked().is_ok());
        assert_eq!(
            cfg.rust.effective_version().unwrap(),
            RUST_BUILTIN_FORMATTER_VERSION
        );
        assert_eq!(
            cfg.typescript.effective_version().unwrap(),
            TS_BUILTIN_FORMATTER_VERSION
        );
    }

    #[test]
    fn rejects_unknown_fields_and_bad_schema_version() {
        let unknown = r#"{"schemaVersion":1,"rust":{"unknownOption":true}}"#;
        assert!(CanonicalProjectionConfig::from_json_str(unknown).is_err());

        let bad_ver = r#"{"schemaVersion":2}"#;
        let err = CanonicalProjectionConfig::from_json_str(bad_ver).unwrap_err();
        assert!(err.contains("schemaVersion"), "{err}");
    }

    #[test]
    fn rejects_conflicting_and_unpinned_options() {
        let unpinned_rustfmt = r#"{"schemaVersion":1,"rust":{"backend":"rustfmt"}}"#;
        let err = CanonicalProjectionConfig::from_json_str(unpinned_rustfmt).unwrap_err();
        assert!(err.contains("backendVersion"), "{err}");

        let stable_rustfmt_trailing = r#"{
            "schemaVersion": 1,
            "rust": {
                "backend": "rustfmt",
                "backendVersion": "1.9.0-stable",
                "trailingComma": "always"
            }
        }"#;
        let err = CanonicalProjectionConfig::from_json_str(stable_rustfmt_trailing).unwrap_err();
        assert!(err.contains("Conflicting"), "{err}");

        let prettier_preserve = r#"{
            "schemaVersion": 1,
            "typescript": {
                "backend": "prettier",
                "backendVersion": "3.5.3",
                "quoteStyle": "preserve"
            }
        }"#;
        let err = CanonicalProjectionConfig::from_json_str(prettier_preserve).unwrap_err();
        assert!(err.contains("quoteStyle='preserve'"), "{err}");

        let builtin_with_path = r#"{
            "schemaVersion": 1,
            "rust": {
                "backend": "builtin",
                "backendPath": "/usr/bin/rustfmt"
            }
        }"#;
        assert!(CanonicalProjectionConfig::from_json_str(builtin_with_path).is_err());

        let tracked_with_path = r#"{
            "schemaVersion": 1,
            "rust": {
                "backend": "rustfmt",
                "backendVersion": "1.9.0-stable",
                "backendPath": "/usr/bin/rustfmt"
            }
        }"#;
        assert!(CanonicalProjectionConfig::from_json_str(tracked_with_path).is_ok());
        assert!(CanonicalProjectionConfig::from_tracked_json_str(tracked_with_path).is_err());
    }

    #[test]
    fn config_digest_and_visibility_keys_differentiate_all_dimensions() {
        let mut a = CanonicalProjectionConfig::default();
        let mut b = CanonicalProjectionConfig::default();
        b.rust.indent_width = 2;
        assert_ne!(
            a.effective_config_digest("rs").unwrap(),
            b.effective_config_digest("rs").unwrap()
        );
        assert_eq!(
            a.effective_config_digest("ts").unwrap(),
            b.effective_config_digest("ts").unwrap()
        );

        a.typescript.semicolons = TsSemicolons::AsNeeded;
        assert_ne!(
            a.effective_config_digest("ts").unwrap(),
            b.effective_config_digest("ts").unwrap()
        );

        let pub_stubs = CanonicalVisibilityContext::public(BodyOnlyExportPolicy::ContractStubs);
        let pub_omit = CanonicalVisibilityContext::public(BodyOnlyExportPolicy::Omit);
        let auth = CanonicalVisibilityContext::authorized_lens(
            true,
            false,
            &BTreeSet::from(["node_secret".to_owned()]),
        );
        assert!(pub_stubs.allow_shared_disk_cache);
        assert!(pub_omit.allow_shared_disk_cache);
        assert!(!auth.allow_shared_disk_cache);
        assert_ne!(pub_stubs.key_string(), pub_omit.key_string());
        assert_ne!(pub_stubs.key_string(), auth.key_string());
    }
}
