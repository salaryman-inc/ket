//! Deterministic canonical Rust formatter running inside the `ket-lang-rust` plugin trust boundary.
//!
//! Supports:
//! - `builtin` (`ket-rust-fmt-v1`): AST-guided, macro/comment/directive-preserving deterministic
//!   formatter covering complete modules and full function bodies with zero external tool dependency.
//! - `rustfmt`: pinned external `rustfmt` backend executed inside an isolated temporary directory
//!   with explicit generated config (`--config-path`), scrubbed environment, strict `--version`
//!   pin check, and zero ambient config discovery or project hooks.

use crate::rust_scope::exceeds_safe_syn_depth;
use ket_core::{
    IndentStyle, LineEnding, RustCanonicalFormatConfig, RustFormatterBackend, RustTrailingComma,
    CANONICAL_FORMAT_PROTOCOL, RUST_BUILTIN_FORMATTER_VERSION,
};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    AngleBracketedGenericArguments, Attribute, Block, Expr, ExprArray, ExprBlock, ExprCall,
    ExprClosure, ExprForLoop, ExprIf, ExprLoop, ExprMacro, ExprMatch, ExprMethodCall, ExprPath,
    ExprReference, ExprStruct, ExprTuple, ExprUnary, ExprUnsafe, ExprWhile, FieldsNamed,
    FieldsUnnamed, Generics, ImplItemMacro, Item, ItemEnum, ItemFn, ItemImpl, ItemMacro, ItemMod,
    ItemStruct, ItemTrait, Macro, Pat, PatReference, PatSlice, PatStruct, PatTuple,
    PatTupleStruct, Signature, Stmt, TraitItemMacro, Type, TypeMacro, TypePtr, TypeReference,
    TypeTuple, UseGroup, WhereClause,
};

const LOCATION_SENSITIVE_MACROS: &[&str] = &[
    "line",
    "column",
    "file",
    "module_path",
    "dbg",
    "include",
    "include_str",
    "include_bytes",
];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormatFileInput {
    file_path: String,
    source: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormatFilesRequest {
    protocol: String,
    config: RustCanonicalFormatConfig,
    #[serde(default)]
    resolved_backend_path: Option<String>,
    files: Vec<FormatFileInput>,
}

/// Handle a `plugin/format_files` RPC request inside `ket-lang-rust`.
pub(crate) fn format_files_request(params: &Value) -> Result<Value, String> {
    let req: FormatFilesRequest =
        serde_json::from_value(params.clone()).map_err(|e| format!("format_files: {e}"))?;
    if req.protocol != CANONICAL_FORMAT_PROTOCOL {
        return Err(format!(
            "Unsupported canonical format protocol '{}', expected '{CANONICAL_FORMAT_PROTOCOL}'",
            req.protocol
        ));
    }
    req.config.validate()?;

    let (formatted_files, formatter_version) = match req.config.backend {
        RustFormatterBackend::Builtin => {
            let mut out = Vec::with_capacity(req.files.len());
            for file in &req.files {
                let code = format_rust_builtin(&file.source, &req.config)
                    .map_err(|e| format!("{}: {e}", file.file_path))?;
                out.push(json!({
                    "filePath": file.file_path,
                    "code": code,
                }));
            }
            (out, RUST_BUILTIN_FORMATTER_VERSION.to_owned())
        }
        RustFormatterBackend::Rustfmt => {
            let (out, ver) = format_with_rustfmt(
                &req.files,
                &req.config,
                req.resolved_backend_path.as_deref(),
            )?;
            (out, ver)
        }
    };

    Ok(json!({
        "protocol": CANONICAL_FORMAT_PROTOCOL,
        "pluginVersion": env!("CARGO_PKG_VERSION"),
        "backend": req.config.backend.as_str(),
        "formatterVersion": formatter_version,
        "files": formatted_files,
    }))
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for attempt in 0u32..64 {
            let dir = base.join(format!("{prefix}-{pid}-{nanos}-{attempt}"));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("Failed to create isolated formatter dir: {e}")),
            }
        }
        Err("Failed to allocate unique isolated formatter dir".to_owned())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn configure_scrubbed_rustfmt_cmd(program: &str, isolated_dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.current_dir(isolated_dir);
    cmd.env_clear();
    for key in [
        "PATH",
        "Path",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("HOME", isolated_dir);
    cmd.env("XDG_CONFIG_HOME", isolated_dir);
    cmd
}

fn parse_rustfmt_version_token(version_stdout: &str) -> Option<&str> {
    let line = version_stdout.lines().next()?.trim();
    if let Some(rest) = line.strip_prefix("rustfmt ") {
        rest.split_whitespace().next()
    } else {
        line.split_whitespace().next()
    }
}

fn format_with_rustfmt(
    files: &[FormatFileInput],
    config: &RustCanonicalFormatConfig,
    resolved_backend_path: Option<&str>,
) -> Result<(Vec<Value>, String), String> {
    let pinned = config.effective_version()?;
    let program = resolved_backend_path
        .or(config.backend_path.as_deref())
        .unwrap_or("rustfmt");
    let isolated = TempDirGuard::create("ket-rustfmt")?;

    let ver_out = configure_scrubbed_rustfmt_cmd(program, isolated.path())
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            format!(
                "Canonical formatter backend 'rustfmt' (pinned '{pinned}') failed to launch '{program}': {e}. Ingestion and preserved export remain available."
            )
        })?;
    if !ver_out.status.success() {
        let stderr = String::from_utf8_lossy(&ver_out.stderr);
        return Err(format!(
            "Canonical formatter backend 'rustfmt' (pinned '{pinned}') failed '--version' check: {}",
            stderr.trim()
        ));
    }
    let ver_stdout = String::from_utf8_lossy(&ver_out.stdout);
    let actual_line = ver_stdout.lines().next().unwrap_or("").trim().to_owned();
    let actual_token = parse_rustfmt_version_token(&ver_stdout).unwrap_or("");
    if actual_token != pinned && actual_line != pinned {
        return Err(format!(
            "Canonical formatter 'rustfmt' version mismatch: pinned '{pinned}', found '{actual_line}'. Update the project pin or install rustfmt {pinned}."
        ));
    }

    let config_path = isolated.path().join("ket-rustfmt.toml");
    let mut toml_text = format!(
        "edition = \"{}\"\nmax_width = {}\ntab_spaces = {}\nhard_tabs = {}\nnewline_style = \"{}\"\n",
        config.edition,
        config.line_width,
        config.indent_width,
        config.indent_style == IndentStyle::Tabs,
        match config.line_ending {
            LineEnding::Lf => "Unix",
            LineEnding::Crlf => "Windows",
        }
    );
    if config.trailing_comma != RustTrailingComma::Vertical {
        let tc = match config.trailing_comma {
            RustTrailingComma::Always => "Always",
            RustTrailingComma::Never => "Never",
            RustTrailingComma::Vertical => "Vertical",
        };
        let _ = writeln!(toml_text, "trailing_comma = \"{tc}\"");
    }
    fs::write(&config_path, toml_text.as_bytes())
        .map_err(|e| format!("Failed to write isolated rustfmt config: {e}"))?;

    let mut out = Vec::with_capacity(files.len());
    for file in files {
        let mut child = configure_scrubbed_rustfmt_cmd(program, isolated.path())
            .arg("--config-path")
            .arg(&config_path)
            .arg("--edition")
            .arg(&config.edition)
            .arg("--emit")
            .arg("stdout")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                format!(
                    "Canonical formatter 'rustfmt' failed to spawn for '{}': {e}",
                    file.file_path
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(file.source.as_bytes()).map_err(|e| {
                format!(
                    "Canonical formatter 'rustfmt' failed writing stdin for '{}': {e}",
                    file.file_path
                )
            })?;
        }
        let output = child.wait_with_output().map_err(|e| {
            format!(
                "Canonical formatter 'rustfmt' failed waiting on '{}': {e}",
                file.file_path
            )
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Canonical formatter 'rustfmt' failed for '{}': {}",
                file.file_path,
                stderr.trim()
            ));
        }
        let formatted = String::from_utf8(output.stdout).map_err(|e| {
            format!(
                "Canonical formatter 'rustfmt' produced non-UTF-8 output for '{}': {e}",
                file.file_path
            )
        })?;
        syn::parse_file(&formatted).map_err(|e| {
            format!(
                "Canonical formatter 'rustfmt' produced unparseable Rust for '{}': {e}",
                file.file_path
            )
        })?;
        out.push(json!({
            "filePath": file.file_path,
            "code": formatted,
        }));
    }

    Ok((out, actual_token.to_owned()))
}

fn token_stream_byte_range(stream: TokenStream) -> Option<(usize, usize)> {
    let mut min_start = usize::MAX;
    let mut max_end = 0usize;
    let mut found = false;
    let mut stack = vec![stream];
    while let Some(cur) = stack.pop() {
        for tt in cur {
            if let TokenTree::Group(g) = tt {
                let open = g.span_open().byte_range();
                let close = g.span_close().byte_range();
                min_start = min_start.min(open.start);
                max_end = max_end.max(close.end);
                found = true;
                stack.push(g.stream());
            } else {
                let r = tt.span().byte_range();
                min_start = min_start.min(r.start);
                max_end = max_end.max(r.end);
                found = true;
            }
        }
    }
    (found && min_start < max_end).then_some((min_start, max_end))
}

fn path_last_ident(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|s| s.ident.to_string())
}

fn path_is_location_caller(path: &syn::Path) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    segs.len() >= 2 && segs[segs.len() - 2] == "Location" && segs[segs.len() - 1] == "caller"
}

fn token_stream_mentions_location_macro(stream: TokenStream) -> bool {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    for (idx, tt) in tokens.iter().enumerate() {
        match tt {
            TokenTree::Ident(id) => {
                let name = id.to_string();
                if LOCATION_SENSITIVE_MACROS.contains(&name.as_str())
                    && matches!(tokens.get(idx + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                {
                    return true;
                }
                if name == "Location"
                    && matches!(tokens.get(idx + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                    && matches!(tokens.get(idx + 2), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                    && matches!(tokens.get(idx + 3), Some(TokenTree::Ident(c)) if c == "caller")
                {
                    return true;
                }
            }
            TokenTree::Group(g) if token_stream_mentions_location_macro(g.stream()) => return true,
            _ => {}
        }
    }
    false
}

fn has_rustfmt_skip_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let s = attr.to_token_stream().to_string();
        s.contains("rustfmt :: skip") || s.contains("rustfmt::skip")
    })
}

struct LocationSensitiveFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for LocationSensitiveFinder {
    fn visit_macro(&mut self, mac: &'ast Macro) {
        if let Some(name) = path_last_ident(&mac.path) {
            if LOCATION_SENSITIVE_MACROS.contains(&name.as_str()) {
                self.found = true;
            }
        }
        if token_stream_mentions_location_macro(mac.tokens.clone()) {
            self.found = true;
        }
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("track_caller") {
            self.found = true;
        }
        if token_stream_mentions_location_macro(attr.to_token_stream()) {
            self.found = true;
        }
    }

    fn visit_expr_path(&mut self, expr: &'ast ExprPath) {
        if path_is_location_caller(&expr.path) {
            self.found = true;
        }
        visit::visit_expr_path(self, expr);
    }
}

fn item_is_location_sensitive(item: &Item) -> bool {
    let mut finder = LocationSensitiveFinder { found: false };
    finder.visit_item(item);
    finder.found
}

#[derive(Default)]
struct RustFormatMeta {
    verbatim_ranges: Vec<(usize, usize)>,
    generic_angles: BTreeSet<usize>,
    unary_ops: BTreeSet<usize>,
    closure_pipes: BTreeSet<usize>,
    one_tuple_commas: BTreeSet<usize>,
    optional_trailing_commas: BTreeSet<usize>,
    trailing_comma_closes: BTreeSet<usize>,
    block_braces: BTreeSet<usize>,
}

impl RustFormatMeta {
    fn record_trailing_comma_list<T>(
        &mut self,
        list: &Punctuated<T, syn::token::Comma>,
        close_offset: Option<usize>,
    ) {
        if let Some(pair) = list.pairs().last() {
            if let Some(comma) = pair.punct() {
                let r = comma.span.byte_range();
                if r.start < r.end {
                    self.optional_trailing_commas.insert(r.start);
                }
            }
        }
        if !list.is_empty() {
            if let Some(close) = close_offset {
                self.trailing_comma_closes.insert(close);
            }
        }
    }

    fn record_span_verbatim(&mut self, range: Option<(usize, usize)>) {
        if let Some((s, e)) = range {
            if s < e {
                self.verbatim_ranges.push((s, e));
            }
        }
    }

    fn normalize_verbatim(&mut self) {
        self.verbatim_ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in self.verbatim_ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.verbatim_ranges = merged;
    }
}

impl<'ast> Visit<'ast> for RustFormatMeta {
    fn visit_item(&mut self, item: &'ast Item) {
        let skip = match item {
            Item::Fn(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Struct(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Enum(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Impl(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Trait(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Mod(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Const(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Static(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Type(i) => has_rustfmt_skip_attr(&i.attrs),
            Item::Macro(i) => has_rustfmt_skip_attr(&i.attrs),
            _ => false,
        };
        if skip || item_is_location_sensitive(item) {
            self.record_span_verbatim(token_stream_byte_range(item.to_token_stream()));
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_item_fn(&mut self, i: &'ast ItemFn) {
        self.block_braces
            .insert(i.block.brace_token.span.open().byte_range().start);
        visit::visit_item_fn(self, i);
    }

    fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
        self.block_braces
            .insert(i.brace_token.span.open().byte_range().start);
        visit::visit_item_impl(self, i);
    }

    fn visit_item_trait(&mut self, i: &'ast ItemTrait) {
        self.block_braces
            .insert(i.brace_token.span.open().byte_range().start);
        visit::visit_item_trait(self, i);
    }

    fn visit_item_mod(&mut self, i: &'ast ItemMod) {
        if let Some((brace, _)) = &i.content {
            self.block_braces
                .insert(brace.span.open().byte_range().start);
        }
        visit::visit_item_mod(self, i);
    }

    fn visit_item_struct(&mut self, i: &'ast ItemStruct) {
        if let syn::Fields::Named(ref named) = i.fields {
            self.block_braces
                .insert(named.brace_token.span.open().byte_range().start);
        }
        visit::visit_item_struct(self, i);
    }

    fn visit_item_enum(&mut self, i: &'ast ItemEnum) {
        self.block_braces
            .insert(i.brace_token.span.open().byte_range().start);
        self.record_trailing_comma_list(
            &i.variants,
            Some(i.brace_token.span.close().byte_range().start),
        );
        visit::visit_item_enum(self, i);
    }

    fn visit_block(&mut self, b: &'ast Block) {
        self.block_braces
            .insert(b.brace_token.span.open().byte_range().start);
        visit::visit_block(self, b);
    }

    fn visit_expr_block(&mut self, e: &'ast ExprBlock) {
        self.block_braces
            .insert(e.block.brace_token.span.open().byte_range().start);
        visit::visit_expr_block(self, e);
    }

    fn visit_expr_if(&mut self, e: &'ast ExprIf) {
        self.block_braces
            .insert(e.then_branch.brace_token.span.open().byte_range().start);
        visit::visit_expr_if(self, e);
    }

    fn visit_expr_while(&mut self, e: &'ast ExprWhile) {
        self.block_braces
            .insert(e.body.brace_token.span.open().byte_range().start);
        visit::visit_expr_while(self, e);
    }

    fn visit_expr_for_loop(&mut self, e: &'ast ExprForLoop) {
        self.block_braces
            .insert(e.body.brace_token.span.open().byte_range().start);
        visit::visit_expr_for_loop(self, e);
    }

    fn visit_expr_loop(&mut self, e: &'ast ExprLoop) {
        self.block_braces
            .insert(e.body.brace_token.span.open().byte_range().start);
        visit::visit_expr_loop(self, e);
    }

    fn visit_expr_unsafe(&mut self, e: &'ast ExprUnsafe) {
        self.block_braces
            .insert(e.block.brace_token.span.open().byte_range().start);
        visit::visit_expr_unsafe(self, e);
    }

    fn visit_expr_match(&mut self, e: &'ast ExprMatch) {
        self.block_braces
            .insert(e.brace_token.span.open().byte_range().start);
        visit::visit_expr_match(self, e);
    }

    fn visit_item_macro(&mut self, i: &'ast ItemMacro) {
        self.record_span_verbatim(token_stream_byte_range(i.to_token_stream()));
    }

    fn visit_expr_macro(&mut self, e: &'ast ExprMacro) {
        self.record_span_verbatim(token_stream_byte_range(e.to_token_stream()));
    }

    fn visit_stmt(&mut self, s: &'ast Stmt) {
        if let Stmt::Macro(sm) = s {
            self.record_span_verbatim(token_stream_byte_range(sm.to_token_stream()));
            return;
        }
        visit::visit_stmt(self, s);
    }

    fn visit_type_macro(&mut self, t: &'ast TypeMacro) {
        self.record_span_verbatim(token_stream_byte_range(t.to_token_stream()));
    }

    fn visit_pat(&mut self, p: &'ast Pat) {
        if let Pat::Macro(pm) = p {
            self.record_span_verbatim(token_stream_byte_range(pm.to_token_stream()));
            return;
        }
        visit::visit_pat(self, p);
    }

    fn visit_trait_item_macro(&mut self, i: &'ast TraitItemMacro) {
        self.record_span_verbatim(token_stream_byte_range(i.to_token_stream()));
    }

    fn visit_impl_item_macro(&mut self, i: &'ast ImplItemMacro) {
        self.record_span_verbatim(token_stream_byte_range(i.to_token_stream()));
    }

    fn visit_generics(&mut self, g: &'ast Generics) {
        if let Some(lt) = &g.lt_token {
            self.generic_angles.insert(lt.span.byte_range().start);
        }
        if let Some(gt) = &g.gt_token {
            self.generic_angles.insert(gt.span.byte_range().start);
        }
        self.record_trailing_comma_list(
            &g.params,
            g.gt_token.as_ref().map(|t| t.span.byte_range().start),
        );
        visit::visit_generics(self, g);
    }

    fn visit_angle_bracketed_generic_arguments(&mut self, a: &'ast AngleBracketedGenericArguments) {
        self.generic_angles
            .insert(a.lt_token.span.byte_range().start);
        self.generic_angles
            .insert(a.gt_token.span.byte_range().start);
        self.record_trailing_comma_list(&a.args, Some(a.gt_token.span.byte_range().start));
        visit::visit_angle_bracketed_generic_arguments(self, a);
    }

    fn visit_expr_unary(&mut self, e: &'ast ExprUnary) {
        self.unary_ops.insert(e.op.span().byte_range().start);
        visit::visit_expr_unary(self, e);
    }

    fn visit_expr_reference(&mut self, e: &'ast ExprReference) {
        self.unary_ops.insert(e.and_token.span.byte_range().start);
        visit::visit_expr_reference(self, e);
    }

    fn visit_type_reference(&mut self, t: &'ast TypeReference) {
        self.unary_ops.insert(t.and_token.span.byte_range().start);
        visit::visit_type_reference(self, t);
    }

    fn visit_type_ptr(&mut self, t: &'ast TypePtr) {
        self.unary_ops.insert(t.star_token.span.byte_range().start);
        visit::visit_type_ptr(self, t);
    }

    fn visit_pat_reference(&mut self, p: &'ast PatReference) {
        self.unary_ops.insert(p.and_token.span.byte_range().start);
        visit::visit_pat_reference(self, p);
    }

    fn visit_expr_closure(&mut self, e: &'ast ExprClosure) {
        self.closure_pipes
            .insert(e.or1_token.span.byte_range().start);
        self.closure_pipes
            .insert(e.or2_token.span.byte_range().start);
        visit::visit_expr_closure(self, e);
    }

    fn visit_signature(&mut self, sig: &'ast Signature) {
        self.record_trailing_comma_list(
            &sig.inputs,
            Some(sig.paren_token.span.close().byte_range().start),
        );
        visit::visit_signature(self, sig);
    }

    fn visit_where_clause(&mut self, w: &'ast WhereClause) {
        self.record_trailing_comma_list(&w.predicates, None);
        visit::visit_where_clause(self, w);
    }

    fn visit_expr_call(&mut self, e: &'ast ExprCall) {
        self.record_trailing_comma_list(
            &e.args,
            Some(e.paren_token.span.close().byte_range().start),
        );
        visit::visit_expr_call(self, e);
    }

    fn visit_expr_method_call(&mut self, e: &'ast ExprMethodCall) {
        self.record_trailing_comma_list(
            &e.args,
            Some(e.paren_token.span.close().byte_range().start),
        );
        visit::visit_expr_method_call(self, e);
    }

    fn visit_expr_struct(&mut self, e: &'ast ExprStruct) {
        self.record_trailing_comma_list(
            &e.fields,
            Some(e.brace_token.span.close().byte_range().start),
        );
        visit::visit_expr_struct(self, e);
    }

    fn visit_fields_named(&mut self, f: &'ast FieldsNamed) {
        self.record_trailing_comma_list(
            &f.named,
            Some(f.brace_token.span.close().byte_range().start),
        );
        visit::visit_fields_named(self, f);
    }

    fn visit_fields_unnamed(&mut self, f: &'ast FieldsUnnamed) {
        self.record_trailing_comma_list(
            &f.unnamed,
            Some(f.paren_token.span.close().byte_range().start),
        );
        visit::visit_fields_unnamed(self, f);
    }

    fn visit_expr_array(&mut self, e: &'ast ExprArray) {
        self.record_trailing_comma_list(
            &e.elems,
            Some(e.bracket_token.span.close().byte_range().start),
        );
        visit::visit_expr_array(self, e);
    }

    fn visit_expr_tuple(&mut self, e: &'ast ExprTuple) {
        if e.elems.len() == 1 {
            if let Some(pair) = e.elems.pairs().next() {
                if let Some(comma) = pair.punct() {
                    self.one_tuple_commas.insert(comma.span.byte_range().start);
                }
            }
        } else {
            self.record_trailing_comma_list(
                &e.elems,
                Some(e.paren_token.span.close().byte_range().start),
            );
        }
        visit::visit_expr_tuple(self, e);
    }

    fn visit_type_tuple(&mut self, t: &'ast TypeTuple) {
        if t.elems.len() == 1 {
            if let Some(pair) = t.elems.pairs().next() {
                if let Some(comma) = pair.punct() {
                    self.one_tuple_commas.insert(comma.span.byte_range().start);
                }
            }
        } else {
            self.record_trailing_comma_list(
                &t.elems,
                Some(t.paren_token.span.close().byte_range().start),
            );
        }
        visit::visit_type_tuple(self, t);
    }

    fn visit_pat_tuple(&mut self, p: &'ast PatTuple) {
        if p.elems.len() == 1 {
            if let Some(pair) = p.elems.pairs().next() {
                if let Some(comma) = pair.punct() {
                    self.one_tuple_commas.insert(comma.span.byte_range().start);
                }
            }
        } else {
            self.record_trailing_comma_list(
                &p.elems,
                Some(p.paren_token.span.close().byte_range().start),
            );
        }
        visit::visit_pat_tuple(self, p);
    }

    fn visit_pat_slice(&mut self, p: &'ast PatSlice) {
        self.record_trailing_comma_list(
            &p.elems,
            Some(p.bracket_token.span.close().byte_range().start),
        );
        visit::visit_pat_slice(self, p);
    }

    fn visit_pat_struct(&mut self, p: &'ast PatStruct) {
        self.record_trailing_comma_list(
            &p.fields,
            Some(p.brace_token.span.close().byte_range().start),
        );
        visit::visit_pat_struct(self, p);
    }

    fn visit_pat_tuple_struct(&mut self, p: &'ast PatTupleStruct) {
        self.record_trailing_comma_list(
            &p.elems,
            Some(p.paren_token.span.close().byte_range().start),
        );
        visit::visit_pat_tuple_struct(self, p);
    }

    fn visit_use_group(&mut self, g: &'ast UseGroup) {
        self.record_trailing_comma_list(
            &g.items,
            Some(g.brace_token.span.close().byte_range().start),
        );
        visit::visit_use_group(self, g);
    }

    fn visit_expr(&mut self, e: &'ast Expr) {
        if let Expr::Verbatim(_) = e {
            self.record_span_verbatim(token_stream_byte_range(e.to_token_stream()));
            return;
        }
        visit::visit_expr(self, e);
    }

    fn visit_type(&mut self, t: &'ast Type) {
        if let Type::Verbatim(_) = t {
            self.record_span_verbatim(token_stream_byte_range(t.to_token_stream()));
            return;
        }
        visit::visit_type(self, t);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RustTokKind {
    InnerDocComment,
    OuterDocComment,
    LineComment,
    BlockComment,
    InnerAttr,
    OuterAttr,
    Verbatim,
    Literal,
    Ident,
    Lifetime,
    Punct,
}

#[derive(Debug, Clone)]
struct RustTok<'a> {
    kind: RustTokKind,
    text: &'a str,
    is_generic_angle: bool,
    is_unary_op: bool,
    is_closure_pipe: bool,
    is_block_brace: bool,
    is_one_tuple_comma: bool,
    is_optional_trailing_comma: bool,
    allows_trailing_comma_before: bool,
}

const fn scan_rust_block_comment(bytes: &[u8], start: usize) -> Option<usize> {
    let mut p = start + 2;
    let mut depth = 1usize;
    while p + 1 < bytes.len() && depth > 0 {
        if bytes[p] == b'/' && bytes[p + 1] == b'*' {
            depth += 1;
            p += 2;
        } else if bytes[p] == b'*' && bytes[p + 1] == b'/' {
            depth -= 1;
            p += 2;
        } else {
            p += 1;
        }
    }
    if depth == 0 { Some(p) } else { None }
}

const fn scan_rust_quoted_string(bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let mut p = quote_pos + 1;
    while p < bytes.len() {
        if bytes[p] == b'\\' {
            p += 2;
            continue;
        }
        if bytes[p] == b'"' {
            return Some(p + 1);
        }
        p += 1;
    }
    None
}

fn scan_rust_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut p = start;
    if matches!(bytes.get(p), Some(b'b' | b'c')) && bytes.get(p + 1) == Some(&b'r') {
        p += 2;
    } else if bytes.get(p) == Some(&b'r') {
        p += 1;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while p < bytes.len() && bytes[p] == b'#' {
        hashes += 1;
        p += 1;
    }
    if bytes.get(p) != Some(&b'"') {
        return None;
    }
    p += 1;
    while p < bytes.len() {
        if bytes[p] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(p + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(p + 1 + hashes);
            }
        }
        p += 1;
    }
    None
}

fn scan_rust_attr(bytes: &[u8], start: usize) -> Option<usize> {
    let mut p = start + 1;
    if bytes.get(p) == Some(&b'!') {
        p += 1;
    }
    if bytes.get(p) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    while p < bytes.len() {
        if bytes[p] == b'/' && bytes.get(p + 1) == Some(&b'/') {
            while p < bytes.len() && bytes[p] != b'\n' {
                p += 1;
            }
            continue;
        }
        if bytes[p] == b'/' && bytes.get(p + 1) == Some(&b'*') {
            p = scan_rust_block_comment(bytes, p)?;
            continue;
        }
        if let Some(end) = scan_rust_raw_string(bytes, p) {
            p = end;
            continue;
        }
        if bytes[p] == b'"' {
            p = scan_rust_quoted_string(bytes, p)?;
            continue;
        }
        if bytes[p] == b'[' {
            depth += 1;
        } else if bytes[p] == b']' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(p + 1);
            }
        }
        p += 1;
    }
    None
}

fn scan_rust_char_literal(src: &str, quote_pos: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let after = quote_pos + 1;
    if after >= bytes.len() {
        return None;
    }
    if bytes[after] == b'\\' {
        let mut p = after + 2;
        while p < bytes.len() && bytes[p] != b'\'' && bytes[p] != b'\n' {
            p += 1;
        }
        return (bytes.get(p) == Some(&b'\'')).then_some(p + 1);
    }
    let ch = src[after..].chars().next()?;
    if ch == '\'' || ch == '\n' || ch == '\r' {
        return None;
    }
    let end_quote = after + ch.len_utf8();
    (bytes.get(end_quote) == Some(&b'\'')).then_some(end_quote + 1)
}

fn tokenize_rust<'a>(source: &'a str, meta: &RustFormatMeta) -> Result<Vec<RustTok<'a>>, String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut v_idx = 0usize;
    let mut out = Vec::new();

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        while v_idx < meta.verbatim_ranges.len() && meta.verbatim_ranges[v_idx].1 <= i {
            v_idx += 1;
        }
        if let Some(&(vs, ve)) = meta.verbatim_ranges.get(v_idx) {
            if i >= vs && i < ve {
                out.push(RustTok {
                    kind: RustTokKind::Verbatim,
                    text: &source[i..ve],
                    is_generic_angle: false,
                    is_unary_op: false,
                    is_closure_pipe: false,
                    is_block_brace: false,
                    is_one_tuple_comma: false,
                    is_optional_trailing_comma: false,
                    allows_trailing_comma_before: false,
                });
                i = ve;
                continue;
            }
        }

        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            let text = source[start..i].trim_end();
            let kind = if text.starts_with("//!") {
                RustTokKind::InnerDocComment
            } else if text.starts_with("///") && !text.starts_with("////") {
                RustTokKind::OuterDocComment
            } else {
                RustTokKind::LineComment
            };
            out.push(RustTok {
                kind,
                text,
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            continue;
        }

        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            let end = scan_rust_block_comment(bytes, i)
                .ok_or_else(|| "Unclosed Rust block comment".to_owned())?;
            let text = &source[start..end];
            let kind = if text.starts_with("/*!") {
                RustTokKind::InnerDocComment
            } else if text.starts_with("/**") && !text.starts_with("/***") {
                RustTokKind::OuterDocComment
            } else {
                RustTokKind::BlockComment
            };
            out.push(RustTok {
                kind,
                text,
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            i = end;
            continue;
        }

        if b == b'#'
            && (bytes.get(i + 1) == Some(&b'[')
                || (bytes.get(i + 1) == Some(&b'!') && bytes.get(i + 2) == Some(&b'[')))
        {
            let start = i;
            let end = scan_rust_attr(bytes, i)
                .ok_or_else(|| "Unclosed Rust attribute".to_owned())?;
            let kind = if bytes.get(start + 1) == Some(&b'!') {
                RustTokKind::InnerAttr
            } else {
                RustTokKind::OuterAttr
            };
            out.push(RustTok {
                kind,
                text: &source[start..end],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            i = end;
            continue;
        }

        if let Some(end) = scan_rust_raw_string(bytes, i) {
            out.push(RustTok {
                kind: RustTokKind::Literal,
                text: &source[i..end],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            i = end;
            continue;
        }

        if matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'"') {
            let end = scan_rust_quoted_string(bytes, i + 1)
                .ok_or_else(|| "Unclosed Rust byte/c string literal".to_owned())?;
            out.push(RustTok {
                kind: RustTokKind::Literal,
                text: &source[i..end],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            i = end;
            continue;
        }

        if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
            if let Some(end) = scan_rust_char_literal(source, i + 1) {
                out.push(RustTok {
                    kind: RustTokKind::Literal,
                    text: &source[i..end],
                    is_generic_angle: false,
                    is_unary_op: false,
                    is_closure_pipe: false,
                    is_block_brace: false,
                    is_one_tuple_comma: false,
                    is_optional_trailing_comma: false,
                    allows_trailing_comma_before: false,
                });
                i = end;
                continue;
            }
        }

        if b == b'"' {
            let end = scan_rust_quoted_string(bytes, i)
                .ok_or_else(|| "Unclosed Rust string literal".to_owned())?;
            out.push(RustTok {
                kind: RustTokKind::Literal,
                text: &source[i..end],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            i = end;
            continue;
        }

        if b == b'\'' {
            if let Some(end) = scan_rust_char_literal(source, i) {
                out.push(RustTok {
                    kind: RustTokKind::Literal,
                    text: &source[i..end],
                    is_generic_angle: false,
                    is_unary_op: false,
                    is_closure_pipe: false,
                    is_block_brace: false,
                    is_one_tuple_comma: false,
                    is_optional_trailing_comma: false,
                    allows_trailing_comma_before: false,
                });
                i = end;
                continue;
            }
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(RustTok {
                kind: RustTokKind::Lifetime,
                text: &source[start..i],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            continue;
        }

        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len {
                let c = bytes[i];
                let keep = c.is_ascii_alphanumeric()
                    || c == b'_'
                    || (c == b'.'
                        && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
                        && bytes.get(i + 1) != Some(&b'.'))
                    || (matches!(c, b'+' | b'-')
                        && matches!(bytes.get(i - 1), Some(b'e' | b'E'))
                        && !source[start..i].starts_with("0x")
                        && !source[start..i].starts_with("0X"));
                if keep {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(RustTok {
                kind: RustTokKind::Literal,
                text: &source[start..i],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            continue;
        }

        if b == b'r' && bytes.get(i + 1) == Some(&b'#') && bytes.get(i + 2).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') {
            let start = i;
            i += 2;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(RustTok {
                kind: RustTokKind::Ident,
                text: &source[start..i],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = i;
            while i < len {
                let ch = source[i..].chars().next().unwrap();
                if ch.is_alphanumeric() || ch == '_' {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            out.push(RustTok {
                kind: RustTokKind::Ident,
                text: &source[start..i],
                is_generic_angle: false,
                is_unary_op: false,
                is_closure_pipe: false,
                is_block_brace: false,
                is_one_tuple_comma: false,
                is_optional_trailing_comma: false,
                allows_trailing_comma_before: false,
            });
            continue;
        }

        let start = i;
        let tok_len = if ((b == b'>' || b == b'<') && meta.generic_angles.contains(&i))
            || (b == b'|' && meta.closure_pipes.contains(&i))
        {
            1
        } else if let Some(s3) = source.get(i..i + 3) {
            if matches!(s3, "..=" | "<<=" | ">>=") {
                3
            } else if let Some(s2) = source.get(i..i + 2) {
                if matches!(
                    s2,
                    "::" | "->"
                        | "=>"
                        | ".."
                        | "=="
                        | "!="
                        | "<="
                        | ">="
                        | "&&"
                        | "||"
                        | "+="
                        | "-="
                        | "*="
                        | "/="
                        | "%="
                        | "&="
                        | "|="
                        | "^="
                        | "<<"
                        | ">>"
                ) {
                    2
                } else {
                    1
                }
            } else {
                1
            }
        } else if let Some(s2) = source.get(i..i + 2) {
            if matches!(
                s2,
                "::" | "->"
                    | "=>"
                    | ".."
                    | "=="
                    | "!="
                    | "<="
                    | ">="
                    | "&&"
                    | "||"
                    | "+="
                    | "-="
                    | "*="
                    | "/="
                    | "%="
                    | "&="
                    | "|="
                    | "^="
                    | "<<"
                    | ">>"
            ) {
                2
            } else {
                1
            }
        } else {
            1
        };
        let text = &source[start..start + tok_len];
        out.push(RustTok {
            kind: RustTokKind::Punct,
            text,
            is_generic_angle: meta.generic_angles.contains(&start),
            is_unary_op: meta.unary_ops.contains(&start),
            is_closure_pipe: meta.closure_pipes.contains(&start),
            is_block_brace: text == "{" && meta.block_braces.contains(&start),
            is_one_tuple_comma: text == "," && meta.one_tuple_commas.contains(&start),
            is_optional_trailing_comma: text == ","
                && meta.optional_trailing_commas.contains(&start),
            allows_trailing_comma_before: meta.trailing_comma_closes.contains(&start),
        });
        i += tok_len;
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DelimFrame {
    BlockBrace { is_match: bool },
    InlineBrace { multiline: bool },
    Paren { multiline: bool },
    Bracket { multiline: bool },
    GenericAngle,
}

fn find_matching_delim(tokens: &[RustTok<'_>], open_idx: usize) -> Option<usize> {
    let open = tokens[open_idx].text;
    let close = match open {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        "<" => ">",
        _ => return None,
    };
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if tok.kind == RustTokKind::Punct {
            if tok.text == open && (open != "<" || tok.is_generic_angle) {
                depth += 1;
            } else if tok.text == close && (close != ">" || tok.is_generic_angle) {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn group_contains_comment_or_block(tokens: &[RustTok<'_>], open_idx: usize, close_idx: usize) -> bool {
    tokens[open_idx + 1..close_idx].iter().any(|t| {
        matches!(
            t.kind,
            RustTokKind::LineComment
                | RustTokKind::OuterDocComment
                | RustTokKind::InnerDocComment
                | RustTokKind::OuterAttr
                | RustTokKind::InnerAttr
                | RustTokKind::Verbatim
        ) || t.is_block_brace
            || t.text == ";"
    })
}

fn estimate_inline_len(tokens: &[RustTok<'_>], open_idx: usize, close_idx: usize) -> usize {
    let mut len = 0usize;
    for tok in &tokens[open_idx..=close_idx] {
        len += tok.text.len() + 1;
    }
    len
}

fn is_binary_spaced_punct(tok: &RustTok<'_>) -> bool {
    if tok.kind != RustTokKind::Punct {
        return false;
    }
    if tok.is_generic_angle || tok.is_unary_op || tok.is_closure_pipe {
        return false;
    }
    matches!(
        tok.text,
        "=" | "+"
            | "-"
            | "*"
            | "/"
            | "%"
            | "=="
            | "!="
            | "<"
            | ">"
            | "<="
            | ">="
            | "&&"
            | "||"
            | "&"
            | "|"
            | "^"
            | "<<"
            | ">>"
            | "+="
            | "-="
            | "*="
            | "/="
            | "%="
            | "&="
            | "|="
            | "^="
            | "<<="
            | ">>="
            | "->"
            | "=>"
    )
}

fn is_rust_item_starter(text: &str) -> bool {
    matches!(
        text,
        "pub"
            | "fn"
            | "async"
            | "unsafe"
            | "const"
            | "extern"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "type"
            | "static"
            | "mod"
            | "use"
    )
}

fn needs_space_between_rust(
    prev: &RustTok<'_>,
    curr: &RustTok<'_>,
    prev_was_closure_open: bool,
) -> bool {
    if prev.text == "(" || prev.text == "[" || prev.text == "::" || prev.text == "." {
        return false;
    }
    if curr.text == ")"
        || curr.text == "]"
        || curr.text == ","
        || curr.text == ";"
        || curr.text == "::"
        || curr.text == "."
        || curr.text == "?"
        || curr.text == ":"
    {
        return false;
    }
    if prev.is_generic_angle && prev.text == "<" {
        return false;
    }
    if curr.is_generic_angle && (curr.text == "<" || curr.text == ">") {
        return false;
    }
    if prev.is_generic_angle && prev.text == ">" {
        return matches!(curr.kind, RustTokKind::Ident | RustTokKind::Literal)
            || curr.text == "{"
            || is_binary_spaced_punct(curr);
    }
    if prev.is_unary_op {
        return false;
    }
    if prev.text == ".." || prev.text == "..=" || curr.text == ".." || curr.text == "..=" {
        return false;
    }
    if prev_was_closure_open {
        return false;
    }
    if curr.is_closure_pipe && prev.text != "move" && !is_binary_spaced_punct(prev) {
        if prev.kind == RustTokKind::Punct && matches!(prev.text, "(" | "[" | "," | "{") {
            return false;
        }
        return false;
    }
    if prev.is_closure_pipe {
        return true;
    }
    if curr.text == "(" {
        return matches!(
            prev.text,
            "if" | "while"
                | "for"
                | "match"
                | "return"
                | "in"
                | "let"
                | "else"
                | "as"
                | "where"
                | "=>"
                | "->"
                | ":"
                | ","
        ) || is_binary_spaced_punct(prev);
    }
    if curr.text == "[" {
        return matches!(
            prev.text,
            "return" | "let" | "in" | "match" | "=>" | "->" | ":" | ","
        ) || is_binary_spaced_punct(prev);
    }
    if curr.text == "{" {
        return true;
    }
    if prev.text == "{" {
        return curr.text != "}";
    }
    if curr.text == "}" {
        return prev.text != "{";
    }
    if prev.text == ":" || prev.text == "," {
        return true;
    }
    if is_binary_spaced_punct(prev) || is_binary_spaced_punct(curr) {
        return true;
    }
    if prev.text == "!" && curr.text != "=" {
        return false;
    }
    if prev.kind == RustTokKind::Lifetime {
        return curr.text != ":" && curr.text != "+" && curr.text != ">" && curr.text != ",";
    }
    true
}

/// Deterministically format a complete Rust module using the built-in AST-guided formatter.
pub(crate) fn format_rust_builtin(
    source: &str,
    config: &RustCanonicalFormatConfig,
) -> Result<String, String> {
    config.validate()?;
    if exceeds_safe_syn_depth(source) {
        return Err("Rust source exceeds safe syntax nesting depth".to_owned());
    }
    let parsed = syn::parse_file(source)
        .map_err(|e| format!("Cannot canonically format invalid Rust source: {e}"))?;

    let mut meta = RustFormatMeta::default();
    meta.visit_file(&parsed);
    meta.normalize_verbatim();

    let tokens = tokenize_rust(source, &meta)?;
    if tokens.is_empty() {
        return Ok(String::new());
    }

    let indent_unit = config.indent_unit();
    let eol = config.line_ending.as_str();
    let line_width = config.line_width as usize;

    let mut out = String::with_capacity(source.len() + 64);
    let mut indent_level: usize = 0;
    let mut at_line_start = true;
    let mut col: usize = 0;
    let mut stack: Vec<DelimFrame> = Vec::new();
    let mut closure_open = false;
    let mut prev_tok: Option<&RustTok<'_>> = None;
    let mut prev_was_closure_open = false;
    let mut top_level_in_header = true;
    let mut top_level_prev_was_use = false;
    let mut top_level_pending_meta = false;

    let push_newline = |out: &mut String, at_line_start: &mut bool, col: &mut usize| {
        out.push_str(eol);
        *at_line_start = true;
        *col = 0;
    };

    let ensure_indent = |out: &mut String,
                         at_line_start: &mut bool,
                         col: &mut usize,
                         level: usize| {
        if *at_line_start {
            for _ in 0..level {
                out.push_str(&indent_unit);
            }
            *col = level * usize::from(config.indent_width);
            *at_line_start = false;
        }
    };

    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        let next = tokens.get(idx + 1);

        if tok.is_optional_trailing_comma
            && !tok.is_one_tuple_comma
            && next.is_some_and(|n| matches!(n.text, ")" | "]" | "}" | ">"))
        {
            let keep = match stack.last().copied() {
                Some(DelimFrame::Paren { multiline } | DelimFrame::Bracket { multiline } | DelimFrame::InlineBrace { multiline }) => {
                    match config.trailing_comma {
                        RustTrailingComma::Always => true,
                        RustTrailingComma::Vertical => multiline,
                        RustTrailingComma::Never => false,
                    }
                }
                Some(DelimFrame::BlockBrace { .. }) => {
                    match config.trailing_comma {
                        RustTrailingComma::Never => false,
                        RustTrailingComma::Vertical | RustTrailingComma::Always => true,
                    }
                }
                _ => false,
            };
            if !keep {
                idx += 1;
                continue;
            }
        }

        if tok.kind == RustTokKind::InnerDocComment || tok.kind == RustTokKind::InnerAttr {
            if !at_line_start {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            out.push_str(tok.text);
            push_newline(&mut out, &mut at_line_start, &mut col);
            prev_tok = Some(tok);
            prev_was_closure_open = false;
            idx += 1;
            continue;
        }

        if stack.is_empty() && top_level_in_header {
            top_level_in_header = false;
            if !out.is_empty() && !out.ends_with(&format!("{eol}{eol}")) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
        }

        if stack.is_empty() && at_line_start && !out.is_empty() {
            let is_meta = matches!(
                tok.kind,
                RustTokKind::OuterDocComment
                    | RustTokKind::OuterAttr
                    | RustTokKind::LineComment
                    | RustTokKind::BlockComment
            );
            let is_use = tok.text == "use" || tok.text == "extern";
            if !top_level_pending_meta {
                if is_use {
                    if !top_level_prev_was_use && !out.ends_with(&format!("{eol}{eol}")) {
                        push_newline(&mut out, &mut at_line_start, &mut col);
                    }
                } else if (is_meta || is_rust_item_starter(tok.text) || tok.kind == RustTokKind::Verbatim)
                    && !out.ends_with(&format!("{eol}{eol}"))
                {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
            }
            if is_meta {
                top_level_pending_meta = true;
            } else {
                top_level_pending_meta = false;
                top_level_prev_was_use = is_use;
            }
        }

        if matches!(
            tok.kind,
            RustTokKind::OuterDocComment
                | RustTokKind::OuterAttr
                | RustTokKind::LineComment
        ) {
            if !at_line_start {
                if tok.kind == RustTokKind::LineComment {
                    out.push(' ');
                    out.push_str(tok.text);
                    push_newline(&mut out, &mut at_line_start, &mut col);
                    prev_tok = Some(tok);
                    prev_was_closure_open = false;
                    idx += 1;
                    continue;
                }
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            out.push_str(tok.text);
            push_newline(&mut out, &mut at_line_start, &mut col);
            prev_tok = Some(tok);
            prev_was_closure_open = false;
            idx += 1;
            continue;
        }

        if tok.kind == RustTokKind::Verbatim {
            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else if let Some(p) = prev_tok {
                if needs_space_between_rust(p, tok, prev_was_closure_open) {
                    out.push(' ');
                    col += 1;
                }
            }
            out.push_str(tok.text);
            col += tok.text.len();
            if stack.is_empty()
                || (matches!(stack.last(), Some(DelimFrame::BlockBrace { .. }))
                    && next.is_some_and(|n| {
                        n.text != ";" && n.text != "," && n.text != "." && n.text != "?"
                    }))
            {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            prev_was_closure_open = false;
            idx += 1;
            continue;
        }

        if tok.kind == RustTokKind::Punct && tok.text == "{" {
            if next.is_some_and(|n| n.text == "}") {
                if at_line_start {
                    ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
                } else if let Some(p) = prev_tok {
                    if needs_space_between_rust(p, tok, prev_was_closure_open) {
                        out.push(' ');
                        col += 1;
                    }
                }
                out.push_str("{}");
                col += 2;
                let close_tok = next.unwrap();
                let after_close = tokens.get(idx + 2);
                if stack.is_empty()
                    || (matches!(stack.last(), Some(DelimFrame::BlockBrace { .. }))
                        && after_close.is_some_and(|a| {
                            !matches!(
                                a.text,
                                ";" | "," | "." | "?" | ")" | "]" | "}" | "else"
                            )
                        }))
                {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
                prev_tok = Some(close_tok);
                prev_was_closure_open = false;
                idx += 2;
                continue;
            }

            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else if let Some(p) = prev_tok {
                if needs_space_between_rust(p, tok, prev_was_closure_open) {
                    out.push(' ');
                    col += 1;
                }
            }
            out.push('{');
            col += 1;

            if tok.is_block_brace {
                let is_match = prev_tok.is_some()
                    && tokens[..idx]
                        .iter()
                        .rev()
                        .take(12)
                        .any(|t| t.text == "match");
                stack.push(DelimFrame::BlockBrace { is_match });
                indent_level += 1;
                push_newline(&mut out, &mut at_line_start, &mut col);
            } else {
                let close_idx = find_matching_delim(&tokens, idx).unwrap_or(idx);
                let multiline = group_contains_comment_or_block(&tokens, idx, close_idx)
                    || col + estimate_inline_len(&tokens, idx, close_idx) > line_width;
                stack.push(DelimFrame::InlineBrace { multiline });
                if multiline {
                    indent_level += 1;
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
            }
            prev_tok = Some(tok);
            prev_was_closure_open = false;
            idx += 1;
            continue;
        }

        if tok.kind == RustTokKind::Punct && tok.text == "}" {
            let popped = stack.pop();
            let was_multiline = match popped {
                Some(DelimFrame::BlockBrace { .. }) => true,
                Some(DelimFrame::InlineBrace { multiline }) => multiline,
                _ => false,
            };
            if was_multiline {
                if tok.allows_trailing_comma_before
                    && config.trailing_comma != RustTrailingComma::Never
                    && prev_tok.is_some_and(|p| p.text != "," && p.text != "{")
                {
                    out.push(',');
                }
                if !at_line_start {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
                indent_level = indent_level.saturating_sub(1);
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else {
                if tok.allows_trailing_comma_before
                    && config.trailing_comma == RustTrailingComma::Always
                    && prev_tok.is_some_and(|p| p.text != "," && p.text != "{")
                {
                    out.push(',');
                    col += 1;
                }
                if prev_tok.is_some_and(|p| p.text != "{") {
                    out.push(' ');
                    col += 1;
                }
            }
            out.push('}');
            col += 1;

            let keep_same_line = next.is_some_and(|n| {
                matches!(
                    n.text,
                    ";" | "," | "." | "?" | ")" | "]" | "}" | "else" | "as"
                ) || is_binary_spaced_punct(n)
            });
            if was_multiline
                && !keep_same_line
                && (stack.is_empty()
                    || matches!(stack.last(), Some(DelimFrame::BlockBrace { .. })))
            {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            prev_was_closure_open = false;
            idx += 1;
            continue;
        }

        if tok.kind == RustTokKind::Punct && (tok.text == "(" || tok.text == "[") {
            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else if let Some(p) = prev_tok {
                if needs_space_between_rust(p, tok, prev_was_closure_open) {
                    out.push(' ');
                    col += 1;
                }
            }
            out.push_str(tok.text);
            col += 1;
            let close_idx = find_matching_delim(&tokens, idx).unwrap_or(idx);
            let is_empty = close_idx == idx + 1;
            let multiline = !is_empty
                && (group_contains_comment_or_block(&tokens, idx, close_idx)
                    || col + estimate_inline_len(&tokens, idx, close_idx) > line_width);
            if tok.text == "(" {
                stack.push(DelimFrame::Paren { multiline });
            } else {
                stack.push(DelimFrame::Bracket { multiline });
            }
            if multiline {
                indent_level += 1;
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            prev_was_closure_open = false;
            idx += 1;
            continue;
        }

        if tok.kind == RustTokKind::Punct && (tok.text == ")" || tok.text == "]") {
            let popped = stack.pop();
            let was_multiline = matches!(
                popped,
                Some(DelimFrame::Paren { multiline: true } | DelimFrame::Bracket { multiline: true })
            );
            let should_add_trailing = tok.allows_trailing_comma_before
                && prev_tok.is_some_and(|p| p.text != "," && p.text != "(" && p.text != "[")
                && match config.trailing_comma {
                    RustTrailingComma::Always => true,
                    RustTrailingComma::Vertical => was_multiline,
                    RustTrailingComma::Never => false,
                };
            if should_add_trailing {
                out.push(',');
                col += 1;
            }
            if was_multiline {
                if !at_line_start {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
                indent_level = indent_level.saturating_sub(1);
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            }
            out.push_str(tok.text);
            col += 1;
            prev_tok = Some(tok);
            prev_was_closure_open = false;
            idx += 1;
            continue;
        }

        if tok.is_generic_angle && tok.text == "<" {
            stack.push(DelimFrame::GenericAngle);
        } else if tok.is_generic_angle
            && tok.text == ">"
            && matches!(stack.last(), Some(DelimFrame::GenericAngle))
        {
            stack.pop();
        }

        if at_line_start {
            ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
        } else if let Some(p) = prev_tok {
            if needs_space_between_rust(p, tok, prev_was_closure_open) {
                out.push(' ');
                col += 1;
            }
        }

        out.push_str(tok.text);
        col += tok.text.len();

        let is_now_closure_open = if tok.is_closure_pipe {
            closure_open = !closure_open;
            closure_open
        } else {
            false
        };

        if tok.text == ";" {
            let in_block_or_top =
                stack.is_empty() || matches!(stack.last(), Some(DelimFrame::BlockBrace { .. }));
            if in_block_or_top && next.is_some_and(|n| n.kind != RustTokKind::LineComment) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
        } else if tok.text == "," {
            let break_after_comma = matches!(
                stack.last().copied(),
                Some(
                    DelimFrame::Paren { multiline: true }
                        | DelimFrame::Bracket { multiline: true }
                        | DelimFrame::InlineBrace { multiline: true }
                        | DelimFrame::BlockBrace { .. }
                )
            );
            if break_after_comma && next.is_some_and(|n| n.kind != RustTokKind::LineComment) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
        }

        prev_tok = Some(tok);
        prev_was_closure_open = is_now_closure_open;
        idx += 1;
    }

    if !out.ends_with(eol) {
        out.push_str(eol);
    }

    syn::parse_file(&out).map_err(|e| {
        format!("Built-in Rust canonical formatter failed syntax verification: {e}")
    })?;

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unformatted_function_body_deterministically_and_idempotently() {
        let ugly = "pub fn compute(a:i32,b:i32)->i32{let sum=a+b;if sum>10{let doubled=sum*2;return doubled+1;}sum-1}\n";
        let cfg = RustCanonicalFormatConfig::default();
        let once = format_rust_builtin(ugly, &cfg).unwrap();
        let twice = format_rust_builtin(&once, &cfg).unwrap();
        assert_eq!(once, twice, "canonical Rust formatting must be idempotent");
        assert!(once.contains("pub fn compute(a: i32, b: i32) -> i32 {\n"));
        assert!(once.contains("    let sum = a + b;\n"));
        assert!(once.contains("    if sum > 10 {\n"));
        assert!(once.contains("        let doubled = sum * 2;\n"));
        assert!(once.contains("        return doubled + 1;\n"));
        assert!(once.contains("    }\n"));
        assert!(once.contains("    sum - 1\n"));
    }

    #[test]
    fn preserves_macros_raw_strings_comments_and_attributes() {
        let src = r##"#![allow(dead_code)]

/// Computes a tagged label.
#[inline]
pub fn tagged(x:i32)->(&'static str,&'static str,i32){let raw=r#"keep  spaces"#;let m=stringify!(a + b);(raw,m,x)}
"##;
        let cfg = RustCanonicalFormatConfig::default();
        let formatted = format_rust_builtin(src, &cfg).unwrap();
        assert!(formatted.contains("#![allow(dead_code)]"));
        assert!(formatted.contains("/// Computes a tagged label."));
        assert!(formatted.contains("#[inline]"));
        assert!(formatted.contains(r##"r#"keep  spaces"#"##));
        assert!(formatted.contains("stringify!(a + b)"));
        assert_eq!(formatted, format_rust_builtin(&formatted, &cfg).unwrap());
    }

    #[test]
    fn respects_indent_width_tabs_and_crlf_settings() {
        let src = "pub fn add(a:i32,b:i32)->i32{a+b}\n";
        let mut cfg = RustCanonicalFormatConfig {
            indent_width: 2,
            line_ending: LineEnding::Crlf,
            ..RustCanonicalFormatConfig::default()
        };
        let out = format_rust_builtin(src, &cfg).unwrap();
        assert!(out.contains("  a + b\r\n"));

        cfg.indent_style = IndentStyle::Tabs;
        let tab_out = format_rust_builtin(src, &cfg).unwrap();
        assert!(tab_out.contains("\ta + b\r\n"));
    }
}
