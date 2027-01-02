//! Deterministic canonical TypeScript / TSX / JavaScript formatter running inside the
//! `ket-lang-ts` plugin trust boundary.
//!
//! Supports:
//! - `builtin` (`ket-ts-fmt-v1`): `oxc_parser`-guided deterministic formatter covering complete
//!   modules and full function bodies while preserving comments, directives, ASI-sensitive line
//!   breaks, template literals, regexes, JSX text, sparse arrays, and bindings.
//! - `prettier`: pinned external Prettier backend executed inside an isolated temporary directory
//!   with `--no-config --no-editorconfig --ignore-path <empty>`, scrubbed environment, strict
//!   `--version` pin check, and zero ambient config discovery or project hooks.

use ket_core::{
    IndentStyle, TsArrowParens, TsCanonicalFormatConfig, TsFormatterBackend, TsQuoteStyle,
    TsSemicolons, TsTrailingComma, CANONICAL_FORMAT_PROTOCOL, TS_BUILTIN_FORMATTER_VERSION,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, ArrowFunctionExpression, AssignmentTarget,
    AssignmentTargetMaybeDefault, AssignmentTargetProperty, BindingPattern, BindingPatternKind,
    BlockStatement, CallExpression, CatchClause, ChainElement, Class, ClassElement, Declaration,
    ExportDefaultDeclarationKind, Expression, ForStatementInit, ForStatementLeft, FormalParameters,
    Function, FunctionBody, ImportDeclarationSpecifier, MethodDefinition, ObjectPropertyKind,
    PropertyKey, Statement, SwitchCase, TSInterfaceHeritage, TSModuleDeclaration,
    TSModuleDeclarationBody, TSSignature, TSType, TSTypeParameterDeclaration,
    TSTypeParameterInstantiation, VariableDeclaration,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const IGNORE_COMMENT_DIRECTIVES: &[&str] = &["prettier-ignore", "biome-ignore"];

const LINE_SENSITIVE_COMMENT_DIRECTIVES: &[&str] = &[
    "@ts-expect-error",
    "@ts-ignore",
    "@ts-nocheck",
    "eslint-disable-next-line",
    "eslint-disable-line",
    "biome-ignore",
    "prettier-ignore",
    "sourceMappingURL",
    "sourceURL",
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
    config: TsCanonicalFormatConfig,
    #[serde(default)]
    resolved_backend_path: Option<String>,
    files: Vec<FormatFileInput>,
}

/// Handle a `plugin/format_files` RPC request inside `ket-lang-ts`.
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
        TsFormatterBackend::Builtin => {
            let mut out = Vec::with_capacity(req.files.len());
            for file in &req.files {
                let code = format_ts_builtin(&file.file_path, &file.source, &req.config)
                    .map_err(|e| format!("{}: {e}", file.file_path))?;
                out.push(json!({
                    "filePath": file.file_path,
                    "code": code,
                }));
            }
            (out, TS_BUILTIN_FORMATTER_VERSION.to_owned())
        }
        TsFormatterBackend::Prettier => {
            let (out, ver) = format_with_prettier(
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

fn configure_scrubbed_prettier_cmd(program: &str, isolated_dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.current_dir(isolated_dir);
    cmd.env_clear();
    for key in [
        "PATH",
        "Path",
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

fn format_with_prettier(
    files: &[FormatFileInput],
    config: &TsCanonicalFormatConfig,
    resolved_backend_path: Option<&str>,
) -> Result<(Vec<Value>, String), String> {
    let pinned = config.effective_version()?;
    let program = resolved_backend_path
        .or(config.backend_path.as_deref())
        .unwrap_or("prettier");
    let isolated = TempDirGuard::create("ket-prettier")?;

    let ver_out = configure_scrubbed_prettier_cmd(program, isolated.path())
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            format!(
                "Canonical formatter backend 'prettier' (pinned '{pinned}') failed to launch '{program}': {e}. Ingestion and preserved export remain available."
            )
        })?;
    if !ver_out.status.success() {
        let stderr = String::from_utf8_lossy(&ver_out.stderr);
        return Err(format!(
            "Canonical formatter backend 'prettier' (pinned '{pinned}') failed '--version' check: {}",
            stderr.trim()
        ));
    }
    let actual_version = String::from_utf8_lossy(&ver_out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    if actual_version != pinned {
        return Err(format!(
            "Canonical formatter 'prettier' version mismatch: pinned '{pinned}', found '{actual_version}'. Update the project pin or install prettier@{pinned}."
        ));
    }

    let empty_ignore = isolated.path().join("ket-empty.prettierignore");
    fs::write(&empty_ignore, b"")
        .map_err(|e| format!("Failed to create empty prettierignore: {e}"))?;

    let mut out = Vec::with_capacity(files.len());
    for file in files {
        let mut cmd = configure_scrubbed_prettier_cmd(program, isolated.path());
        cmd.arg("--no-config")
            .arg("--no-editorconfig")
            .arg("--ignore-path")
            .arg(&empty_ignore)
            .arg("--stdin-filepath")
            .arg(&file.file_path)
            .arg("--print-width")
            .arg(config.line_width.to_string())
            .arg("--tab-width")
            .arg(config.indent_width.to_string())
            .arg(if config.indent_style == IndentStyle::Tabs {
                "--use-tabs"
            } else {
                "--no-use-tabs"
            })
            .arg(if config.semicolons == TsSemicolons::Always {
                "--semi"
            } else {
                "--no-semi"
            })
            .arg(if config.quote_style == TsQuoteStyle::Single {
                "--single-quote"
            } else {
                "--no-single-quote"
            })
            .arg("--trailing-comma")
            .arg(config.trailing_comma.as_str())
            .arg("--arrow-parens")
            .arg(config.arrow_parens.as_str())
            .arg("--end-of-line")
            .arg(config.line_ending.label())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "Canonical formatter 'prettier' failed to spawn for '{}': {e}",
                file.file_path
            )
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(file.source.as_bytes()).map_err(|e| {
                format!(
                    "Canonical formatter 'prettier' failed writing stdin for '{}': {e}",
                    file.file_path
                )
            })?;
        }
        let output = child.wait_with_output().map_err(|e| {
            format!(
                "Canonical formatter 'prettier' failed waiting on '{}': {e}",
                file.file_path
            )
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Canonical formatter 'prettier' failed for '{}': {}",
                file.file_path,
                stderr.trim()
            ));
        }
        let formatted = String::from_utf8(output.stdout).map_err(|e| {
            format!(
                "Canonical formatter 'prettier' produced non-UTF-8 output for '{}': {e}",
                file.file_path
            )
        })?;
        verify_ts_syntax(&file.file_path, &formatted)?;
        out.push(json!({
            "filePath": file.file_path,
            "code": formatted,
        }));
    }

    Ok((out, actual_version))
}

fn verify_ts_syntax(file_path: &str, source: &str) -> Result<(), String> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file_path).unwrap_or_else(|_| SourceType::tsx());
    let ret = Parser::new(&allocator, source, source_type).parse();
    if ret.panicked || !ret.errors.is_empty() {
        let first = ret
            .errors
            .first()
            .map_or_else(|| "parser panicked".to_owned(), ToString::to_string);
        return Err(format!("Invalid TypeScript syntax in '{file_path}': {first}"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrailingCommaTier {
    Es5,
    AllOnly,
}

#[derive(Default)]
struct TsFormatMeta {
    verbatim_ranges: Vec<(usize, usize)>,
    comment_ranges: Vec<(usize, usize)>,
    string_literal_ranges: BTreeMap<usize, usize>,
    generic_angles: BTreeSet<usize>,
    unary_ops: BTreeSet<usize>,
    postfix_ops: BTreeSet<usize>,
    block_braces: BTreeSet<usize>,
    optional_semis: BTreeSet<usize>,
    statement_missing_semi_after: BTreeSet<usize>,
    for_header_semis: BTreeSet<usize>,
    asi_hard_breaks_after: BTreeSet<usize>,
    sparse_array_commas: BTreeSet<usize>,
    optional_trailing_commas: BTreeMap<usize, TrailingCommaTier>,
    trailing_comma_closes: BTreeMap<usize, TrailingCommaTier>,
    single_arrow_param_parens: BTreeMap<usize, (usize, usize, bool)>,
}

impl TsFormatMeta {
    fn record_verbatim(&mut self, start: u32, end: u32) {
        let (s, e) = (start as usize, end as usize);
        if s < e {
            self.verbatim_ranges.push((s, e));
        }
    }

    fn normalize(&mut self) {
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
        self.comment_ranges.sort_unstable();
    }

    fn is_in_comment(&self, pos: usize) -> bool {
        self.comment_ranges
            .iter()
            .any(|&(cs, ce)| pos >= cs && pos < ce)
    }

    fn find_char_forward(&self, source: &str, from: usize, end: usize, target: u8) -> Option<usize> {
        let bytes = source.as_bytes();
        let limit = end.min(bytes.len());
        let mut p = from;
        while p < limit {
            if self.is_in_comment(p) {
                p += 1;
                continue;
            }
            if bytes[p] == target {
                return Some(p);
            }
            p += 1;
        }
        None
    }

    fn find_char_backward(&self, source: &str, start: usize, before: usize, target: u8) -> Option<usize> {
        let bytes = source.as_bytes();
        let mut p = before.min(bytes.len());
        while p > start {
            p -= 1;
            if self.is_in_comment(p) {
                continue;
            }
            if bytes[p] == target {
                return Some(p);
            }
        }
        None
    }

    fn record_trailing_comma(
        &mut self,
        source: &str,
        after_last_elem: usize,
        container_end: usize,
        close_char: u8,
        tier: TrailingCommaTier,
    ) {
        let Some(close_pos) = self.find_char_backward(source, after_last_elem, container_end, close_char) else {
            return;
        };
        self.trailing_comma_closes.insert(close_pos, tier);
        let bytes = source.as_bytes();
        let mut p = after_last_elem;
        while p < close_pos {
            if self.is_in_comment(p) {
                p += 1;
                continue;
            }
            if bytes[p] == b',' {
                self.optional_trailing_commas.insert(p, tier);
                break;
            }
            p += 1;
        }
    }

    fn record_statement_semi(&mut self, source: &str, stmt_start: usize, stmt_end: usize) {
        if stmt_end <= stmt_start || stmt_end > source.len() {
            return;
        }
        let bytes = source.as_bytes();
        let mut p = stmt_end;
        while p > stmt_start {
            p -= 1;
            if bytes[p].is_ascii_whitespace() || self.is_in_comment(p) {
                continue;
            }
            if bytes[p] == b';' {
                if !self.for_header_semis.contains(&p) {
                    self.optional_semis.insert(p);
                }
            } else {
                self.statement_missing_semi_after.insert(p);
            }
            break;
        }
    }

    fn record_asi_keyword_break(&mut self, source: &str, kw_start: usize, kw_len: usize, stmt_end: usize) {
        let kw_end = kw_start + kw_len;
        if kw_end >= stmt_end || stmt_end > source.len() {
            return;
        }
        let slice = &source[kw_end..stmt_end];
        if slice.contains('\n') {
            self.asi_hard_breaks_after.insert(kw_start);
        }
    }
}

fn stmt_has_ignore_comment(source: &str, comment_ranges: &[(usize, usize)], stmt_start: usize) -> bool {
    let mut prev_comment: Option<&str> = None;
    for &(cs, ce) in comment_ranges {
        if ce <= stmt_start {
            let between = &source[ce..stmt_start];
            if between.trim().is_empty() {
                prev_comment = Some(&source[cs..ce]);
            }
        }
    }
    prev_comment.is_some_and(|c| {
        IGNORE_COMMENT_DIRECTIVES
            .iter()
            .any(|dir| c.contains(dir))
    })
}

fn expr_is_location_sensitive(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::CallExpression(call) => match &call.callee {
            Expression::Identifier(id) if id.name.as_str() == "eval" => true,
            Expression::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                matches!(prop, "captureStackTrace" | "prepareStackTrace")
                    || (prop == "toString" && format!("{:?}", m.object).contains("Function"))
            }
            _ => false,
        },
        Expression::NewExpression(ne) => matches!(
            &ne.callee,
            Expression::Identifier(id) if id.name.as_str() == "Function"
        ),
        Expression::StaticMemberExpression(m) => {
            m.property.name.as_str() == "stack"
                && matches!(
                    &m.object,
                    Expression::NewExpression(ne)
                        if matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Error")
                )
        }
        _ => false,
    }
}

struct TsAstCollector<'a> {
    source: &'a str,
    meta: TsFormatMeta,
}

impl TsAstCollector<'_> {
    fn visit_statement(&mut self, stmt: &Statement<'_>) {
        let span = stmt.span();
        if stmt_has_ignore_comment(self.source, &self.meta.comment_ranges, span.start as usize) {
            self.meta.record_verbatim(span.start, span.end);
            return;
        }
        match stmt {
            Statement::WithStatement(w) => {
                self.meta.record_verbatim(w.span.start, w.span.end);
            }
            Statement::BlockStatement(b) => self.visit_block_stmt(b),
            Statement::EmptyStatement(_) => {}
            Statement::ExpressionStatement(e) => {
                if expr_is_location_sensitive(&e.expression) {
                    self.meta.record_verbatim(e.span.start, e.span.end);
                    return;
                }
                self.visit_expr(&e.expression);
                self.meta
                    .record_statement_semi(self.source, e.span.start as usize, e.span.end as usize);
            }
            Statement::IfStatement(i) => {
                self.visit_expr(&i.test);
                self.visit_statement(&i.consequent);
                if let Some(alt) = &i.alternate {
                    self.visit_statement(alt);
                }
            }
            Statement::SwitchStatement(s) => {
                self.visit_expr(&s.discriminant);
                if let Some(bpos) = self.meta.find_char_forward(
                    self.source,
                    s.discriminant.span().end as usize,
                    s.span.end as usize,
                    b'{',
                ) {
                    self.meta.block_braces.insert(bpos);
                }
                for c in &s.cases {
                    self.visit_switch_case(c);
                }
            }
            Statement::WhileStatement(w) => {
                self.visit_expr(&w.test);
                self.visit_statement(&w.body);
            }
            Statement::DoWhileStatement(d) => {
                self.visit_statement(&d.body);
                self.visit_expr(&d.test);
                self.meta
                    .record_statement_semi(self.source, d.span.start as usize, d.span.end as usize);
            }
            Statement::ForStatement(f) => {
                let header_end = f.body.span().start as usize;
                let mut p = f.span.start as usize;
                while let Some(semi) = self.meta.find_char_forward(self.source, p, header_end, b';')
                {
                    self.meta.for_header_semis.insert(semi);
                    p = semi + 1;
                }
                if let Some(init) = &f.init {
                    match init {
                        ForStatementInit::VariableDeclaration(v) => self.visit_var_decl(v, false),
                        _ => {
                            if let Some(e) = init.as_expression() {
                                self.visit_expr(e);
                            }
                        }
                    }
                }
                if let Some(test) = &f.test {
                    self.visit_expr(test);
                }
                if let Some(update) = &f.update {
                    self.visit_expr(update);
                }
                self.visit_statement(&f.body);
            }
            Statement::ForInStatement(f) => {
                self.visit_for_left(&f.left);
                self.visit_expr(&f.right);
                self.visit_statement(&f.body);
            }
            Statement::ForOfStatement(f) => {
                self.visit_for_left(&f.left);
                self.visit_expr(&f.right);
                self.visit_statement(&f.body);
            }
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.visit_expr(arg);
                } else {
                    self.meta.record_asi_keyword_break(
                        self.source,
                        r.span.start as usize,
                        "return".len(),
                        r.span.end as usize,
                    );
                }
                self.meta
                    .record_statement_semi(self.source, r.span.start as usize, r.span.end as usize);
            }
            Statement::ThrowStatement(t) => {
                self.visit_expr(&t.argument);
                self.meta
                    .record_statement_semi(self.source, t.span.start as usize, t.span.end as usize);
            }
            Statement::BreakStatement(b) => {
                if b.label.is_none() {
                    self.meta.record_asi_keyword_break(
                        self.source,
                        b.span.start as usize,
                        "break".len(),
                        b.span.end as usize,
                    );
                }
                self.meta
                    .record_statement_semi(self.source, b.span.start as usize, b.span.end as usize);
            }
            Statement::ContinueStatement(c) => {
                if c.label.is_none() {
                    self.meta.record_asi_keyword_break(
                        self.source,
                        c.span.start as usize,
                        "continue".len(),
                        c.span.end as usize,
                    );
                }
                self.meta
                    .record_statement_semi(self.source, c.span.start as usize, c.span.end as usize);
            }
            Statement::TryStatement(t) => {
                self.visit_block_stmt(&t.block);
                if let Some(h) = &t.handler {
                    self.visit_catch(h);
                }
                if let Some(fin) = &t.finalizer {
                    self.visit_block_stmt(fin);
                }
            }
            Statement::LabeledStatement(l) => {
                self.visit_statement(&l.body);
            }
            Statement::DebuggerStatement(d) => {
                self.meta
                    .record_statement_semi(self.source, d.span.start as usize, d.span.end as usize);
            }
            Statement::ImportDeclaration(imp) => {
                self.meta.string_literal_ranges.insert(
                    imp.source.span.start as usize,
                    imp.source.span.end as usize,
                );
                if let Some(specs) = &imp.specifiers {
                    if let Some(last_named) = specs.iter().rev().find_map(|s| match s {
                        ImportDeclarationSpecifier::ImportSpecifier(sp) => Some(sp.span.end as usize),
                        _ => None,
                    }) {
                        self.meta.record_trailing_comma(
                            self.source,
                            last_named,
                            imp.source.span.start as usize,
                            b'}',
                            TrailingCommaTier::Es5,
                        );
                    }
                }
                self.meta.record_statement_semi(
                    self.source,
                    imp.span.start as usize,
                    imp.span.end as usize,
                );
            }
            Statement::ExportNamedDeclaration(exp) => {
                if let Some(src) = &exp.source {
                    self.meta
                        .string_literal_ranges
                        .insert(src.span.start as usize, src.span.end as usize);
                }
                if let Some(decl) = &exp.declaration {
                    self.visit_decl(decl, true);
                } else {
                    if let Some(last_sp) = exp.specifiers.last() {
                        let bound = exp
                            .source
                            .as_ref()
                            .map_or(exp.span.end as usize, |s| s.span.start as usize);
                        self.meta.record_trailing_comma(
                            self.source,
                            last_sp.span.end as usize,
                            bound,
                            b'}',
                            TrailingCommaTier::Es5,
                        );
                    }
                    self.meta.record_statement_semi(
                        self.source,
                        exp.span.start as usize,
                        exp.span.end as usize,
                    );
                }
            }
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => self.visit_function(f),
                ExportDefaultDeclarationKind::ClassDeclaration(c) => self.visit_class(c),
                ExportDefaultDeclarationKind::TSInterfaceDeclaration(i) => {
                    self.visit_ts_interface(i);
                }
                _ => {
                    if let Some(e) = exp.declaration.as_expression() {
                        self.visit_expr(e);
                    }
                    self.meta.record_statement_semi(
                        self.source,
                        exp.span.start as usize,
                        exp.span.end as usize,
                    );
                }
            },
            Statement::ExportAllDeclaration(exp) => {
                self.meta.string_literal_ranges.insert(
                    exp.source.span.start as usize,
                    exp.source.span.end as usize,
                );
                self.meta.record_statement_semi(
                    self.source,
                    exp.span.start as usize,
                    exp.span.end as usize,
                );
            }
            Statement::VariableDeclaration(v) => self.visit_var_decl(v, true),
            Statement::FunctionDeclaration(f) => self.visit_function(f),
            Statement::ClassDeclaration(c) => self.visit_class(c),
            Statement::TSTypeAliasDeclaration(t) => {
                if let Some(tp) = &t.type_parameters {
                    self.visit_ts_type_param_decl(tp);
                }
                self.visit_ts_type(&t.type_annotation);
                self.meta
                    .record_statement_semi(self.source, t.span.start as usize, t.span.end as usize);
            }
            Statement::TSInterfaceDeclaration(i) => self.visit_ts_interface(i),
            Statement::TSEnumDeclaration(e) => {
                if let Some(bpos) = self.meta.find_char_forward(
                    self.source,
                    e.id.span.end as usize,
                    e.span.end as usize,
                    b'{',
                ) {
                    self.meta.block_braces.insert(bpos);
                }
                if let Some(last) = e.body.members.last() {
                    self.meta.record_trailing_comma(
                        self.source,
                        last.span.end as usize,
                        e.span.end as usize,
                        b'}',
                        TrailingCommaTier::Es5,
                    );
                }
                for m in &e.body.members {
                    if let Some(init) = &m.initializer {
                        self.visit_expr(init);
                    }
                }
            }
            Statement::TSModuleDeclaration(m) => self.visit_ts_module(m),
            Statement::TSImportEqualsDeclaration(i) => {
                self.meta
                    .record_statement_semi(self.source, i.span.start as usize, i.span.end as usize);
            }
            Statement::TSExportAssignment(e) => {
                self.visit_expr(&e.expression);
                self.meta
                    .record_statement_semi(self.source, e.span.start as usize, e.span.end as usize);
            }
            Statement::TSNamespaceExportDeclaration(e) => {
                self.meta
                    .record_statement_semi(self.source, e.span.start as usize, e.span.end as usize);
            }
        }
    }

    fn visit_decl(&mut self, decl: &Declaration<'_>, record_semi: bool) {
        match decl {
            Declaration::VariableDeclaration(v) => self.visit_var_decl(v, record_semi),
            Declaration::FunctionDeclaration(f) => self.visit_function(f),
            Declaration::ClassDeclaration(c) => self.visit_class(c),
            Declaration::TSTypeAliasDeclaration(t) => {
                if let Some(tp) = &t.type_parameters {
                    self.visit_ts_type_param_decl(tp);
                }
                self.visit_ts_type(&t.type_annotation);
                if record_semi {
                    self.meta.record_statement_semi(
                        self.source,
                        t.span.start as usize,
                        t.span.end as usize,
                    );
                }
            }
            Declaration::TSInterfaceDeclaration(i) => self.visit_ts_interface(i),
            Declaration::TSEnumDeclaration(e) => {
                if let Some(bpos) = self.meta.find_char_forward(
                    self.source,
                    e.id.span.end as usize,
                    e.span.end as usize,
                    b'{',
                ) {
                    self.meta.block_braces.insert(bpos);
                }
                for m in &e.body.members {
                    if let Some(init) = &m.initializer {
                        self.visit_expr(init);
                    }
                }
            }
            Declaration::TSModuleDeclaration(m) => self.visit_ts_module(m),
            Declaration::TSImportEqualsDeclaration(i) => {
                if record_semi {
                    self.meta.record_statement_semi(
                        self.source,
                        i.span.start as usize,
                        i.span.end as usize,
                    );
                }
            }
        }
    }

    fn visit_var_decl(&mut self, v: &VariableDeclaration<'_>, record_semi: bool) {
        for d in &v.declarations {
            self.visit_binding_pattern(&d.id);
            if let Some(init) = &d.init {
                self.visit_expr(init);
            }
        }
        if record_semi {
            self.meta
                .record_statement_semi(self.source, v.span.start as usize, v.span.end as usize);
        }
    }

    fn visit_for_left(&mut self, left: &ForStatementLeft<'_>) {
        match left {
            ForStatementLeft::VariableDeclaration(v) => self.visit_var_decl(v, false),
            _ => {
                if let Some(t) = left.as_assignment_target() {
                    self.visit_assignment_target(t);
                }
            }
        }
    }

    fn visit_block_stmt(&mut self, b: &BlockStatement<'_>) {
        self.meta.block_braces.insert(b.span.start as usize);
        for s in &b.body {
            self.visit_statement(s);
        }
    }

    fn visit_switch_case(&mut self, c: &SwitchCase<'_>) {
        if let Some(test) = &c.test {
            self.visit_expr(test);
        }
        for s in &c.consequent {
            self.visit_statement(s);
        }
    }

    fn visit_catch(&mut self, c: &CatchClause<'_>) {
        if let Some(param) = &c.param {
            self.visit_binding_pattern(&param.pattern);
        }
        self.visit_block_stmt(&c.body);
    }

    fn visit_function(&mut self, f: &Function<'_>) {
        if let Some(tp) = &f.type_parameters {
            self.visit_ts_type_param_decl(tp);
        }
        self.visit_formal_params(&f.params);
        if let Some(ret) = &f.return_type {
            self.visit_ts_type(&ret.type_annotation);
        }
        if let Some(body) = &f.body {
            self.visit_function_body(body);
        } else {
            self.meta
                .record_statement_semi(self.source, f.span.start as usize, f.span.end as usize);
        }
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'_>) {
        self.meta.block_braces.insert(body.span.start as usize);
        for d in &body.directives {
            self.meta.record_verbatim(d.span.start, d.span.end);
        }
        for s in &body.statements {
            self.visit_statement(s);
        }
    }

    fn visit_formal_params(&mut self, params: &FormalParameters<'_>) {
        for p in &params.items {
            self.visit_binding_pattern(&p.pattern);
        }
        if let Some(rest) = &params.rest {
            self.meta.unary_ops.insert(rest.span.start as usize);
            self.visit_binding_pattern(&rest.argument);
        } else if let Some(last) = params.items.last() {
            self.meta.record_trailing_comma(
                self.source,
                last.span.end as usize,
                params.span.end as usize,
                b')',
                TrailingCommaTier::AllOnly,
            );
        }
    }

    fn visit_class(&mut self, c: &Class<'_>) {
        if let Some(tp) = &c.type_parameters {
            self.visit_ts_type_param_decl(tp);
        }
        if let Some(sc) = &c.super_class {
            self.visit_expr(sc);
        }
        if let Some(stp) = &c.super_type_arguments {
            self.visit_ts_type_param_inst(stp);
        }
        for imp in &c.implements {
            if let Some(ta) = &imp.type_arguments {
                self.visit_ts_type_param_inst(ta);
            }
        }
        self.meta.block_braces.insert(c.body.span.start as usize);
        for el in &c.body.body {
            match el {
                ClassElement::MethodDefinition(m) => self.visit_method(m),
                ClassElement::PropertyDefinition(p) => {
                    self.visit_property_key(&p.key);
                    if let Some(ta) = &p.type_annotation {
                        self.visit_ts_type(&ta.type_annotation);
                    }
                    if let Some(val) = &p.value {
                        self.visit_expr(val);
                    }
                    self.meta.record_statement_semi(
                        self.source,
                        p.span.start as usize,
                        p.span.end as usize,
                    );
                }
                ClassElement::StaticBlock(sb) => {
                    if let Some(bpos) = self.meta.find_char_forward(
                        self.source,
                        sb.span.start as usize,
                        sb.span.end as usize,
                        b'{',
                    ) {
                        self.meta.block_braces.insert(bpos);
                    }
                    for s in &sb.body {
                        self.visit_statement(s);
                    }
                }
                ClassElement::AccessorProperty(a) => {
                    self.visit_property_key(&a.key);
                    if let Some(val) = &a.value {
                        self.visit_expr(val);
                    }
                    self.meta.record_statement_semi(
                        self.source,
                        a.span.start as usize,
                        a.span.end as usize,
                    );
                }
                ClassElement::TSIndexSignature(idx) => {
                    self.visit_ts_type(&idx.type_annotation.type_annotation);
                    self.meta.record_statement_semi(
                        self.source,
                        idx.span.start as usize,
                        idx.span.end as usize,
                    );
                }
            }
        }
    }

    fn visit_method(&mut self, m: &MethodDefinition<'_>) {
        self.visit_property_key(&m.key);
        self.visit_function(&m.value);
    }

    fn visit_ts_interface(&mut self, i: &oxc_ast::ast::TSInterfaceDeclaration<'_>) {
        if let Some(tp) = &i.type_parameters {
            self.visit_ts_type_param_decl(tp);
        }
        for ext in &i.extends {
            self.visit_ts_interface_heritage(ext);
        }
        self.meta.block_braces.insert(i.body.span.start as usize);
        for sig in &i.body.body {
            self.visit_ts_signature(sig);
        }
    }

    fn visit_ts_interface_heritage(&mut self, h: &TSInterfaceHeritage<'_>) {
        self.visit_expr(&h.expression);
        if let Some(ta) = &h.type_arguments {
            self.visit_ts_type_param_inst(ta);
        }
    }

    fn visit_ts_module(&mut self, m: &TSModuleDeclaration<'_>) {
        if let Some(body) = &m.body {
            match body {
                TSModuleDeclarationBody::TSModuleBlock(b) => {
                    self.meta.block_braces.insert(b.span.start as usize);
                    for s in &b.body {
                        self.visit_statement(s);
                    }
                }
                TSModuleDeclarationBody::TSModuleDeclaration(inner) => self.visit_ts_module(inner),
            }
        }
    }

    fn visit_ts_signature(&mut self, sig: &TSSignature<'_>) {
        match sig {
            TSSignature::TSPropertySignature(p) => {
                self.visit_property_key(&p.key);
                if let Some(ta) = &p.type_annotation {
                    self.visit_ts_type(&ta.type_annotation);
                }
            }
            TSSignature::TSMethodSignature(m) => {
                self.visit_property_key(&m.key);
                if let Some(tp) = &m.type_parameters {
                    self.visit_ts_type_param_decl(tp);
                }
                self.visit_formal_params(&m.params);
                if let Some(rt) = &m.return_type {
                    self.visit_ts_type(&rt.type_annotation);
                }
            }
            TSSignature::TSCallSignatureDeclaration(c) => {
                if let Some(tp) = &c.type_parameters {
                    self.visit_ts_type_param_decl(tp);
                }
                self.visit_formal_params(&c.params);
                if let Some(rt) = &c.return_type {
                    self.visit_ts_type(&rt.type_annotation);
                }
            }
            TSSignature::TSConstructSignatureDeclaration(c) => {
                if let Some(tp) = &c.type_parameters {
                    self.visit_ts_type_param_decl(tp);
                }
                self.visit_formal_params(&c.params);
                if let Some(rt) = &c.return_type {
                    self.visit_ts_type(&rt.type_annotation);
                }
            }
            TSSignature::TSIndexSignature(i) => {
                self.visit_ts_type(&i.type_annotation.type_annotation);
            }
        }
    }

    fn visit_ts_type_param_decl(&mut self, tp: &TSTypeParameterDeclaration<'_>) {
        if let Some(lt) = self.meta.find_char_forward(
            self.source,
            tp.span.start as usize,
            tp.span.end as usize,
            b'<',
        ) {
            self.meta.generic_angles.insert(lt);
        }
        if let Some(gt) = self.meta.find_char_backward(
            self.source,
            tp.span.start as usize,
            tp.span.end as usize,
            b'>',
        ) {
            self.meta.generic_angles.insert(gt);
        }
        for p in &tp.params {
            if let Some(c) = &p.constraint {
                self.visit_ts_type(c);
            }
            if let Some(d) = &p.default {
                self.visit_ts_type(d);
            }
        }
    }

    fn visit_ts_type_param_inst(&mut self, tp: &TSTypeParameterInstantiation<'_>) {
        if let Some(lt) = self.meta.find_char_forward(
            self.source,
            tp.span.start as usize,
            tp.span.end as usize,
            b'<',
        ) {
            self.meta.generic_angles.insert(lt);
        }
        if let Some(gt) = self.meta.find_char_backward(
            self.source,
            tp.span.start as usize,
            tp.span.end as usize,
            b'>',
        ) {
            self.meta.generic_angles.insert(gt);
        }
        for p in &tp.params {
            self.visit_ts_type(p);
        }
    }

    fn visit_ts_type(&mut self, ty: &TSType<'_>) {
        match ty {
            TSType::TSTypeReference(r) => {
                if let Some(ta) = &r.type_arguments {
                    self.visit_ts_type_param_inst(ta);
                }
            }
            TSType::TSArrayType(a) => self.visit_ts_type(&a.element_type),
            TSType::TSTupleType(t) => {
                for el in &t.element_types {
                    if let Some(inner) = el.as_ts_type() {
                        self.visit_ts_type(inner);
                    }
                }
            }
            TSType::TSUnionType(u) => {
                for t in &u.types {
                    self.visit_ts_type(t);
                }
            }
            TSType::TSIntersectionType(i) => {
                for t in &i.types {
                    self.visit_ts_type(t);
                }
            }
            TSType::TSParenthesizedType(p) => self.visit_ts_type(&p.type_annotation),
            TSType::TSFunctionType(f) => {
                if let Some(tp) = &f.type_parameters {
                    self.visit_ts_type_param_decl(tp);
                }
                self.visit_formal_params(&f.params);
                self.visit_ts_type(&f.return_type.type_annotation);
            }
            TSType::TSTypeLiteral(l) => {
                for m in &l.members {
                    self.visit_ts_signature(m);
                }
            }
            TSType::TSIndexedAccessType(i) => {
                self.visit_ts_type(&i.object_type);
                self.visit_ts_type(&i.index_type);
            }
            TSType::TSConditionalType(c) => {
                self.visit_ts_type(&c.check_type);
                self.visit_ts_type(&c.extends_type);
                self.visit_ts_type(&c.true_type);
                self.visit_ts_type(&c.false_type);
            }
            TSType::TSMappedType(m) => {
                if let Some(ta) = &m.type_annotation {
                    self.visit_ts_type(ta);
                }
            }
            TSType::TSTypeOperatorType(o) => self.visit_ts_type(&o.type_annotation),
            TSType::TSTemplateLiteralType(t) => {
                self.meta.record_verbatim(t.span.start, t.span.end);
            }
            _ => {}
        }
    }

    fn visit_binding_pattern(&mut self, pat: &BindingPattern<'_>) {
        if let Some(ta) = &pat.type_annotation {
            self.visit_ts_type(&ta.type_annotation);
        }
        match &pat.kind {
            BindingPatternKind::BindingIdentifier(_) => {}
            BindingPatternKind::ObjectPattern(o) => {
                for p in &o.properties {
                    self.visit_property_key(&p.key);
                    self.visit_binding_pattern(&p.value);
                }
                if let Some(r) = &o.rest {
                    self.meta.unary_ops.insert(r.span.start as usize);
                    self.visit_binding_pattern(&r.argument);
                } else if let Some(last) = o.properties.last() {
                    self.meta.record_trailing_comma(
                        self.source,
                        last.span.end as usize,
                        o.span.end as usize,
                        b'}',
                        TrailingCommaTier::Es5,
                    );
                }
            }
            BindingPatternKind::ArrayPattern(a) => {
                for p in a.elements.iter().flatten() {
                    self.visit_binding_pattern(p);
                }
                if let Some(r) = &a.rest {
                    self.meta.unary_ops.insert(r.span.start as usize);
                    self.visit_binding_pattern(&r.argument);
                }
            }
            BindingPatternKind::AssignmentPattern(a) => {
                self.visit_binding_pattern(&a.left);
                self.visit_expr(&a.right);
            }
        }
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'_>) {
        match target {
            AssignmentTarget::ArrayAssignmentTarget(a) => {
                for t in a.elements.iter().flatten() {
                    self.visit_assignment_target_maybe_default(t);
                }
            }
            AssignmentTarget::ObjectAssignmentTarget(o) => {
                for p in &o.properties {
                    match p {
                        AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(id) => {
                            if let Some(init) = &id.init {
                                self.visit_expr(init);
                            }
                        }
                        AssignmentTargetProperty::AssignmentTargetPropertyProperty(prop) => {
                            self.visit_property_key(&prop.name);
                            self.visit_assignment_target_maybe_default(&prop.binding);
                        }
                    }
                }
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                self.visit_expr(&m.object);
                self.visit_expr(&m.expression);
            }
            AssignmentTarget::StaticMemberExpression(m) => self.visit_expr(&m.object),
            AssignmentTarget::PrivateFieldExpression(m) => self.visit_expr(&m.object),
            _ => {}
        }
    }

    fn visit_assignment_target_maybe_default(&mut self, t: &AssignmentTargetMaybeDefault<'_>) {
        match t {
            AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                self.visit_assignment_target(&d.binding);
                self.visit_expr(&d.init);
            }
            _ => {
                if let Some(inner) = t.as_assignment_target() {
                    self.visit_assignment_target(inner);
                }
            }
        }
    }

    fn visit_property_key(&mut self, key: &PropertyKey<'_>) {
        match key {
            PropertyKey::StringLiteral(s) => {
                self.meta
                    .string_literal_ranges
                    .insert(s.span.start as usize, s.span.end as usize);
            }
            _ => {
                if let Some(e) = key.as_expression() {
                    self.visit_expr(e);
                }
            }
        }
    }

    fn visit_arrow(&mut self, a: &ArrowFunctionExpression<'_>) {
        if let Some(tp) = &a.type_parameters {
            self.visit_ts_type_param_decl(tp);
        }
        let simple_single = !a.r#async
            && a.type_parameters.is_none()
            && a.return_type.is_none()
            && a.params.rest.is_none()
            && a.params.items.len() == 1
            && a.params.items[0].pattern.type_annotation.is_none()
            && !a.params.items[0].pattern.optional
            && matches!(
                a.params.items[0].pattern.kind,
                BindingPatternKind::BindingIdentifier(_)
            );
        if simple_single {
            let pspan = a.params.span;
            let bytes = self.source.as_bytes();
            let has_parens = bytes.get(pspan.start as usize) == Some(&b'(');
            self.meta.single_arrow_param_parens.insert(
                pspan.start as usize,
                (
                    a.params.items[0].span.start as usize,
                    a.params.items[0].span.end as usize,
                    has_parens,
                ),
            );
        }
        self.visit_formal_params(&a.params);
        if let Some(rt) = &a.return_type {
            self.visit_ts_type(&rt.type_annotation);
        }
        if a.expression {
            for s in &a.body.statements {
                self.visit_statement(s);
            }
        } else {
            self.visit_function_body(&a.body);
        }
    }

    fn visit_call(&mut self, call: &CallExpression<'_>) {
        self.visit_expr(&call.callee);
        if let Some(ta) = &call.type_arguments {
            self.visit_ts_type_param_inst(ta);
        }
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(sp) => {
                    self.meta.unary_ops.insert(sp.span.start as usize);
                    self.visit_expr(&sp.argument);
                }
                _ => {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
        }
        if let Some(last) = call.arguments.last() {
            self.meta.record_trailing_comma(
                self.source,
                last.span().end as usize,
                call.span.end as usize,
                b')',
                TrailingCommaTier::AllOnly,
            );
        }
    }

    fn visit_expr(&mut self, expr: &Expression<'_>) {
        if expr_is_location_sensitive(expr) {
            let sp = expr.span();
            self.meta.record_verbatim(sp.start, sp.end);
            return;
        }
        match expr {
            Expression::StringLiteral(s) => {
                self.meta
                    .string_literal_ranges
                    .insert(s.span.start as usize, s.span.end as usize);
            }
            Expression::RegExpLiteral(r) => self.meta.record_verbatim(r.span.start, r.span.end),
            Expression::TemplateLiteral(t) => self.meta.record_verbatim(t.span.start, t.span.end),
            Expression::TaggedTemplateExpression(t) => {
                self.meta.record_verbatim(t.span.start, t.span.end);
            }
            Expression::JSXElement(j) => self.meta.record_verbatim(j.span.start, j.span.end),
            Expression::JSXFragment(j) => self.meta.record_verbatim(j.span.start, j.span.end),
            Expression::UnaryExpression(u) => {
                if matches!(
                    u.operator,
                    oxc_ast::ast::UnaryOperator::UnaryNegation
                        | oxc_ast::ast::UnaryOperator::UnaryPlus
                        | oxc_ast::ast::UnaryOperator::LogicalNot
                        | oxc_ast::ast::UnaryOperator::BitwiseNot
                ) {
                    self.meta.unary_ops.insert(u.span.start as usize);
                }
                self.visit_expr(&u.argument);
            }
            Expression::UpdateExpression(u) => {
                if u.prefix {
                    self.meta.unary_ops.insert(u.span.start as usize);
                } else {
                    self.meta
                        .postfix_ops
                        .insert((u.span.end as usize).saturating_sub(2));
                }
            }
            Expression::BinaryExpression(b) => {
                self.visit_expr(&b.left);
                self.visit_expr(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expr(&l.left);
                self.visit_expr(&l.right);
            }
            Expression::ConditionalExpression(c) => {
                self.visit_expr(&c.test);
                self.visit_expr(&c.consequent);
                self.visit_expr(&c.alternate);
            }
            Expression::AssignmentExpression(a) => {
                self.visit_assignment_target(&a.left);
                self.visit_expr(&a.right);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.visit_expr(e);
                }
            }
            Expression::ParenthesizedExpression(p) => self.visit_expr(&p.expression),
            Expression::AwaitExpression(a) => self.visit_expr(&a.argument),
            Expression::YieldExpression(y) => {
                if let Some(arg) = &y.argument {
                    self.visit_expr(arg);
                } else {
                    self.meta.record_asi_keyword_break(
                        self.source,
                        y.span.start as usize,
                        "yield".len(),
                        y.span.end as usize,
                    );
                }
            }
            Expression::CallExpression(c) => self.visit_call(c),
            Expression::NewExpression(n) => {
                self.visit_expr(&n.callee);
                if let Some(ta) = &n.type_arguments {
                    self.visit_ts_type_param_inst(ta);
                }
                for arg in &n.arguments {
                    if let Argument::SpreadElement(sp) = arg {
                        self.meta.unary_ops.insert(sp.span.start as usize);
                        self.visit_expr(&sp.argument);
                    } else if let Some(e) = arg.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::StaticMemberExpression(m) => self.visit_expr(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.visit_expr(&m.object);
                self.visit_expr(&m.expression);
            }
            Expression::PrivateFieldExpression(m) => self.visit_expr(&m.object),
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(call) => self.visit_call(call),
                ChainElement::StaticMemberExpression(m) => self.visit_expr(&m.object),
                ChainElement::ComputedMemberExpression(m) => {
                    self.visit_expr(&m.object);
                    self.visit_expr(&m.expression);
                }
                ChainElement::PrivateFieldExpression(m) => self.visit_expr(&m.object),
                ChainElement::TSNonNullExpression(n) => self.visit_expr(&n.expression),
            },
            Expression::ArrayExpression(arr) => {
                let mut has_elision = false;
                for el in &arr.elements {
                    match el {
                        ArrayExpressionElement::Elision(elision) => {
                            has_elision = true;
                            self.meta
                                .sparse_array_commas
                                .insert(elision.span.start as usize);
                        }
                        ArrayExpressionElement::SpreadElement(sp) => {
                            self.meta.unary_ops.insert(sp.span.start as usize);
                            self.visit_expr(&sp.argument);
                        }
                        _ => {
                            if let Some(e) = el.as_expression() {
                                self.visit_expr(e);
                            }
                        }
                    }
                }
                if !has_elision {
                    if let Some(last) = arr.elements.last() {
                        self.meta.record_trailing_comma(
                            self.source,
                            last.span().end as usize,
                            arr.span.end as usize,
                            b']',
                            TrailingCommaTier::Es5,
                        );
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            self.visit_property_key(&p.key);
                            self.visit_expr(&p.value);
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.meta.unary_ops.insert(sp.span.start as usize);
                            self.visit_expr(&sp.argument);
                        }
                    }
                }
                if let Some(last) = obj.properties.last() {
                    self.meta.record_trailing_comma(
                        self.source,
                        last.span().end as usize,
                        obj.span.end as usize,
                        b'}',
                        TrailingCommaTier::Es5,
                    );
                }
            }
            Expression::ArrowFunctionExpression(a) => self.visit_arrow(a),
            Expression::FunctionExpression(f) => self.visit_function(f),
            Expression::ClassExpression(c) => self.visit_class(c),
            Expression::TSAsExpression(a) => {
                self.visit_expr(&a.expression);
                self.visit_ts_type(&a.type_annotation);
            }
            Expression::TSSatisfiesExpression(s) => {
                self.visit_expr(&s.expression);
                self.visit_ts_type(&s.type_annotation);
            }
            Expression::TSNonNullExpression(n) => self.visit_expr(&n.expression),
            Expression::TSTypeAssertion(a) => {
                self.visit_ts_type(&a.type_annotation);
                self.visit_expr(&a.expression);
            }
            Expression::TSInstantiationExpression(i) => {
                self.visit_expr(&i.expression);
                self.visit_ts_type_param_inst(&i.type_arguments);
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TsTokKind {
    LineComment,
    BlockComment,
    Directive,
    Verbatim,
    StringLit,
    Literal,
    Ident,
    Punct,
}

#[derive(Debug, Clone)]
struct TsTok {
    kind: TsTokKind,
    text: String,
    start: usize,
    end: usize,
    is_generic_angle: bool,
    is_unary_op: bool,
    is_postfix_op: bool,
    is_block_brace: bool,
    is_optional_semi: bool,
    missing_semi_after: bool,
    is_asi_hard_break_kw: bool,
    is_sparse_array_comma: bool,
    optional_trailing_comma: Option<TrailingCommaTier>,
    trailing_comma_before: Option<TrailingCommaTier>,
}

fn rewrite_ts_string_quotes(raw: &str, style: TsQuoteStyle) -> String {
    if style == TsQuoteStyle::Preserve || raw.len() < 2 {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let orig = bytes[0];
    if !matches!(orig, b'"' | b'\'') || bytes[bytes.len() - 1] != orig {
        return raw.to_owned();
    }
    let target = match style {
        TsQuoteStyle::Single => b'\'',
        TsQuoteStyle::Double => b'"',
        TsQuoteStyle::Preserve => return raw.to_owned(),
    };
    if orig == target {
        return raw.to_owned();
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.contains('\\') || inner.contains(target as char) || inner.contains('\n') || inner.contains('\r') {
        return raw.to_owned();
    }
    let q = target as char;
    format!("{q}{inner}{q}")
}

fn tokenize_ts(
    source: &str,
    meta: &TsFormatMeta,
    quote_style: TsQuoteStyle,
) -> Result<Vec<TsTok>, String> {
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
                let text = source[i..ve].to_owned();
                let is_directive = (text.starts_with('"') || text.starts_with('\''))
                    && !text.contains('\n');
                out.push(TsTok {
                    kind: if is_directive {
                        TsTokKind::Directive
                    } else {
                        TsTokKind::Verbatim
                    },
                    text,
                    start: i,
                    end: ve,
                    is_generic_angle: false,
                    is_unary_op: false,
                    is_postfix_op: false,
                    is_block_brace: false,
                    is_optional_semi: false,
                    missing_semi_after: meta
                        .statement_missing_semi_after
                        .contains(&ve.saturating_sub(1)),
                    is_asi_hard_break_kw: false,
                    is_sparse_array_comma: false,
                    optional_trailing_comma: None,
                    trailing_comma_before: None,
                });
                i = ve;
                continue;
            }
        }

        if let Some(&str_end) = meta.string_literal_ranges.get(&i) {
            let text = rewrite_ts_string_quotes(&source[i..str_end], quote_style);
            out.push(TsTok {
                kind: TsTokKind::StringLit,
                text,
                start: i,
                end: str_end,
                is_generic_angle: false,
                is_unary_op: false,
                is_postfix_op: false,
                is_block_brace: false,
                is_optional_semi: false,
                missing_semi_after: meta
                    .statement_missing_semi_after
                    .contains(&str_end.saturating_sub(1)),
                is_asi_hard_break_kw: false,
                is_sparse_array_comma: false,
                optional_trailing_comma: None,
                trailing_comma_before: None,
            });
            i = str_end;
            continue;
        }

        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            out.push(TsTok {
                kind: TsTokKind::LineComment,
                text: source[start..i].trim_end().to_owned(),
                start,
                end: i,
                is_generic_angle: false,
                is_unary_op: false,
                is_postfix_op: false,
                is_block_brace: false,
                is_optional_semi: false,
                missing_semi_after: false,
                is_asi_hard_break_kw: false,
                is_sparse_array_comma: false,
                optional_trailing_comma: None,
                trailing_comma_before: None,
            });
            continue;
        }

        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= len {
                return Err("Unclosed TypeScript block comment".to_owned());
            }
            i += 2;
            out.push(TsTok {
                kind: TsTokKind::BlockComment,
                text: source[start..i].to_owned(),
                start,
                end: i,
                is_generic_angle: false,
                is_unary_op: false,
                is_postfix_op: false,
                is_block_brace: false,
                is_optional_semi: false,
                missing_semi_after: false,
                is_asi_hard_break_kw: false,
                is_sparse_array_comma: false,
                optional_trailing_comma: None,
                trailing_comma_before: None,
            });
            continue;
        }

        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(TsTok {
                kind: TsTokKind::StringLit,
                text: source[start..i].to_owned(),
                start,
                end: i,
                is_generic_angle: false,
                is_unary_op: false,
                is_postfix_op: false,
                is_block_brace: false,
                is_optional_semi: false,
                missing_semi_after: meta
                    .statement_missing_semi_after
                    .contains(&i.saturating_sub(1)),
                is_asi_hard_break_kw: false,
                is_sparse_array_comma: false,
                optional_trailing_comma: None,
                trailing_comma_before: None,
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
                    || (c == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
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
            out.push(TsTok {
                kind: TsTokKind::Literal,
                text: source[start..i].to_owned(),
                start,
                end: i,
                is_generic_angle: false,
                is_unary_op: false,
                is_postfix_op: false,
                is_block_brace: false,
                is_optional_semi: false,
                missing_semi_after: meta
                    .statement_missing_semi_after
                    .contains(&i.saturating_sub(1)),
                is_asi_hard_break_kw: false,
                is_sparse_array_comma: false,
                optional_trailing_comma: None,
                trailing_comma_before: None,
            });
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b == b'#' || b >= 0x80 {
            let start = i;
            if b == b'#' {
                i += 1;
            }
            while i < len {
                let ch = source[i..].chars().next().unwrap();
                if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            out.push(TsTok {
                kind: TsTokKind::Ident,
                text: source[start..i].to_owned(),
                start,
                end: i,
                is_generic_angle: false,
                is_unary_op: false,
                is_postfix_op: false,
                is_block_brace: false,
                is_optional_semi: false,
                missing_semi_after: meta
                    .statement_missing_semi_after
                    .contains(&i.saturating_sub(1)),
                is_asi_hard_break_kw: meta.asi_hard_breaks_after.contains(&start),
                is_sparse_array_comma: false,
                optional_trailing_comma: None,
                trailing_comma_before: None,
            });
            continue;
        }

        let start = i;
        let tok_len = if (b == b'>' || b == b'<') && meta.generic_angles.contains(&i) {
            1
        } else if source.get(i..i + 4) == Some(">>>=") {
            4
        } else if let Some(s3) = source.get(i..i + 3) {
            if matches!(
                s3,
                "===" | "!==" | ">>>" | ">>=" | "<<=" | "**=" | "&&=" | "||=" | "??=" | "..."
            ) {
                3
            } else if let Some(s2) = source.get(i..i + 2) {
                if matches!(
                    s2,
                    "==" | "!="
                        | "<="
                        | ">="
                        | "&&"
                        | "||"
                        | "??"
                        | "?."
                        | "=>"
                        | "++"
                        | "--"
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
                        | "**"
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
                "==" | "!="
                    | "<="
                    | ">="
                    | "&&"
                    | "||"
                    | "??"
                    | "?."
                    | "=>"
                    | "++"
                    | "--"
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
                    | "**"
            ) {
                2
            } else {
                1
            }
        } else {
            1
        };

        let end = start + tok_len;
        let text = source[start..end].to_owned();
        out.push(TsTok {
            kind: TsTokKind::Punct,
            is_generic_angle: meta.generic_angles.contains(&start),
            is_unary_op: meta.unary_ops.contains(&start),
            is_postfix_op: meta.postfix_ops.contains(&start),
            is_block_brace: text == "{" && meta.block_braces.contains(&start),
            is_optional_semi: text == ";" && meta.optional_semis.contains(&start),
            missing_semi_after: meta
                .statement_missing_semi_after
                .contains(&end.saturating_sub(1)),
            is_asi_hard_break_kw: false,
            is_sparse_array_comma: text == "," && meta.sparse_array_commas.contains(&start),
            optional_trailing_comma: (text == ",")
                .then(|| meta.optional_trailing_commas.get(&start).copied())
                .flatten(),
            trailing_comma_before: meta.trailing_comma_closes.get(&start).copied(),
            text,
            start,
            end,
        });
        i = end;
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TsDelim {
    BlockBrace,
    InlineBrace { multiline: bool },
    Paren { multiline: bool, is_for_header: bool },
    Bracket { multiline: bool },
    GenericAngle,
}

fn find_matching_ts_delim(tokens: &[TsTok], open_idx: usize) -> Option<usize> {
    let open = tokens[open_idx].text.as_str();
    let close = match open {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        "<" => ">",
        _ => return None,
    };
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if tok.kind == TsTokKind::Punct {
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

fn ts_group_needs_multiline(tokens: &[TsTok], open_idx: usize, close_idx: usize) -> bool {
    tokens[open_idx + 1..close_idx].iter().any(|t| {
        matches!(t.kind, TsTokKind::LineComment | TsTokKind::Verbatim)
            || t.is_block_brace
            || (t.kind == TsTokKind::BlockComment && t.text.contains('\n'))
    })
}

fn ts_estimate_inline_len(tokens: &[TsTok], open_idx: usize, close_idx: usize) -> usize {
    tokens[open_idx..=close_idx]
        .iter()
        .map(|t| t.text.len() + 1)
        .sum()
}

fn ts_is_binary_spaced(tok: &TsTok) -> bool {
    if tok.kind != TsTokKind::Punct
        || tok.is_generic_angle
        || tok.is_unary_op
        || tok.is_postfix_op
    {
        return false;
    }
    matches!(
        tok.text.as_str(),
        "=" | "+"
            | "-"
            | "*"
            | "/"
            | "%"
            | "**"
            | "=="
            | "!="
            | "==="
            | "!=="
            | "<"
            | ">"
            | "<="
            | ">="
            | "&&"
            | "||"
            | "??"
            | "&"
            | "|"
            | "^"
            | "<<"
            | ">>"
            | ">>>"
            | "+="
            | "-="
            | "*="
            | "/="
            | "%="
            | "**="
            | "&="
            | "|="
            | "^="
            | "<<="
            | ">>="
            | ">>>="
            | "&&="
            | "||="
            | "??="
            | "=>"
    )
}

fn ts_trailing_comma_allowed(policy: TsTrailingComma, tier: TrailingCommaTier) -> bool {
    match policy {
        TsTrailingComma::All => true,
        TsTrailingComma::Es5 => tier == TrailingCommaTier::Es5,
        TsTrailingComma::None => false,
    }
}

fn ts_next_token_triggers_asi_hazard(next: Option<&TsTok>) -> bool {
    let Some(n) = next else {
        return false;
    };
    matches!(
        n.text.as_str(),
        "(" | "[" | "+" | "-" | "/" | "++" | "--"
    ) || (n.kind == TsTokKind::Verbatim && n.text.starts_with('`'))
}

fn ts_needs_space_between(prev: &TsTok, curr: &TsTok) -> bool {
    if prev.text == "(" || prev.text == "[" || prev.text == "." || prev.text == "?." {
        return false;
    }
    if curr.text == ")"
        || curr.text == "]"
        || curr.text == ","
        || curr.text == ";"
        || curr.text == "."
        || curr.text == "?."
        || curr.text == ":"
        || curr.text == "?"
        || curr.is_postfix_op
    {
        if curr.text == "?" && prev.kind != TsTokKind::Ident && prev.text != ")" && prev.text != "]" {
            return true;
        }
        return false;
    }
    if prev.is_generic_angle && prev.text == "<" {
        return false;
    }
    if curr.is_generic_angle && (curr.text == "<" || curr.text == ">") {
        return false;
    }
    if prev.is_generic_angle && prev.text == ">" {
        return matches!(curr.kind, TsTokKind::Ident | TsTokKind::Literal)
            || curr.text == "{"
            || ts_is_binary_spaced(curr);
    }
    if prev.is_unary_op {
        return false;
    }
    if prev.text == "!" && curr.kind != TsTokKind::Punct {
        return false;
    }
    if curr.text == "(" {
        return matches!(
            prev.text.as_str(),
            "if" | "for"
                | "while"
                | "switch"
                | "catch"
                | "return"
                | "throw"
                | "case"
                | "typeof"
                | "void"
                | "delete"
                | "await"
                | "yield"
                | "in"
                | "of"
                | "instanceof"
                | "new"
                | "as"
                | "satisfies"
                | "=>"
                | ":"
                | ","
                | "?"
        ) || ts_is_binary_spaced(prev);
    }
    if curr.text == "[" {
        return matches!(
            prev.text.as_str(),
            "return" | "throw" | "case" | "in" | "of" | "=>" | ":" | "," | "?"
        ) || ts_is_binary_spaced(prev);
    }
    if curr.text == "{" {
        return prev.text != "(" && prev.text != "[";
    }
    if prev.text == "{" {
        return curr.text != "}";
    }
    if curr.text == "}" {
        return prev.text != "{";
    }
    if prev.text == ":" || prev.text == "," || prev.text == ";" {
        return true;
    }
    if prev.text == "?" {
        return curr.text != ":" && curr.text != "," && curr.text != ")" && curr.text != ";";
    }
    if ts_is_binary_spaced(prev) || ts_is_binary_spaced(curr) {
        return true;
    }
    true
}

fn ts_is_top_level_decl_starter(text: &str) -> bool {
    matches!(
        text,
        "export"
            | "function"
            | "async"
            | "class"
            | "abstract"
            | "interface"
            | "type"
            | "enum"
            | "namespace"
            | "declare"
            | "const"
            | "let"
            | "var"
    )
}

fn ts_comment_is_line_sensitive(text: &str) -> bool {
    LINE_SENSITIVE_COMMENT_DIRECTIVES
        .iter()
        .any(|marker| text.contains(marker))
}

/// Deterministically format a complete TypeScript/TSX/JS module using the built-in formatter.
pub(crate) fn format_ts_builtin(
    file_path: &str,
    source: &str,
    config: &TsCanonicalFormatConfig,
) -> Result<String, String> {
    config.validate()?;
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file_path).unwrap_or_else(|_| SourceType::tsx());
    let ret = Parser::new(&allocator, source, source_type).parse();
    if ret.panicked || !ret.errors.is_empty() {
        let first = ret
            .errors
            .first()
            .map_or_else(|| "parser panicked".to_owned(), ToString::to_string);
        return Err(format!("Cannot canonically format invalid TypeScript source: {first}"));
    }

    let comment_ranges: Vec<(usize, usize)> = ret
        .program
        .comments
        .iter()
        .map(|c| (c.span.start as usize, c.span.end as usize))
        .collect();
    let mut collector = TsAstCollector {
        source,
        meta: TsFormatMeta {
            comment_ranges,
            ..TsFormatMeta::default()
        },
    };
    for d in &ret.program.directives {
        collector.meta.record_verbatim(d.span.start, d.span.end);
    }
    for stmt in &ret.program.body {
        collector.visit_statement(stmt);
    }
    collector.meta.normalize();

    let tokens = tokenize_ts(source, &collector.meta, config.quote_style)?;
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
    let mut stack: Vec<TsDelim> = Vec::new();
    let mut prev_tok: Option<&TsTok> = None;
    let mut top_level_in_directives = true;
    let mut top_level_prev_was_import = false;
    let mut top_level_pending_comment = false;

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

        if let Some(&(ident_start, ident_end, has_parens)) =
            collector.meta.single_arrow_param_parens.get(&tok.start)
        {
            if config.arrow_parens == TsArrowParens::Avoid
                && has_parens
                && tok.text == "("
                && tokens
                    .get(idx + 1)
                    .is_some_and(|id| id.start == ident_start && id.end == ident_end)
                && tokens.get(idx + 2).is_some_and(|c| c.text == ")")
            {
                let ident_tok = &tokens[idx + 1];
                if at_line_start {
                    ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
                } else if let Some(p) = prev_tok {
                    if ts_needs_space_between(p, ident_tok) {
                        out.push(' ');
                        col += 1;
                    }
                }
                out.push_str(&ident_tok.text);
                col += ident_tok.text.len();
                prev_tok = Some(ident_tok);
                idx += 3;
                continue;
            }
            if config.arrow_parens == TsArrowParens::Always
                && !has_parens
                && tok.start == ident_start
                && tok.end == ident_end
            {
                if at_line_start {
                    ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
                } else if let Some(p) = prev_tok {
                    if ts_needs_space_between(p, tok) {
                        out.push(' ');
                        col += 1;
                    }
                }
                out.push('(');
                out.push_str(&tok.text);
                out.push(')');
                col += tok.text.len() + 2;
                prev_tok = Some(tok);
                idx += 1;
                continue;
            }
        }

        if let Some(tier) = tok.optional_trailing_comma {
            if next.is_some_and(|n| matches!(n.text.as_str(), ")" | "]" | "}")) {
                let is_multiline = matches!(
                    stack.last(),
                    Some(
                        TsDelim::Paren { multiline: true, .. }
                            | TsDelim::Bracket { multiline: true }
                            | TsDelim::InlineBrace { multiline: true }
                            | TsDelim::BlockBrace
                    )
                );
                let keep = is_multiline && ts_trailing_comma_allowed(config.trailing_comma, tier);
                if !keep {
                    idx += 1;
                    continue;
                }
            }
        }

        if tok.is_optional_semi
            && config.semicolons == TsSemicolons::AsNeeded
            && !ts_next_token_triggers_asi_hazard(next)
        {
            let in_block_or_top =
                stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace));
            if in_block_or_top && next.is_some_and(|n| n.kind != TsTokKind::LineComment) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            idx += 1;
            continue;
        }

        if tok.kind == TsTokKind::Directive {
            if !at_line_start {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            out.push_str(&tok.text);
            col += tok.text.len();
            if !tok.text.ends_with(';')
                && next.is_none_or(|n| n.text != ";")
                && config.semicolons == TsSemicolons::Always
            {
                out.push(';');
                col += 1;
            }
            if next.is_none_or(|n| n.text != ";" && n.kind != TsTokKind::LineComment) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if stack.is_empty() && top_level_in_directives {
            top_level_in_directives = false;
            if !out.is_empty() && !out.ends_with(&format!("{eol}{eol}")) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
        }

        if stack.is_empty() && at_line_start && !out.is_empty() {
            let is_comment = matches!(tok.kind, TsTokKind::LineComment | TsTokKind::BlockComment);
            let is_import = tok.text == "import";
            if !top_level_pending_comment {
                if is_import {
                    if !top_level_prev_was_import && !out.ends_with(&format!("{eol}{eol}")) {
                        push_newline(&mut out, &mut at_line_start, &mut col);
                    }
                } else if (is_comment || ts_is_top_level_decl_starter(&tok.text))
                    && !out.ends_with(&format!("{eol}{eol}"))
                {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
            }
            if is_comment {
                top_level_pending_comment = true;
            } else {
                top_level_pending_comment = false;
                top_level_prev_was_import = is_import;
            }
        }

        if tok.kind == TsTokKind::LineComment {
            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else {
                out.push(' ');
            }
            out.push_str(&tok.text);
            push_newline(&mut out, &mut at_line_start, &mut col);
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.kind == TsTokKind::BlockComment {
            if !at_line_start && (tok.text.contains('\n') || ts_comment_is_line_sensitive(&tok.text))
            {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else {
                out.push(' ');
                col += 1;
            }
            out.push_str(&tok.text);
            if tok.text.contains('\n') || ts_comment_is_line_sensitive(&tok.text) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            } else {
                col += tok.text.len();
            }
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.kind == TsTokKind::Verbatim {
            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else if let Some(p) = prev_tok {
                if ts_needs_space_between(p, tok) {
                    out.push(' ');
                    col += 1;
                }
            }
            out.push_str(&tok.text);
            col += tok.text.len();
            if tok.missing_semi_after && config.semicolons == TsSemicolons::Always {
                out.push(';');
                col += 1;
            }
            if (stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace)))
                && tok.text.contains('\n')
                && next.is_some_and(|n| !matches!(n.text.as_str(), ";" | "," | ")" | "]" | "}"))
            {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.kind == TsTokKind::Punct && tok.text == "{" {
            if next.is_some_and(|n| n.text == "}") {
                if at_line_start {
                    ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
                } else if let Some(p) = prev_tok {
                    if ts_needs_space_between(p, tok) {
                        out.push(' ');
                        col += 1;
                    }
                }
                out.push_str("{}");
                col += 2;
                let close_tok = next.unwrap();
                let after = tokens.get(idx + 2);
                if close_tok.missing_semi_after && config.semicolons == TsSemicolons::Always {
                    out.push(';');
                    col += 1;
                }
                if (stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace)))
                    && after.is_some_and(|a| {
                        !matches!(
                            a.text.as_str(),
                            ";" | "," | "." | "?." | ")" | "]" | "}" | "else" | "catch" | "finally" | "while"
                        )
                    })
                {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
                prev_tok = Some(close_tok);
                idx += 2;
                continue;
            }

            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else if let Some(p) = prev_tok {
                if ts_needs_space_between(p, tok) {
                    out.push(' ');
                    col += 1;
                }
            }
            out.push('{');
            col += 1;

            if tok.is_block_brace {
                stack.push(TsDelim::BlockBrace);
                indent_level += 1;
                push_newline(&mut out, &mut at_line_start, &mut col);
            } else {
                let close_idx = find_matching_ts_delim(&tokens, idx).unwrap_or(idx);
                let multiline = ts_group_needs_multiline(&tokens, idx, close_idx)
                    || col + ts_estimate_inline_len(&tokens, idx, close_idx) > line_width;
                stack.push(TsDelim::InlineBrace { multiline });
                if multiline {
                    indent_level += 1;
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
            }
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.kind == TsTokKind::Punct && tok.text == "}" {
            let popped = stack.pop();
            let was_multiline = matches!(
                popped,
                Some(TsDelim::BlockBrace | TsDelim::InlineBrace { multiline: true })
            );
            if was_multiline {
                if let Some(tier) = tok.trailing_comma_before {
                    if ts_trailing_comma_allowed(config.trailing_comma, tier)
                        && prev_tok.is_some_and(|p| p.text != "," && p.text != "{")
                    {
                        out.push(',');
                    }
                }
                if !at_line_start {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
                indent_level = indent_level.saturating_sub(1);
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else if prev_tok.is_some_and(|p| p.text != "{") {
                out.push(' ');
                col += 1;
            }
            out.push('}');
            col += 1;

            if tok.missing_semi_after && config.semicolons == TsSemicolons::Always {
                out.push(';');
                col += 1;
            }

            let keep_same_line = next.is_some_and(|n| {
                matches!(
                    n.text.as_str(),
                    ";" | ","
                        | "."
                        | "?."
                        | ")"
                        | "]"
                        | "}"
                        | "else"
                        | "catch"
                        | "finally"
                        | "while"
                        | "from"
                        | "as"
                        | "satisfies"
                ) || ts_is_binary_spaced(n)
            });
            if was_multiline
                && !keep_same_line
                && (stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace)))
            {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.kind == TsTokKind::Punct && (tok.text == "(" || tok.text == "[") {
            if at_line_start {
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            } else if let Some(p) = prev_tok {
                if ts_needs_space_between(p, tok) {
                    out.push(' ');
                    col += 1;
                }
            }
            out.push_str(&tok.text);
            col += 1;
            let close_idx = find_matching_ts_delim(&tokens, idx).unwrap_or(idx);
            let is_empty = close_idx == idx + 1;
            let is_for_header = tok.text == "(" && prev_tok.is_some_and(|p| p.text == "for");
            let multiline = !is_empty
                && !is_for_header
                && (ts_group_needs_multiline(&tokens, idx, close_idx)
                    || col + ts_estimate_inline_len(&tokens, idx, close_idx) > line_width);
            if tok.text == "(" {
                stack.push(TsDelim::Paren {
                    multiline,
                    is_for_header,
                });
            } else {
                stack.push(TsDelim::Bracket { multiline });
            }
            if multiline {
                indent_level += 1;
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.kind == TsTokKind::Punct && (tok.text == ")" || tok.text == "]") {
            let popped = stack.pop();
            let was_multiline = matches!(
                popped,
                Some(
                    TsDelim::Paren {
                        multiline: true,
                        ..
                    } | TsDelim::Bracket { multiline: true }
                )
            );
            if was_multiline {
                if let Some(tier) = tok.trailing_comma_before {
                    if ts_trailing_comma_allowed(config.trailing_comma, tier)
                        && prev_tok.is_some_and(|p| p.text != "," && p.text != "(" && p.text != "[")
                    {
                        out.push(',');
                    }
                }
                if !at_line_start {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
                indent_level = indent_level.saturating_sub(1);
                ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
            }
            out.push_str(&tok.text);
            col += 1;
            if tok.missing_semi_after && config.semicolons == TsSemicolons::Always {
                out.push(';');
                col += 1;
                if (stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace)))
                    && next.is_some_and(|n| n.kind != TsTokKind::LineComment)
                {
                    push_newline(&mut out, &mut at_line_start, &mut col);
                }
            } else if tok.missing_semi_after
                && config.semicolons == TsSemicolons::AsNeeded
                && (stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace)))
                && next.is_some_and(|n| n.kind != TsTokKind::LineComment)
            {
                if ts_next_token_triggers_asi_hazard(next) {
                    out.push(';');
                }
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.is_generic_angle && tok.text == "<" {
            stack.push(TsDelim::GenericAngle);
        } else if tok.is_generic_angle
            && tok.text == ">"
            && matches!(stack.last(), Some(TsDelim::GenericAngle))
        {
            stack.pop();
        }

        if at_line_start {
            ensure_indent(&mut out, &mut at_line_start, &mut col, indent_level);
        } else if let Some(p) = prev_tok {
            if ts_needs_space_between(p, tok) {
                out.push(' ');
                col += 1;
            }
        }

        out.push_str(&tok.text);
        col += tok.text.len();

        if tok.is_asi_hard_break_kw && next.is_some_and(|n| n.text != ";") {
            if config.semicolons == TsSemicolons::Always && tok.missing_semi_after {
                out.push(';');
            }
            push_newline(&mut out, &mut at_line_start, &mut col);
            prev_tok = Some(tok);
            idx += 1;
            continue;
        }

        if tok.missing_semi_after {
            let in_block_or_top =
                stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace));
            if config.semicolons == TsSemicolons::Always || ts_next_token_triggers_asi_hazard(next) {
                out.push(';');
                col += 1;
            }
            if in_block_or_top && next.is_some_and(|n| n.kind != TsTokKind::LineComment) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
        } else if tok.text == ";" {
            let in_block_or_top =
                stack.is_empty() || matches!(stack.last(), Some(TsDelim::BlockBrace));
            if in_block_or_top && next.is_some_and(|n| n.kind != TsTokKind::LineComment) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
        } else if tok.text == "," && !tok.is_sparse_array_comma {
            let break_after = matches!(
                stack.last(),
                Some(
                    TsDelim::Paren {
                        multiline: true,
                        ..
                    } | TsDelim::Bracket { multiline: true }
                        | TsDelim::InlineBrace { multiline: true }
                        | TsDelim::BlockBrace
                )
            );
            if break_after && next.is_some_and(|n| n.kind != TsTokKind::LineComment) {
                push_newline(&mut out, &mut at_line_start, &mut col);
            }
        }

        prev_tok = Some(tok);
        idx += 1;
    }

    if !out.ends_with(eol) {
        out.push_str(eol);
    }

    verify_ts_syntax(file_path, &out).map_err(|e| {
        format!("Built-in TypeScript canonical formatter failed syntax verification: {e}")
    })?;

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unformatted_ts_function_body_idempotently() {
        let ugly = "export function compute(a:number,b:number):number{const cfg={factor:2,offset:1};if(a+b>10){return (a+b)*cfg.factor+cfg.offset}return a-b;}\n";
        let cfg = TsCanonicalFormatConfig::default();
        let once = format_ts_builtin("src/math.ts", ugly, &cfg).unwrap();
        let twice = format_ts_builtin("src/math.ts", &once, &cfg).unwrap();
        assert_eq!(once, twice, "canonical TS formatting must be idempotent");
        assert!(once.contains("export function compute(a: number, b: number): number {\n"));
        assert!(once.contains("  const cfg = { factor: 2, offset: 1 };\n"));
        assert!(once.contains("  if (a + b > 10) {\n"));
        assert!(once.contains("    return (a + b) * cfg.factor + cfg.offset;\n"));
        assert!(once.contains("  }\n"));
        assert!(once.contains("  return a - b;\n"));
    }

    #[test]
    fn preserves_directives_asi_templates_and_comments() {
        let src = "\"use client\";\n\n// @ts-expect-error deliberate test\nexport function greet(name:string):string{const tpl=`hello  ${name}`;if(!name){return\n}return tpl;}\n";
        let cfg = TsCanonicalFormatConfig::default();
        let once = format_ts_builtin("src/greet.ts", src, &cfg).unwrap();
        assert!(once.starts_with("\"use client\";\n"));
        assert!(once.contains("// @ts-expect-error deliberate test\n"));
        assert!(once.contains("`hello  ${name}`"));
        assert_eq!(once, format_ts_builtin("src/greet.ts", &once, &cfg).unwrap());
    }

    #[test]
    fn honors_semicolons_quotes_indent_and_arrow_parens() {
        let src = "export const inc = (x) => x + 1;\nexport const msg = \"hello\";\n";
        let cfg = TsCanonicalFormatConfig {
            semicolons: TsSemicolons::AsNeeded,
            quote_style: TsQuoteStyle::Single,
            arrow_parens: TsArrowParens::Avoid,
            ..TsCanonicalFormatConfig::default()
        };
        let out = format_ts_builtin("src/util.ts", src, &cfg).unwrap();
        assert!(out.contains("export const inc = x => x + 1\n"), "{out}");
        assert!(out.contains("export const msg = 'hello'\n"), "{out}");
        assert_eq!(out, format_ts_builtin("src/util.ts", &out, &cfg).unwrap());
    }
}
