//! Versioned, `oxc_parser`-validated semantic comparison key derivation for TypeScript/TSX/JS (#325).
//!
//! Parser/canonicalizer version: [`ket_core::TS_SEMANTIC_PARSER_VERSION`] (`"ts-oxc-v1"`).
//!
//! Proven-cosmetic transformations ignored ONLY outside strings, template quasis, regexes,
//! JSX text, comments, and directives, and ONLY when `oxc_parser` proves an identical AST:
//! - Inter-token whitespace, indentation, blank lines, and LF/CRLF line breaks (ASI line breaks
//!   that alter statement/expression grouping produce distinct AST boundary markers!)
//! - Ordinary operator/delimiter spacing (while splitting nested TS generic closing `>>` proven by AST)
//! - Optional trailing commas in non-elision lists proven by `oxc_ast`
//! - Redundant statement-terminating semicolons and interface/type-literal member separators
//!   (`;` vs `,`) when `oxc_ast` proves identical statement/member boundaries (never `EmptyStatement`)
//! - Leading horizontal indentation before comments/JSDoc
//!
//! Conservatively rejected (falling back to byte-exact comparison):
//! - Any `oxc_parser` syntax error or panic
//! - `with` statements, `eval(...)`, `new Function(...)`
//! - Location/source-sensitive constructs: `Error.captureStackTrace`, `Error.prepareStackTrace`,
//!   `new Error(...).stack`, `Function.prototype.toString`
//! - Line-bound tooling directives: `@ts-expect-error`, `@ts-ignore`, `@ts-nocheck`,
//!   `eslint-disable-next-line`, `eslint-disable-line`, `biome-ignore`, `prettier-ignore`,
//!   `sourceMappingURL`, `sourceURL`
//!
//! Preserved byte-for-byte inside the canonical stream:
//! - All comments (`//`, `/* */`, `/** */`) at their exact token position
//! - All directives (`"use client"`, `"use server"`, `"use strict"`) verbatim
//! - All string, numeric, bigint, regex, template quasi, and JSX text literals verbatim

use crate::ts::ts_signature_byte_end;
use ket_core::{
    compute_semantic_source_digest, NodeKind, SemanticComparisonKey, SemanticKeyInput,
    SemanticKeyOutcome, SharedStr, SpanBindingMode, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef,
    TS_SEMANTIC_PARSER_VERSION,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentTarget, AssignmentTargetMaybeDefault,
    AssignmentTargetProperty, BindingPattern, BindingPatternKind, BlockStatement, CallExpression,
    CatchClause, ChainElement, Class, ClassElement, Declaration, ExportDefaultDeclarationKind,
    Expression, ForStatementInit, ForStatementLeft, FormalParameters, Function, FunctionBody,
    ImportDeclarationSpecifier, JSXAttributeItem, JSXAttributeValue, JSXChild, JSXElement,
    JSXFragment, MethodDefinition, ObjectPropertyKind, PropertyKey, Statement, SwitchCase,
    TSInterfaceHeritage, TSModuleDeclaration, TSModuleDeclarationBody, TSSignature, TSType,
    TSTypeParameterDeclaration, TSTypeParameterInstantiation, VariableDeclaration,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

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

/// Handle a single `plugin/analyze` (`kind: "semantic_key"`) request.
pub(crate) fn analyze_request(params: &Value) -> Result<SemanticKeyOutcome, String> {
    let input: SemanticKeyInput =
        serde_json::from_value(params["input"].clone()).map_err(|e| format!("semantic_key: {e}"))?;
    Ok(derive_from_input(&input))
}

/// Handle a batched `plugin/analyze` (`kind: "semantic_key_batch"`) request.
pub(crate) fn analyze_batch_request(params: &Value) -> Result<Vec<SemanticKeyOutcome>, String> {
    let inputs: Vec<SemanticKeyInput> = serde_json::from_value(params["inputs"].clone())
        .map_err(|e| format!("semantic_key_batch: {e}"))?;
    Ok(inputs.iter().map(derive_from_input).collect())
}

/// Derive a versioned [`SemanticKeyOutcome`] from a [`SemanticKeyInput`].
pub(crate) fn derive_from_input(input: &SemanticKeyInput) -> SemanticKeyOutcome {
    derive_ts_semantic_key(
        &input.kind,
        input.file_path.as_deref(),
        &input.body,
        input.leading_trivia.as_deref(),
        &input.symbol_spans,
        input.span_indexed,
        &input.source_digest,
    )
}

/// Convenience helper for in-plugin signature/body comparisons (e.g. `bind_edit`).
pub(crate) fn derive_for_parts(
    kind: &NodeKind,
    file_path: Option<&str>,
    body: &str,
    leading_trivia: Option<&str>,
    symbol_spans: &[SymbolSpanRef],
    span_indexed: bool,
) -> SemanticKeyOutcome {
    let source_digest = compute_semantic_source_digest(
        "ts",
        kind,
        file_path,
        body,
        leading_trivia,
        symbol_spans,
        span_indexed,
    );
    derive_ts_semantic_key(
        kind,
        file_path,
        body,
        leading_trivia,
        symbol_spans,
        span_indexed,
        &source_digest,
    )
}

fn conservative(reason: impl Into<String>) -> SemanticKeyOutcome {
    SemanticKeyOutcome::Conservative {
        language: SharedStr::new("ts"),
        parser_version: SharedStr::new(TS_SEMANTIC_PARSER_VERSION),
        reason: reason.into(),
    }
}

fn comment_is_line_sensitive(text: &str) -> bool {
    LINE_SENSITIVE_COMMENT_DIRECTIVES
        .iter()
        .any(|marker| text.contains(marker))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpaqueKind {
    Comment,
    Literal,
    JsxText,
    Directive,
}

#[derive(Debug, Clone, Copy)]
struct OpaqueSpan {
    start: usize,
    end: usize,
    kind: OpaqueKind,
}

struct TsAstInspector<'a> {
    source: &'a str,
    conservative_reason: Option<&'static str>,
    opaque_spans: Vec<OpaqueSpan>,
    enter_events: BTreeMap<usize, Vec<u16>>,
    exit_events: BTreeMap<usize, Vec<u16>>,
    optional_punct_offsets: BTreeSet<usize>,
    generic_gt_offsets: BTreeSet<usize>,
    comment_ranges: Vec<(usize, usize)>,
}

impl<'a> TsAstInspector<'a> {
    const fn new(source: &'a str, comment_ranges: Vec<(usize, usize)>) -> Self {
        Self {
            source,
            conservative_reason: None,
            opaque_spans: Vec::new(),
            enter_events: BTreeMap::new(),
            exit_events: BTreeMap::new(),
            optional_punct_offsets: BTreeSet::new(),
            generic_gt_offsets: BTreeSet::new(),
            comment_ranges,
        }
    }

    fn mark_node(&mut self, start: u32, end: u32, tag: u16) {
        let s = start as usize;
        let e = end as usize;
        if s <= e && e <= self.source.len() {
            self.enter_events.entry(s).or_default().push(tag);
            self.exit_events.entry(e).or_default().push(tag);
        }
    }

    fn mark_point(&mut self, pos: u32, tag: u16) {
        let p = pos as usize;
        if p <= self.source.len() {
            self.enter_events.entry(p).or_default().push(tag);
        }
    }

    fn push_opaque(&mut self, start: u32, end: u32, kind: OpaqueKind) {
        let s = start as usize;
        let e = end as usize;
        if s < e
            && e <= self.source.len()
            && self.source.is_char_boundary(s)
            && self.source.is_char_boundary(e)
        {
            self.opaque_spans.push(OpaqueSpan {
                start: s,
                end: e,
                kind,
            });
        }
    }

    fn record_trailing_semi(&mut self, span_end: u32) {
        let end = span_end as usize;
        if end > 0 && self.source.as_bytes().get(end - 1) == Some(&b';') {
            self.optional_punct_offsets.insert(end - 1);
        }
    }

    fn record_trailing_member_sep(&mut self, span_end: u32) {
        let end = span_end as usize;
        if end > 0 && matches!(self.source.as_bytes().get(end - 1), Some(b';' | b',')) {
            self.optional_punct_offsets.insert(end - 1);
        }
    }

    fn record_trailing_comma_between(&mut self, after_last: u32, container_end: u32) {
        let start = after_last as usize;
        let end = (container_end as usize).saturating_sub(1);
        if start >= end || end > self.source.len() {
            return;
        }
        let bytes = self.source.as_bytes();
        let mut i = start;
        let mut found_comma: Option<usize> = None;
        while i < end {
            if let Some(&(_, ce)) = self
                .comment_ranges
                .iter()
                .find(|&&(cs, ce)| i >= cs && i < ce)
            {
                i = ce;
                continue;
            }
            if bytes[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if bytes[i] == b',' && found_comma.is_none() {
                found_comma = Some(i);
                i += 1;
                continue;
            }
            // Unexpected extra token or second comma: bail conservatively.
            return;
        }
        if let Some(pos) = found_comma {
            self.optional_punct_offsets.insert(pos);
        }
    }

    fn record_generic_close(&mut self, span_end: u32) {
        let end = span_end as usize;
        if end > 0 && self.source.as_bytes().get(end - 1) == Some(&b'>') {
            self.generic_gt_offsets.insert(end - 1);
        }
    }

    fn visit_statement(&mut self, stmt: &Statement<'_>) {
        if self.conservative_reason.is_some() {
            return;
        }
        let sp = stmt.span();
        match stmt {
            Statement::WithStatement(_) => {
                self.conservative_reason = Some("unsupported_with_statement");
            }
            Statement::EmptyStatement(_) => {
                self.mark_node(sp.start, sp.end, 100);
            }
            Statement::BlockStatement(b) => {
                self.mark_node(sp.start, sp.end, 101);
                self.visit_block_statement(b);
            }
            Statement::ExpressionStatement(e) => {
                self.mark_node(sp.start, sp.end, 102);
                self.record_trailing_semi(sp.end);
                self.visit_expression(&e.expression);
            }
            Statement::ReturnStatement(r) => {
                let tag = if r.argument.is_some() { 103 } else { 104 };
                self.mark_node(sp.start, sp.end, tag);
                self.record_trailing_semi(sp.end);
                if let Some(arg) = &r.argument {
                    self.visit_expression(arg);
                }
            }
            Statement::ThrowStatement(t) => {
                self.mark_node(sp.start, sp.end, 105);
                self.record_trailing_semi(sp.end);
                self.visit_expression(&t.argument);
            }
            Statement::BreakStatement(b) => {
                let tag = if b.label.is_some() { 106 } else { 107 };
                self.mark_node(sp.start, sp.end, tag);
                self.record_trailing_semi(sp.end);
            }
            Statement::ContinueStatement(c) => {
                let tag = if c.label.is_some() { 108 } else { 109 };
                self.mark_node(sp.start, sp.end, tag);
                self.record_trailing_semi(sp.end);
            }
            Statement::DebuggerStatement(_) => {
                self.mark_node(sp.start, sp.end, 110);
                self.record_trailing_semi(sp.end);
            }
            Statement::IfStatement(i) => {
                self.mark_node(sp.start, sp.end, 111);
                self.visit_expression(&i.test);
                self.visit_statement(&i.consequent);
                if let Some(alt) = &i.alternate {
                    self.visit_statement(alt);
                }
            }
            Statement::ForStatement(f) => {
                self.mark_node(sp.start, sp.end, 112);
                if let Some(init) = &f.init {
                    match init {
                        ForStatementInit::VariableDeclaration(v) => {
                            self.visit_variable_declaration(v, false);
                        }
                        _ => {
                            if let Some(expr) = init.as_expression() {
                                self.visit_expression(expr);
                            }
                        }
                    }
                }
                if let Some(test) = &f.test {
                    self.visit_expression(test);
                }
                if let Some(update) = &f.update {
                    self.visit_expression(update);
                }
                self.visit_statement(&f.body);
            }
            Statement::ForInStatement(f) => {
                self.mark_node(sp.start, sp.end, 113);
                self.visit_for_left(&f.left);
                self.visit_expression(&f.right);
                self.visit_statement(&f.body);
            }
            Statement::ForOfStatement(f) => {
                self.mark_node(sp.start, sp.end, if f.r#await { 114 } else { 115 });
                self.visit_for_left(&f.left);
                self.visit_expression(&f.right);
                self.visit_statement(&f.body);
            }
            Statement::WhileStatement(w) => {
                self.mark_node(sp.start, sp.end, 116);
                self.visit_expression(&w.test);
                self.visit_statement(&w.body);
            }
            Statement::DoWhileStatement(d) => {
                self.mark_node(sp.start, sp.end, 117);
                self.record_trailing_semi(sp.end);
                self.visit_statement(&d.body);
                self.visit_expression(&d.test);
            }
            Statement::SwitchStatement(s) => {
                self.mark_node(sp.start, sp.end, 118);
                self.visit_expression(&s.discriminant);
                for case in &s.cases {
                    self.visit_switch_case(case);
                }
            }
            Statement::TryStatement(t) => {
                self.mark_node(sp.start, sp.end, 119);
                self.visit_block_statement(&t.block);
                if let Some(handler) = &t.handler {
                    self.visit_catch_clause(handler);
                }
                if let Some(fin) = &t.finalizer {
                    self.visit_block_statement(fin);
                }
            }
            Statement::LabeledStatement(l) => {
                self.mark_node(sp.start, sp.end, 120);
                self.visit_statement(&l.body);
            }
            Statement::VariableDeclaration(v) => {
                self.mark_node(sp.start, sp.end, 121);
                self.visit_variable_declaration(v, true);
            }
            Statement::FunctionDeclaration(f) => {
                self.mark_node(sp.start, sp.end, 122);
                self.record_trailing_semi(sp.end);
                self.visit_function(f);
            }
            Statement::ClassDeclaration(c) => {
                self.mark_node(sp.start, sp.end, 123);
                self.visit_class(c);
            }
            Statement::TSTypeAliasDeclaration(t) => {
                self.mark_node(sp.start, sp.end, 124);
                self.record_trailing_semi(sp.end);
                if let Some(tp) = &t.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_ts_type(&t.type_annotation);
            }
            Statement::TSInterfaceDeclaration(i) => {
                self.mark_node(sp.start, sp.end, 125);
                if let Some(tp) = &i.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                for ext in &i.extends {
                    self.visit_ts_interface_heritage(ext);
                }
                for sig in &i.body.body {
                    self.visit_ts_signature(sig);
                }
            }
            Statement::TSEnumDeclaration(e) => {
                self.mark_node(sp.start, sp.end, 126);
                if let Some(last) = e.body.members.last() {
                    self.record_trailing_comma_between(last.span.end, e.body.span.end);
                }
                for member in &e.body.members {
                    if let Some(init) = &member.initializer {
                        self.visit_expression(init);
                    }
                }
            }
            Statement::TSModuleDeclaration(m) => {
                self.mark_node(sp.start, sp.end, 127);
                self.visit_ts_module_declaration(m);
            }
            Statement::TSImportEqualsDeclaration(ie) => {
                self.mark_node(sp.start, sp.end, 128);
                self.record_trailing_semi(sp.end);
                if let oxc_ast::ast::TSModuleReference::ExternalModuleReference(ext) =
                    &ie.module_reference
                {
                    self.push_opaque(ext.expression.span.start, ext.expression.span.end, OpaqueKind::Literal);
                }
            }
            Statement::ImportDeclaration(imp) => {
                self.mark_node(sp.start, sp.end, 129);
                self.record_trailing_semi(sp.end);
                self.push_opaque(imp.source.span.start, imp.source.span.end, OpaqueKind::Literal);
                if let Some(specs) = &imp.specifiers {
                    if let Some(ImportDeclarationSpecifier::ImportSpecifier(last)) = specs.last() {
                        self.record_trailing_comma_between(last.span.end, imp.source.span.start);
                    }
                }
            }
            Statement::ExportNamedDeclaration(exp) => {
                self.mark_node(sp.start, sp.end, 130);
                self.record_trailing_semi(sp.end);
                if let Some(decl) = &exp.declaration {
                    self.visit_declaration(decl);
                }
                if let Some(src) = &exp.source {
                    self.push_opaque(src.span.start, src.span.end, OpaqueKind::Literal);
                }
            }
            Statement::ExportDefaultDeclaration(exp) => {
                self.mark_node(sp.start, sp.end, 131);
                self.record_trailing_semi(sp.end);
                match &exp.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f) => self.visit_function(f),
                    ExportDefaultDeclarationKind::ClassDeclaration(c) => self.visit_class(c),
                    ExportDefaultDeclarationKind::TSInterfaceDeclaration(i) => {
                        if let Some(tp) = &i.type_parameters {
                            self.visit_ts_type_parameter_declaration(tp);
                        }
                        for ext in &i.extends {
                            self.visit_ts_interface_heritage(ext);
                        }
                        for sig in &i.body.body {
                            self.visit_ts_signature(sig);
                        }
                    }
                    other => {
                        if let Some(expr) = other.as_expression() {
                            self.visit_expression(expr);
                        }
                    }
                }
            }
            Statement::ExportAllDeclaration(exp) => {
                self.mark_node(sp.start, sp.end, 132);
                self.record_trailing_semi(sp.end);
                self.push_opaque(exp.source.span.start, exp.source.span.end, OpaqueKind::Literal);
            }
            Statement::TSExportAssignment(ea) => {
                self.mark_node(sp.start, sp.end, 133);
                self.record_trailing_semi(sp.end);
                self.visit_expression(&ea.expression);
            }
            Statement::TSNamespaceExportDeclaration(_) => {
                self.mark_node(sp.start, sp.end, 134);
                self.record_trailing_semi(sp.end);
            }
        }
    }

    fn visit_declaration(&mut self, decl: &Declaration<'_>) {
        match decl {
            Declaration::VariableDeclaration(v) => self.visit_variable_declaration(v, true),
            Declaration::FunctionDeclaration(f) => self.visit_function(f),
            Declaration::ClassDeclaration(c) => self.visit_class(c),
            Declaration::TSTypeAliasDeclaration(t) => {
                self.record_trailing_semi(t.span.end);
                if let Some(tp) = &t.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_ts_type(&t.type_annotation);
            }
            Declaration::TSInterfaceDeclaration(i) => {
                if let Some(tp) = &i.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                for ext in &i.extends {
                    self.visit_ts_interface_heritage(ext);
                }
                for sig in &i.body.body {
                    self.visit_ts_signature(sig);
                }
            }
            Declaration::TSEnumDeclaration(e) => {
                if let Some(last) = e.body.members.last() {
                    self.record_trailing_comma_between(last.span.end, e.body.span.end);
                }
                for member in &e.body.members {
                    if let Some(init) = &member.initializer {
                        self.visit_expression(init);
                    }
                }
            }
            Declaration::TSModuleDeclaration(m) => self.visit_ts_module_declaration(m),
            Declaration::TSImportEqualsDeclaration(ie) => {
                self.record_trailing_semi(ie.span.end);
                if let oxc_ast::ast::TSModuleReference::ExternalModuleReference(ext) =
                    &ie.module_reference
                {
                    self.push_opaque(ext.expression.span.start, ext.expression.span.end, OpaqueKind::Literal);
                }
            }
        }
    }

    fn visit_ts_module_declaration(&mut self, m: &TSModuleDeclaration<'_>) {
        if let Some(body) = &m.body {
            match body {
                TSModuleDeclarationBody::TSModuleDeclaration(inner) => {
                    self.visit_ts_module_declaration(inner);
                }
                TSModuleDeclarationBody::TSModuleBlock(block) => {
                    for d in &block.directives {
                        self.push_opaque(d.span.start, d.span.end, OpaqueKind::Directive);
                    }
                    for s in &block.body {
                        self.visit_statement(s);
                    }
                }
            }
        }
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'_>) {
        for stmt in &block.body {
            self.visit_statement(stmt);
        }
    }

    fn visit_switch_case(&mut self, case: &SwitchCase<'_>) {
        if let Some(test) = &case.test {
            self.visit_expression(test);
        }
        for stmt in &case.consequent {
            self.visit_statement(stmt);
        }
    }

    fn visit_catch_clause(&mut self, catch: &CatchClause<'_>) {
        if let Some(param) = &catch.param {
            self.visit_binding_pattern(&param.pattern);
        }
        self.visit_block_statement(&catch.body);
    }

    fn visit_for_left(&mut self, left: &ForStatementLeft<'_>) {
        match left {
            ForStatementLeft::VariableDeclaration(v) => self.visit_variable_declaration(v, false),
            _ => {
                if let Some(t) = left.as_assignment_target() {
                    self.visit_assignment_target(t);
                }
            }
        }
    }

    fn visit_variable_declaration(&mut self, v: &VariableDeclaration<'_>, allow_semi: bool) {
        if allow_semi {
            self.record_trailing_semi(v.span.end);
        }
        for decl in &v.declarations {
            self.visit_binding_pattern(&decl.id);
            if let Some(init) = &decl.init {
                self.visit_expression(init);
            }
        }
    }

    fn visit_function(&mut self, f: &Function<'_>) {
        if let Some(tp) = &f.type_parameters {
            self.visit_ts_type_parameter_declaration(tp);
        }
        if let Some(this_p) = &f.this_param {
            if let Some(ann) = &this_p.type_annotation {
                self.visit_ts_type(&ann.type_annotation);
            }
        }
        self.visit_formal_parameters(&f.params);
        if let Some(ret) = &f.return_type {
            self.visit_ts_type(&ret.type_annotation);
        }
        if let Some(body) = &f.body {
            self.visit_function_body(body);
        }
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'_>) {
        for d in &body.directives {
            self.push_opaque(d.span.start, d.span.end, OpaqueKind::Directive);
        }
        for stmt in &body.statements {
            self.visit_statement(stmt);
        }
    }

    fn visit_formal_parameters(&mut self, params: &FormalParameters<'_>) {
        if params.rest.is_none() {
            if let Some(last) = params.items.last() {
                self.record_trailing_comma_between(last.span.end, params.span.end);
            }
        }
        for item in &params.items {
            for dec in &item.decorators {
                self.visit_expression(&dec.expression);
            }
            self.visit_binding_pattern(&item.pattern);
        }
        if let Some(rest) = &params.rest {
            self.visit_binding_pattern(&rest.argument);
        }
    }

    fn visit_class(&mut self, c: &Class<'_>) {
        for dec in &c.decorators {
            self.visit_expression(&dec.expression);
        }
        if let Some(tp) = &c.type_parameters {
            self.visit_ts_type_parameter_declaration(tp);
        }
        if let Some(super_cls) = &c.super_class {
            self.visit_expression(super_cls);
        }
        if let Some(stp) = &c.super_type_arguments {
            self.visit_ts_type_parameter_instantiation(stp);
        }
        for imp in &c.implements {
            if let Some(tp) = &imp.type_arguments {
                self.visit_ts_type_parameter_instantiation(tp);
            }
        }
        for elem in &c.body.body {
            match elem {
                ClassElement::StaticBlock(sb) => {
                    for s in &sb.body {
                        self.visit_statement(s);
                    }
                }
                ClassElement::MethodDefinition(m) => self.visit_method_definition(m),
                ClassElement::PropertyDefinition(p) => {
                    self.record_trailing_semi(p.span.end);
                    for dec in &p.decorators {
                        self.visit_expression(&dec.expression);
                    }
                    self.visit_property_key(&p.key);
                    if let Some(ann) = &p.type_annotation {
                        self.visit_ts_type(&ann.type_annotation);
                    }
                    if let Some(val) = &p.value {
                        self.visit_expression(val);
                    }
                }
                ClassElement::AccessorProperty(p) => {
                    self.record_trailing_semi(p.span.end);
                    for dec in &p.decorators {
                        self.visit_expression(&dec.expression);
                    }
                    self.visit_property_key(&p.key);
                    if let Some(ann) = &p.type_annotation {
                        self.visit_ts_type(&ann.type_annotation);
                    }
                    if let Some(val) = &p.value {
                        self.visit_expression(val);
                    }
                }
                ClassElement::TSIndexSignature(idx) => {
                    self.record_trailing_member_sep(idx.span.end);
                    for param in &idx.parameters {
                        self.visit_ts_type(&param.type_annotation.type_annotation);
                    }
                    self.visit_ts_type(&idx.type_annotation.type_annotation);
                }
            }
        }
    }

    fn visit_method_definition(&mut self, m: &MethodDefinition<'_>) {
        self.record_trailing_semi(m.span.end);
        for dec in &m.decorators {
            self.visit_expression(&dec.expression);
        }
        self.visit_property_key(&m.key);
        self.visit_function(&m.value);
    }

    fn visit_property_key(&mut self, key: &PropertyKey<'_>) {
        match key {
            PropertyKey::StaticIdentifier(_) | PropertyKey::PrivateIdentifier(_) => {}
            _ => {
                if let Some(expr) = key.as_expression() {
                    self.visit_expression(expr);
                }
            }
        }
    }

    fn visit_binding_pattern(&mut self, pat: &BindingPattern<'_>) {
        match &pat.kind {
            BindingPatternKind::BindingIdentifier(_) => {}
            BindingPatternKind::ObjectPattern(obj) => {
                if obj.rest.is_none() {
                    if let Some(last) = obj.properties.last() {
                        self.record_trailing_comma_between(last.span.end, obj.span.end);
                    }
                }
                for prop in &obj.properties {
                    self.visit_property_key(&prop.key);
                    self.visit_binding_pattern(&prop.value);
                }
                if let Some(rest) = &obj.rest {
                    self.visit_binding_pattern(&rest.argument);
                }
            }
            BindingPatternKind::ArrayPattern(arr) => {
                if arr.rest.is_none() {
                    if let Some(Some(last)) = arr.elements.last() {
                        self.record_trailing_comma_between(last.span().end, arr.span.end);
                    }
                }
                for (idx, elem) in arr.elements.iter().enumerate() {
                    if let Some(p) = elem {
                        self.visit_binding_pattern(p);
                    } else {
                        self.mark_point(arr.span.start, 290 + (idx.min(100) as u16));
                    }
                }
                if let Some(rest) = &arr.rest {
                    self.visit_binding_pattern(&rest.argument);
                }
            }
            BindingPatternKind::AssignmentPattern(assign) => {
                self.visit_binding_pattern(&assign.left);
                self.visit_expression(&assign.right);
            }
        }
        if let Some(ann) = &pat.type_annotation {
            self.visit_ts_type(&ann.type_annotation);
        }
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'_>) {
        match target {
            AssignmentTarget::ComputedMemberExpression(m) => {
                self.visit_expression(&m.object);
                self.visit_expression(&m.expression);
            }
            AssignmentTarget::StaticMemberExpression(m) => {
                self.visit_expression(&m.object);
            }
            AssignmentTarget::PrivateFieldExpression(m) => {
                self.visit_expression(&m.object);
            }
            AssignmentTarget::TSAsExpression(e) => {
                self.visit_expression(&e.expression);
                self.visit_ts_type(&e.type_annotation);
            }
            AssignmentTarget::TSSatisfiesExpression(e) => {
                self.visit_expression(&e.expression);
                self.visit_ts_type(&e.type_annotation);
            }
            AssignmentTarget::TSNonNullExpression(e) => self.visit_expression(&e.expression),
            AssignmentTarget::TSTypeAssertion(e) => {
                self.visit_ts_type(&e.type_annotation);
                self.visit_expression(&e.expression);
            }
            AssignmentTarget::ArrayAssignmentTarget(arr) => {
                for elem in arr.elements.iter().flatten() {
                    self.visit_assignment_target_maybe_default(elem);
                }
                if let Some(rest) = &arr.rest {
                    self.visit_assignment_target(&rest.target);
                }
            }
            AssignmentTarget::ObjectAssignmentTarget(obj) => {
                for prop in &obj.properties {
                    match prop {
                        AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(p) => {
                            if let Some(init) = &p.init {
                                self.visit_expression(init);
                            }
                        }
                        AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                            self.visit_property_key(&p.name);
                            self.visit_assignment_target_maybe_default(&p.binding);
                        }
                    }
                }
                if let Some(rest) = &obj.rest {
                    self.visit_assignment_target(&rest.target);
                }
            }
            AssignmentTarget::AssignmentTargetIdentifier(_) => {}
        }
    }

    fn visit_assignment_target_maybe_default(&mut self, t: &AssignmentTargetMaybeDefault<'_>) {
        match t {
            AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                self.visit_assignment_target(&d.binding);
                self.visit_expression(&d.init);
            }
            other => {
                if let Some(at) = other.as_assignment_target() {
                    self.visit_assignment_target(at);
                }
            }
        }
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'_>) {
        if let Expression::Identifier(id) = &call.callee {
            if id.name.as_str() == "eval" {
                self.conservative_reason = Some("dynamic_eval");
                return;
            }
        }
        self.mark_node(call.span.start, call.span.end, if call.optional { 201 } else { 200 });
        if let Some(last) = call.arguments.last() {
            self.record_trailing_comma_between(last.span().end, call.span.end);
        }
        self.visit_expression(&call.callee);
        if let Some(tp) = &call.type_arguments {
            self.visit_ts_type_parameter_instantiation(tp);
        }
        for arg in &call.arguments {
            self.visit_argument(arg);
        }
    }

    fn visit_argument(&mut self, arg: &Argument<'_>) {
        match arg {
            Argument::SpreadElement(s) => self.visit_expression(&s.argument),
            _ => {
                if let Some(expr) = arg.as_expression() {
                    self.visit_expression(expr);
                }
            }
        }
    }

    fn visit_expression(&mut self, expr: &Expression<'_>) {
        if self.conservative_reason.is_some() {
            return;
        }
        let sp = expr.span();
        match expr {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::RegExpLiteral(_) => {
                self.push_opaque(sp.start, sp.end, OpaqueKind::Literal);
            }
            Expression::TemplateLiteral(tpl) => {
                self.mark_node(sp.start, sp.end, 202);
                for q in &tpl.quasis {
                    self.push_opaque(q.span.start, q.span.end, OpaqueKind::Literal);
                }
                for e in &tpl.expressions {
                    self.visit_expression(e);
                }
            }
            Expression::TaggedTemplateExpression(tt) => {
                self.mark_node(sp.start, sp.end, 203);
                self.visit_expression(&tt.tag);
                if let Some(tp) = &tt.type_arguments {
                    self.visit_ts_type_parameter_instantiation(tp);
                }
                for q in &tt.quasi.quasis {
                    self.push_opaque(q.span.start, q.span.end, OpaqueKind::Literal);
                }
                for e in &tt.quasi.expressions {
                    self.visit_expression(e);
                }
            }
            Expression::CallExpression(call) => self.visit_call_expression(call),
            Expression::NewExpression(ne) => {
                if let Expression::Identifier(id) = &ne.callee {
                    if id.name.as_str() == "Function" {
                        self.conservative_reason = Some("dynamic_function_ctor");
                        return;
                    }
                }
                self.mark_node(sp.start, sp.end, 204);
                if let Some(last) = ne.arguments.last() {
                    self.record_trailing_comma_between(last.span().end, ne.span.end);
                }
                self.visit_expression(&ne.callee);
                if let Some(tp) = &ne.type_arguments {
                    self.visit_ts_type_parameter_instantiation(tp);
                }
                for arg in &ne.arguments {
                    self.visit_argument(arg);
                }
            }
            Expression::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                if matches!(prop, "captureStackTrace" | "prepareStackTrace") {
                    if let Expression::Identifier(obj) = &m.object {
                        if obj.name.as_str() == "Error" {
                            self.conservative_reason = Some("location_sensitive_error_stack_api");
                            return;
                        }
                    }
                }
                if prop == "stack" {
                    let is_error_ctor = match &m.object {
                        Expression::NewExpression(ne) => {
                            matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str().ends_with("Error"))
                        }
                        Expression::CallExpression(c) => {
                            matches!(&c.callee, Expression::Identifier(id) if id.name.as_str().ends_with("Error"))
                        }
                        _ => false,
                    };
                    if is_error_ctor {
                        self.conservative_reason = Some("location_sensitive_error_stack");
                        return;
                    }
                }
                if prop == "toString" {
                    if let Expression::StaticMemberExpression(inner) = &m.object {
                        if inner.property.name.as_str() == "prototype" {
                            if let Expression::Identifier(id) = &inner.object {
                                if id.name.as_str() == "Function" {
                                    self.conservative_reason = Some("source_sensitive_fn_tostring");
                                    return;
                                }
                            }
                        }
                    }
                }
                self.mark_node(sp.start, sp.end, if m.optional { 206 } else { 205 });
                self.visit_expression(&m.object);
            }
            Expression::ComputedMemberExpression(m) => {
                self.mark_node(sp.start, sp.end, if m.optional { 208 } else { 207 });
                self.visit_expression(&m.object);
                self.visit_expression(&m.expression);
            }
            Expression::PrivateFieldExpression(m) => {
                self.mark_node(sp.start, sp.end, 209);
                self.visit_expression(&m.object);
            }
            Expression::ChainExpression(ch) => {
                self.mark_node(sp.start, sp.end, 210);
                match &ch.expression {
                    ChainElement::CallExpression(c) => self.visit_call_expression(c),
                    ChainElement::TSNonNullExpression(nn) => self.visit_expression(&nn.expression),
                    ChainElement::ComputedMemberExpression(m) => {
                        self.visit_expression(&m.object);
                        self.visit_expression(&m.expression);
                    }
                    ChainElement::StaticMemberExpression(m) => self.visit_expression(&m.object),
                    ChainElement::PrivateFieldExpression(m) => self.visit_expression(&m.object),
                }
            }
            Expression::UpdateExpression(u) => {
                let tag = match (u.prefix, u.operator) {
                    (true, oxc_ast::ast::UpdateOperator::Increment) => 211,
                    (false, oxc_ast::ast::UpdateOperator::Increment) => 212,
                    (true, oxc_ast::ast::UpdateOperator::Decrement) => 213,
                    (false, oxc_ast::ast::UpdateOperator::Decrement) => 214,
                };
                self.mark_node(sp.start, sp.end, tag);
                match &u.argument {
                    oxc_ast::ast::SimpleAssignmentTarget::ComputedMemberExpression(m) => {
                        self.visit_expression(&m.object);
                        self.visit_expression(&m.expression);
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::StaticMemberExpression(m) => {
                        self.visit_expression(&m.object);
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::PrivateFieldExpression(m) => {
                        self.visit_expression(&m.object);
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::TSAsExpression(e) => {
                        self.visit_expression(&e.expression);
                        self.visit_ts_type(&e.type_annotation);
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::TSSatisfiesExpression(e) => {
                        self.visit_expression(&e.expression);
                        self.visit_ts_type(&e.type_annotation);
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::TSNonNullExpression(e) => {
                        self.visit_expression(&e.expression);
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::TSTypeAssertion(e) => {
                        self.visit_ts_type(&e.type_annotation);
                        self.visit_expression(&e.expression);
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(_) => {}
                }
            }
            Expression::UnaryExpression(u) => {
                self.mark_node(sp.start, sp.end, 215);
                self.visit_expression(&u.argument);
            }
            Expression::BinaryExpression(b) => {
                self.mark_node(sp.start, sp.end, 216);
                self.visit_expression(&b.left);
                self.visit_expression(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.mark_node(sp.start, sp.end, 217);
                self.visit_expression(&l.left);
                self.visit_expression(&l.right);
            }
            Expression::AssignmentExpression(a) => {
                self.mark_node(sp.start, sp.end, 218);
                self.visit_assignment_target(&a.left);
                self.visit_expression(&a.right);
            }
            Expression::ConditionalExpression(c) => {
                self.mark_node(sp.start, sp.end, 219);
                self.visit_expression(&c.test);
                self.visit_expression(&c.consequent);
                self.visit_expression(&c.alternate);
            }
            Expression::SequenceExpression(s) => {
                self.mark_node(sp.start, sp.end, 220);
                for e in &s.expressions {
                    self.visit_expression(e);
                }
            }
            Expression::YieldExpression(y) => {
                let tag = match (y.argument.is_some(), y.delegate) {
                    (true, true) => 221,
                    (true, false) => 222,
                    (false, true) => 223,
                    (false, false) => 224,
                };
                self.mark_node(sp.start, sp.end, tag);
                if let Some(arg) = &y.argument {
                    self.visit_expression(arg);
                }
            }
            Expression::AwaitExpression(a) => {
                self.mark_node(sp.start, sp.end, 225);
                self.visit_expression(&a.argument);
            }
            Expression::ArrowFunctionExpression(a) => {
                self.mark_node(sp.start, sp.end, if a.expression { 226 } else { 227 });
                if let Some(tp) = &a.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_formal_parameters(&a.params);
                if let Some(ret) = &a.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
                self.visit_function_body(&a.body);
            }
            Expression::FunctionExpression(f) => {
                self.mark_node(sp.start, sp.end, 228);
                self.visit_function(f);
            }
            Expression::ClassExpression(c) => {
                self.mark_node(sp.start, sp.end, 229);
                self.visit_class(c);
            }
            Expression::ArrayExpression(arr) => {
                self.mark_node(sp.start, sp.end, 230);
                if let Some(last) = arr.elements.last() {
                    if !matches!(last, ArrayExpressionElement::Elision(_)) {
                        self.record_trailing_comma_between(last.span().end, arr.span.end);
                    }
                }
                for elem in &arr.elements {
                    match elem {
                        ArrayExpressionElement::Elision(el) => {
                            self.mark_node(el.span.start, el.span.end, 231);
                        }
                        ArrayExpressionElement::SpreadElement(s) => {
                            self.visit_expression(&s.argument);
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.visit_expression(e);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                self.mark_node(sp.start, sp.end, 232);
                if let Some(last) = obj.properties.last() {
                    self.record_trailing_comma_between(last.span().end, obj.span.end);
                }
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            self.visit_property_key(&p.key);
                            self.visit_expression(&p.value);
                        }
                        ObjectPropertyKind::SpreadProperty(s) => {
                            self.visit_expression(&s.argument);
                        }
                    }
                }
            }
            Expression::ParenthesizedExpression(p) => {
                self.visit_expression(&p.expression);
            }
            Expression::ImportExpression(imp) => {
                self.visit_expression(&imp.source);
                if let Some(opts) = &imp.options {
                    self.visit_expression(opts);
                }
            }
            Expression::TSAsExpression(e) => {
                self.visit_expression(&e.expression);
                self.visit_ts_type(&e.type_annotation);
            }
            Expression::TSSatisfiesExpression(e) => {
                self.visit_expression(&e.expression);
                self.visit_ts_type(&e.type_annotation);
            }
            Expression::TSTypeAssertion(e) => {
                self.visit_ts_type(&e.type_annotation);
                self.visit_expression(&e.expression);
            }
            Expression::TSNonNullExpression(e) => self.visit_expression(&e.expression),
            Expression::TSInstantiationExpression(e) => {
                self.visit_expression(&e.expression);
                self.visit_ts_type_parameter_instantiation(&e.type_arguments);
            }
            Expression::JSXElement(el) => self.visit_jsx_element(el),
            Expression::JSXFragment(fr) => self.visit_jsx_fragment(fr),
            Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::Identifier(_)
            | Expression::Super(_)
            | Expression::ThisExpression(_)
            | Expression::MetaProperty(_)
            | Expression::PrivateInExpression(_)
            | Expression::V8IntrinsicExpression(_) => {}
        }
    }

    fn visit_jsx_element(&mut self, el: &JSXElement<'_>) {
        self.mark_node(el.span.start, el.span.end, 240);
        if let Some(tp) = &el.opening_element.type_arguments {
            self.visit_ts_type_parameter_instantiation(tp);
        }
        for attr in &el.opening_element.attributes {
            match attr {
                JSXAttributeItem::Attribute(a) => {
                    if let Some(val) = &a.value {
                        match val {
                            JSXAttributeValue::StringLiteral(s) => {
                                self.push_opaque(s.span.start, s.span.end, OpaqueKind::Literal);
                            }
                            JSXAttributeValue::ExpressionContainer(ec) => {
                                if let Some(expr) = ec.expression.as_expression() {
                                    self.visit_expression(expr);
                                }
                            }
                            JSXAttributeValue::Element(e) => self.visit_jsx_element(e),
                            JSXAttributeValue::Fragment(f) => self.visit_jsx_fragment(f),
                        }
                    }
                }
                JSXAttributeItem::SpreadAttribute(s) => self.visit_expression(&s.argument),
            }
        }
        for child in &el.children {
            self.visit_jsx_child(child);
        }
    }

    fn visit_jsx_fragment(&mut self, fr: &JSXFragment<'_>) {
        self.mark_node(fr.span.start, fr.span.end, 241);
        for child in &fr.children {
            self.visit_jsx_child(child);
        }
    }

    fn visit_jsx_child(&mut self, child: &JSXChild<'_>) {
        match child {
            JSXChild::Text(t) => {
                // Preserve JSXText whitespace and content verbatim!
                self.push_opaque(t.span.start, t.span.end, OpaqueKind::JsxText);
            }
            JSXChild::Element(e) => self.visit_jsx_element(e),
            JSXChild::Fragment(f) => self.visit_jsx_fragment(f),
            JSXChild::ExpressionContainer(ec) => {
                if let Some(expr) = ec.expression.as_expression() {
                    self.visit_expression(expr);
                }
            }
            JSXChild::Spread(s) => self.visit_expression(&s.expression),
        }
    }

    fn visit_ts_interface_heritage(&mut self, h: &TSInterfaceHeritage<'_>) {
        self.visit_expression(&h.expression);
        if let Some(tp) = &h.type_arguments {
            self.visit_ts_type_parameter_instantiation(tp);
        }
    }

    fn visit_ts_type_parameter_declaration(&mut self, tp: &TSTypeParameterDeclaration<'_>) {
        self.record_generic_close(tp.span.end);
        if let Some(last) = tp.params.last() {
            self.record_trailing_comma_between(last.span.end, tp.span.end);
        }
        for param in &tp.params {
            if let Some(c) = &param.constraint {
                self.visit_ts_type(c);
            }
            if let Some(d) = &param.default {
                self.visit_ts_type(d);
            }
        }
    }

    fn visit_ts_type_parameter_instantiation(&mut self, tp: &TSTypeParameterInstantiation<'_>) {
        self.record_generic_close(tp.span.end);
        if let Some(last) = tp.params.last() {
            self.record_trailing_comma_between(last.span().end, tp.span.end);
        }
        for param in &tp.params {
            self.visit_ts_type(param);
        }
    }

    fn visit_ts_signature(&mut self, sig: &TSSignature<'_>) {
        let sp = sig.span();
        self.record_trailing_member_sep(sp.end);
        match sig {
            TSSignature::TSIndexSignature(idx) => {
                self.mark_node(sp.start, sp.end, 300);
                for p in &idx.parameters {
                    self.visit_ts_type(&p.type_annotation.type_annotation);
                }
                self.visit_ts_type(&idx.type_annotation.type_annotation);
            }
            TSSignature::TSPropertySignature(p) => {
                self.mark_node(sp.start, sp.end, 301);
                self.visit_property_key(&p.key);
                if let Some(ann) = &p.type_annotation {
                    self.visit_ts_type(&ann.type_annotation);
                }
            }
            TSSignature::TSCallSignatureDeclaration(c) => {
                self.mark_node(sp.start, sp.end, 302);
                if let Some(tp) = &c.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_formal_parameters(&c.params);
                if let Some(ret) = &c.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
            }
            TSSignature::TSConstructSignatureDeclaration(c) => {
                self.mark_node(sp.start, sp.end, 303);
                if let Some(tp) = &c.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_formal_parameters(&c.params);
                if let Some(ret) = &c.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
            }
            TSSignature::TSMethodSignature(m) => {
                self.mark_node(sp.start, sp.end, 304);
                self.visit_property_key(&m.key);
                if let Some(tp) = &m.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_formal_parameters(&m.params);
                if let Some(ret) = &m.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
            }
        }
    }

    fn visit_ts_type(&mut self, ty: &TSType<'_>) {
        if self.conservative_reason.is_some() {
            return;
        }
        match ty {
            TSType::TSLiteralType(lit) => match &lit.literal {
                oxc_ast::ast::TSLiteral::StringLiteral(s) => {
                    self.push_opaque(s.span.start, s.span.end, OpaqueKind::Literal);
                }
                oxc_ast::ast::TSLiteral::NumericLiteral(n) => {
                    self.push_opaque(n.span.start, n.span.end, OpaqueKind::Literal);
                }
                oxc_ast::ast::TSLiteral::BigIntLiteral(b) => {
                    self.push_opaque(b.span.start, b.span.end, OpaqueKind::Literal);
                }
                oxc_ast::ast::TSLiteral::TemplateLiteral(tpl) => {
                    for q in &tpl.quasis {
                        self.push_opaque(q.span.start, q.span.end, OpaqueKind::Literal);
                    }
                    for e in &tpl.expressions {
                        self.visit_expression(e);
                    }
                }
                oxc_ast::ast::TSLiteral::UnaryExpression(u) => {
                    self.visit_expression(&u.argument);
                }
                oxc_ast::ast::TSLiteral::BooleanLiteral(_) => {}
            },
            TSType::TSTemplateLiteralType(tpl) => {
                for q in &tpl.quasis {
                    self.push_opaque(q.span.start, q.span.end, OpaqueKind::Literal);
                }
                for t in &tpl.types {
                    self.visit_ts_type(t);
                }
            }
            TSType::TSTypeReference(r) => {
                if let Some(tp) = &r.type_arguments {
                    self.visit_ts_type_parameter_instantiation(tp);
                }
            }
            TSType::TSArrayType(a) => self.visit_ts_type(&a.element_type),
            TSType::TSTupleType(t) => {
                if let Some(last) = t.element_types.last() {
                    self.record_trailing_comma_between(last.span().end, t.span.end);
                }
                for elem in &t.element_types {
                    match elem {
                        oxc_ast::ast::TSTupleElement::TSOptionalType(o) => {
                            self.visit_ts_type(&o.type_annotation);
                        }
                        oxc_ast::ast::TSTupleElement::TSRestType(r) => {
                            self.visit_ts_type(&r.type_annotation);
                        }
                        oxc_ast::ast::TSTupleElement::TSNamedTupleMember(n) => {
                            if let Some(inner) = n.element_type.as_ts_type() {
                                self.visit_ts_type(inner);
                            }
                        }
                        other => {
                            if let Some(inner) = other.as_ts_type() {
                                self.visit_ts_type(inner);
                            }
                        }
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
            TSType::TSFunctionType(f) => {
                if let Some(tp) = &f.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_formal_parameters(&f.params);
                self.visit_ts_type(&f.return_type.type_annotation);
            }
            TSType::TSConstructorType(c) => {
                if let Some(tp) = &c.type_parameters {
                    self.visit_ts_type_parameter_declaration(tp);
                }
                self.visit_formal_parameters(&c.params);
                self.visit_ts_type(&c.return_type.type_annotation);
            }
            TSType::TSTypeLiteral(lit) => {
                for sig in &lit.members {
                    self.visit_ts_signature(sig);
                }
            }
            TSType::TSParenthesizedType(p) => self.visit_ts_type(&p.type_annotation),
            TSType::TSIndexedAccessType(ia) => {
                self.visit_ts_type(&ia.object_type);
                self.visit_ts_type(&ia.index_type);
            }
            TSType::TSConditionalType(c) => {
                self.visit_ts_type(&c.check_type);
                self.visit_ts_type(&c.extends_type);
                self.visit_ts_type(&c.true_type);
                self.visit_ts_type(&c.false_type);
            }
            TSType::TSMappedType(m) => {
                if let Some(c) = &m.type_parameter.constraint {
                    self.visit_ts_type(c);
                }
                if let Some(n) = &m.name_type {
                    self.visit_ts_type(n);
                }
                if let Some(t) = &m.type_annotation {
                    self.visit_ts_type(t);
                }
            }
            TSType::TSTypeOperatorType(op) => self.visit_ts_type(&op.type_annotation),
            TSType::TSTypePredicate(p) => {
                if let Some(ann) = &p.type_annotation {
                    self.visit_ts_type(&ann.type_annotation);
                }
            }
            TSType::TSInferType(inf) => {
                if let Some(c) = &inf.type_parameter.constraint {
                    self.visit_ts_type(c);
                }
            }
            TSType::TSImportType(imp) => {
                self.push_opaque(imp.argument.span().start, imp.argument.span().end, OpaqueKind::Literal);
                if let Some(tp) = &imp.type_arguments {
                    self.visit_ts_type_parameter_instantiation(tp);
                }
            }
            TSType::TSTypeQuery(q) => {
                if let Some(tp) = &q.type_arguments {
                    self.visit_ts_type_parameter_instantiation(tp);
                }
            }
            _ => {}
        }
    }
}

fn push_tagged(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_bound_span(out: &mut Vec<u8>, span: &SymbolSpanRef, raw_ident: &str) {
    out.push(0x20);
    match &span.target {
        SymbolRefTarget::SelfDecl => out.push(0),
        SymbolRefTarget::Node { node_id } => {
            out.push(1);
            out.extend_from_slice(&(node_id.len() as u64).to_be_bytes());
            out.extend_from_slice(node_id.as_bytes());
        }
    }
    let kind_code = match span.kind {
        SymbolSpanKind::Declaration => 0u8,
        SymbolSpanKind::Reference => 1u8,
        SymbolSpanKind::TypeReference => 2u8,
        SymbolSpanKind::ShorthandProperty => 3u8,
        SymbolSpanKind::MarkupExpression => 4u8,
    };
    let mode_code = match span.binding_mode {
        SpanBindingMode::Direct => 0u8,
        SpanBindingMode::ShorthandExpand => 1u8,
        SpanBindingMode::QualifiedSegment => 2u8,
    };
    out.push(kind_code);
    out.push(mode_code);
    if span.binding_mode == SpanBindingMode::ShorthandExpand {
        push_tagged(out, 0x21, raw_ident.as_bytes());
    }
}

fn is_ts_ident_start(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphabetic()
}

fn is_ts_ident_continue(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphanumeric()
}

fn encode_ts_leading_trivia(out: &mut Vec<u8>, trivia: &str) -> Result<(), &'static str> {
    let bytes = trivia.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let text = trivia[start..i].trim_end_matches('\r');
            if comment_is_line_sensitive(text) {
                return Err("location_sensitive_tooling_directive_trivia");
            }
            push_tagged(out, 0x01, text.as_bytes());
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= len {
                return Err("unclosed_trivia_block_comment");
            }
            let end = i + 2;
            let text = &trivia[start..end];
            if comment_is_line_sensitive(text) {
                return Err("location_sensitive_tooling_directive_trivia");
            }
            push_tagged(out, 0x02, text.as_bytes());
            i = end;
            continue;
        }
        return Err("unexpected_ts_leading_trivia");
    }
    Ok(())
}

fn match_ts_punct(bytes: &[u8], i: usize, generic_gt_offsets: &BTreeSet<usize>) -> usize {
    let rem = &bytes[i..];
    if rem.starts_with(b">>>=") {
        if generic_gt_offsets.contains(&i) {
            return 1;
        }
        return 4;
    }
    for op in [
        b"===".as_slice(),
        b"!==",
        b">>>",
        b"<<=",
        b">>=",
        b"**=",
        b"&&=",
        b"||=",
        b"??=",
        b"...",
    ] {
        if rem.starts_with(op) {
            if matches!(op, b">>>" | b">>=") && generic_gt_offsets.contains(&i) {
                return 1;
            }
            return op.len();
        }
    }
    for op in [
        b"==".as_slice(),
        b"!=",
        b"<=",
        b">=",
        b"<<",
        b">>",
        b"**",
        b"++",
        b"--",
        b"&&",
        b"||",
        b"??",
        b"=>",
        b"+=",
        b"-=",
        b"*=",
        b"/=",
        b"%=",
        b"&=",
        b"|=",
        b"^=",
    ] {
        if rem.starts_with(op) {
            if op == b">>" && generic_gt_offsets.contains(&i) {
                return 1;
            }
            return op.len();
        }
    }
    if rem.starts_with(b"?.") && !rem.get(2).is_some_and(u8::is_ascii_digit) {
        return 2;
    }
    1
}

fn dedup_opaque_spans(mut spans: Vec<OpaqueSpan>) -> Vec<OpaqueSpan> {
    spans.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let mut out: Vec<OpaqueSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = out.last() {
            if span.start < last.end {
                // Keep outer opaque span (e.g. directive containing string literal).
                continue;
            }
        }
        out.push(span);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn canonicalize_ts_slice(
    out: &mut Vec<u8>,
    src: &str,
    limit: usize,
    opaque_spans: &[OpaqueSpan],
    enter_events: &BTreeMap<usize, Vec<u16>>,
    exit_events: &BTreeMap<usize, Vec<u16>>,
    optional_punct_offsets: &BTreeSet<usize>,
    generic_gt_offsets: &BTreeSet<usize>,
    span_map: &BTreeMap<(usize, usize), &SymbolSpanRef>,
    span_indexed: bool,
) -> Result<(), &'static str> {
    let bytes = src.as_bytes();
    let len = limit.min(bytes.len());
    let mut i = 0usize;
    let mut opaque_idx = 0usize;

    let mut enter_iter = enter_events.range(..=len).peekable();
    let mut exit_iter = exit_events.range(..=len).peekable();

    let emit_events_up_to = |pos: usize,
                             out: &mut Vec<u8>,
                             enter_iter: &mut std::iter::Peekable<
                                 std::collections::btree_map::Range<'_, usize, Vec<u16>>,
                             >,
                             exit_iter: &mut std::iter::Peekable<
                                 std::collections::btree_map::Range<'_, usize, Vec<u16>>,
                             >| {
        loop {
            let next_exit = exit_iter.peek().map(|(&k, _)| k);
            let next_enter = enter_iter.peek().map(|(&k, _)| k);
            match (next_exit, next_enter) {
                (Some(ex), Some(en)) if ex <= pos && ex <= en => {
                    let (_, tags) = exit_iter.next().unwrap();
                    for &t in tags.iter().rev() {
                        out.push(0x41);
                        out.extend_from_slice(&t.to_be_bytes());
                    }
                }
                (_, Some(en)) if en <= pos => {
                    let (_, tags) = enter_iter.next().unwrap();
                    for &t in tags {
                        out.push(0x40);
                        out.extend_from_slice(&t.to_be_bytes());
                    }
                }
                (Some(ex), _) if ex <= pos => {
                    let (_, tags) = exit_iter.next().unwrap();
                    for &t in tags.iter().rev() {
                        out.push(0x41);
                        out.extend_from_slice(&t.to_be_bytes());
                    }
                }
                _ => break,
            }
        }
    };

    while i < len {
        while opaque_idx < opaque_spans.len() && opaque_spans[opaque_idx].end <= i {
            opaque_idx += 1;
        }
        if let Some(op) = opaque_spans.get(opaque_idx) {
            if i == op.start && op.end <= len {
                emit_events_up_to(i, out, &mut enter_iter, &mut exit_iter);
                let tag = match op.kind {
                    OpaqueKind::Comment => 0x01,
                    OpaqueKind::Literal => 0x10,
                    OpaqueKind::JsxText => 0x14,
                    OpaqueKind::Directive => 0x15,
                };
                let slice = &src[op.start..op.end];
                let payload = if op.kind == OpaqueKind::Comment && slice.starts_with("//") {
                    slice.trim_end_matches('\r').as_bytes()
                } else {
                    slice.as_bytes()
                };
                push_tagged(out, tag, payload);
                i = op.end;
                continue;
            }
        }

        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        emit_events_up_to(i, out, &mut enter_iter, &mut exit_iter);

        // Skip proven-cosmetic optional trailing comma or redundant terminating semicolon.
        if matches!(b, b',' | b';') && optional_punct_offsets.contains(&i) {
            i += 1;
            continue;
        }

        // Identifier / keyword
        if let Some(ch) = src[i..len].chars().next() {
            if is_ts_ident_start(ch) {
                let start = i;
                i += ch.len_utf8();
                while i < len {
                    if let Some(c) = src[i..len].chars().next() {
                        if is_ts_ident_continue(c) {
                            i += c.len_utf8();
                            continue;
                        }
                    }
                    break;
                }
                if span_indexed {
                    if let Some(span) = span_map.get(&(start, i)) {
                        push_bound_span(out, span, &src[start..i]);
                        continue;
                    }
                }
                push_tagged(out, 0x12, &bytes[start..i]);
                continue;
            }
        }

        // Fallback for numeric literal not covered by an opaque span (e.g. inside unhandled node)
        if b.is_ascii_digit() {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            push_tagged(out, 0x10, &bytes[start..i]);
            continue;
        }

        // Punctuator / delimiter
        let plen = match_ts_punct(&bytes[..len], i, generic_gt_offsets);
        if i + plen > len {
            return Err("ts_lex_boundary_error");
        }
        push_tagged(out, 0x13, &bytes[i..i + plen]);
        i += plen;
    }

    emit_events_up_to(len, out, &mut enter_iter, &mut exit_iter);
    Ok(())
}

/// Derive a versioned TypeScript/TSX/JS semantic comparison key (`ts-oxc-v1`) using `oxc_parser`.
pub(crate) fn derive_ts_semantic_key(
    kind: &NodeKind,
    file_path: Option<&str>,
    body: &str,
    leading_trivia: Option<&str>,
    symbol_spans: &[SymbolSpanRef],
    span_indexed: bool,
    source_digest: &str,
) -> SemanticKeyOutcome {
    if matches!(kind, NodeKind::Asset | NodeKind::Secret)
        || kind.is_polyglot_resource()
        || kind.is_resource_semantic()
    {
        return conservative("non_code_ts_node");
    }
    if body.trim().is_empty() {
        return conservative("empty_body");
    }

    let allocator = Allocator::default();
    let explicit_st = file_path.and_then(|fp| SourceType::from_path(fp).ok());
    let primary_st = explicit_st.unwrap_or_else(SourceType::tsx);
    let mut ret = Parser::new(&allocator, body, primary_st).parse();
    if (ret.panicked || !ret.errors.is_empty()) && explicit_st.is_none() {
        // Direct edits without a file path may use TS generic arrows (`<T>(x: T) => x`)
        // that are valid in `.ts` mode but ambiguous in `.tsx` mode.
        let ts_ret = Parser::new(&allocator, body, SourceType::ts()).parse();
        if !ts_ret.panicked && ts_ret.errors.is_empty() {
            ret = ts_ret;
        }
    }
    if ret.panicked || !ret.errors.is_empty() {
        return conservative("oxc_parse_error");
    }
    if ret.program.body.is_empty() && ret.program.directives.is_empty() {
        return conservative("empty_program");
    }

    let mut comment_ranges: Vec<(usize, usize)> = Vec::with_capacity(ret.program.comments.len());
    let mut comment_opaques: Vec<OpaqueSpan> = Vec::with_capacity(ret.program.comments.len());
    for c in &ret.program.comments {
        let s = c.span.start as usize;
        let e = c.span.end as usize;
        if s >= e || e > body.len() || !body.is_char_boundary(s) || !body.is_char_boundary(e) {
            return conservative("invalid_comment_span");
        }
        let text = &body[s..e];
        if comment_is_line_sensitive(text) {
            return conservative("location_sensitive_tooling_directive");
        }
        comment_ranges.push((s, e));
        comment_opaques.push(OpaqueSpan {
            start: s,
            end: e,
            kind: OpaqueKind::Comment,
        });
    }

    let mut inspector = TsAstInspector::new(body, comment_ranges);
    inspector.opaque_spans.extend(comment_opaques);
    for d in &ret.program.directives {
        inspector.push_opaque(d.span.start, d.span.end, OpaqueKind::Directive);
    }
    for stmt in &ret.program.body {
        inspector.visit_statement(stmt);
    }
    if let Some(reason) = inspector.conservative_reason {
        return conservative(reason);
    }

    let opaque_spans = dedup_opaque_spans(inspector.opaque_spans);
    let mut span_map: BTreeMap<(usize, usize), &SymbolSpanRef> = BTreeMap::new();
    for s in symbol_spans {
        if s.start < s.end && s.end <= body.len() {
            span_map.insert((s.start, s.end), s);
        }
    }

    let mut full_buf = Vec::with_capacity(body.len() + 64);
    full_buf.extend_from_slice(b"ket-semantic-key-v1:ts:");
    full_buf.extend_from_slice(TS_SEMANTIC_PARSER_VERSION.as_bytes());
    full_buf.push(0);
    full_buf.push(kind.rank());

    if let Some(trivia) = leading_trivia {
        if let Err(reason) = encode_ts_leading_trivia(&mut full_buf, trivia) {
            return conservative(reason);
        }
    }
    full_buf.push(0xfe);

    if let Err(reason) = canonicalize_ts_slice(
        &mut full_buf,
        body,
        body.len(),
        &opaque_spans,
        &inspector.enter_events,
        &inspector.exit_events,
        &inspector.optional_punct_offsets,
        &inspector.generic_gt_offsets,
        &span_map,
        span_indexed,
    ) {
        return conservative(reason);
    }

    let semantic_digest = ket_lang::sha512_hex(&full_buf);

    let sig_end = ts_signature_byte_end(kind, body).min(body.len());
    let signature_digest = if sig_end > 0
        && body.is_char_boundary(sig_end)
        && !opaque_spans.iter().any(|op| op.start < sig_end && sig_end < op.end)
    {
        let mut sig_buf = Vec::with_capacity(sig_end + 48);
        sig_buf.extend_from_slice(b"ket-semantic-sig-v1:ts:");
        sig_buf.extend_from_slice(TS_SEMANTIC_PARSER_VERSION.as_bytes());
        sig_buf.push(0);
        sig_buf.push(kind.rank());
        canonicalize_ts_slice(
            &mut sig_buf,
            body,
            sig_end,
            &opaque_spans,
            &inspector.enter_events,
            &inspector.exit_events,
            &inspector.optional_punct_offsets,
            &inspector.generic_gt_offsets,
            &span_map,
            span_indexed,
        )
        .ok()
        .map(|()| ket_lang::sha512_hex(&sig_buf))
    } else {
        None
    };

    SemanticKeyOutcome::Normalized {
        key: SemanticComparisonKey {
            language: SharedStr::new("ts"),
            parser_version: SharedStr::new(TS_SEMANTIC_PARSER_VERSION),
            semantic_digest,
            signature_digest,
            source_digest: source_digest.to_owned(),
        },
    }
}
