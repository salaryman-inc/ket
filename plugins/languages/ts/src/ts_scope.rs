//! Scope-aware TypeScript/TSX AST binder and lexical-capture-safe span-indexed projector.

use ket_lang::registry::BoundSymbol;
use ket_core::{
    render_span_indexed, resolve_template, Edge, EdgeKind, ModuleName, NodeId, NodeKind,
    SemanticGraph, SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentTarget, BindingPattern, BindingPatternKind,
    BlockStatement, Class, ClassElement, Declaration, ExportDefaultDeclarationKind, Expression,
    ForStatementInit, FormalParameters, Function, FunctionBody, JSXAttributeItem,
    JSXAttributeValue, JSXChild, JSXElementName, ModuleExportName, ObjectPropertyKind,
    PropertyKey, Statement, TSInterfaceHeritage, TSModuleDeclaration, TSModuleDeclarationBody,
    TSModuleDeclarationName, TSSignature, TSType, TSTypeName, VariableDeclaration,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use std::collections::{BTreeMap, BTreeSet};

const TS_NET_DIRECT_SINKS: &[&str] = &[
    "fetch",
    "WebSocket",
    "XMLHttpRequest",
    "EventSource",
    "axios",
    "got",
    "ky",
    "superagent",
    "undici",
];

const TS_NET_MODULE_SINKS: &[&str] = &[
    "http",
    "https",
    "net",
    "tls",
    "dgram",
    "dns",
    "axios",
    "got",
    "ky",
    "superagent",
    "undici",
];

const TS_DB_CLIENT_SINKS: &[&str] = &[
    "prisma",
    "drizzle",
    "knex",
    "sequelize",
    "mongoose",
    "typeorm",
    "sqlite",
    "sqlite3",
    "betterSqlite3",
    "pg",
    "mysql",
    "mysql2",
    "mongodb",
    "redis",
    "ioredis",
    "supabase",
    "kysely",
];

const TS_DB_GENERIC_RECEIVERS: &[&str] = &["db", "pool", "client", "conn", "connection"];

const TS_DB_METHODS: &[&str] = &[
    "query",
    "execute",
    "exec",
    "prepare",
    "select",
    "insert",
    "update",
    "delete",
    "transaction",
    "findMany",
    "findUnique",
    "findFirst",
    "create",
    "upsert",
    "all",
    "get",
    "run",
];

fn extract_member_chain<'a>(expr: &'a Expression<'a>, out: &mut Vec<&'a str>) -> bool {
    match expr {
        Expression::Identifier(id) => {
            out.push(id.name.as_str());
            true
        }
        Expression::StaticMemberExpression(m) => {
            if extract_member_chain(&m.object, out) {
                out.push(m.property.name.as_str());
                true
            } else {
                false
            }
        }
        Expression::ChainExpression(ch) => match &ch.expression {
            oxc_ast::ast::ChainElement::StaticMemberExpression(m)
                if extract_member_chain(&m.object, out) =>
            {
                out.push(m.property.name.as_str());
                true
            }
            _ => false,
        },
        Expression::TSNonNullExpression(nn) => extract_member_chain(&nn.expression, out),
        Expression::ParenthesizedExpression(p) => extract_member_chain(&p.expression, out),
        _ => false,
    }
}

struct BindCollector<'a, F> {
    self_id: &'a str,
    self_name: &'a str,
    allow_self_bind: bool,
    resolve_sym: F,
    scopes: Vec<BTreeSet<String>>,
    spans: Vec<SymbolSpanRef>,
    edges_map: BTreeMap<(NodeId, String), Edge>,
    bound: Vec<BoundSymbol>,
}

impl<F> BindCollector<'_, F>
where
    F: Fn(&str) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    fn is_shadowed(&self, name: &str) -> bool {
        self.scopes.iter().rev().any(|s| s.contains(name))
    }

    fn bind_name(&mut self, name: &str) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string());
        }
    }

    fn collect_binding_pattern(&mut self, pat: &BindingPattern<'_>) {
        match &pat.kind {
            BindingPatternKind::BindingIdentifier(id) => {
                self.bind_name(id.name.as_str());
            }
            BindingPatternKind::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if prop.computed {
                        self.visit_property_key(&prop.key);
                    }
                    self.collect_binding_pattern(&prop.value);
                }
                if let Some(rest) = &obj.rest {
                    self.collect_binding_pattern(&rest.argument);
                }
            }
            BindingPatternKind::ArrayPattern(arr) => {
                for elem in arr.elements.iter().flatten() {
                    self.collect_binding_pattern(elem);
                }
                if let Some(rest) = &arr.rest {
                    self.collect_binding_pattern(&rest.argument);
                }
            }
            BindingPatternKind::AssignmentPattern(assign) => {
                self.collect_binding_pattern(&assign.left);
                self.visit_expression(&assign.right, false);
            }
        }
        if let Some(ann) = &pat.type_annotation {
            self.visit_ts_type(&ann.type_annotation);
        }
    }

    fn record_callee_effect(&mut self, callee: &Expression<'_>) {
        let mut chain = Vec::new();
        if !extract_member_chain(callee, &mut chain) || chain.is_empty() {
            return;
        }
        let root = chain[0];
        if self.is_shadowed(root) {
            return;
        }
        let effect = if chain.len() == 1 {
            if TS_NET_DIRECT_SINKS.contains(&root) {
                Some((EdgeKind::EffectNet, format!("effect:net:{root}")))
            } else if TS_DB_CLIENT_SINKS.contains(&root) {
                Some((EdgeKind::EffectDb, format!("effect:db:{root}")))
            } else {
                None
            }
        } else {
            let last = *chain.last().unwrap_or(&"");
            if (matches!(root, "globalThis" | "window") && last == "fetch")
                || (root == "navigator" && last == "sendBeacon")
                || TS_NET_MODULE_SINKS.contains(&root)
            {
                Some((EdgeKind::EffectNet, format!("effect:net:{}", chain.join("."))))
            } else if TS_DB_CLIENT_SINKS.contains(&root)
                || (TS_DB_GENERIC_RECEIVERS.contains(&root) && TS_DB_METHODS.contains(&last))
            {
                Some((EdgeKind::EffectDb, format!("effect:db:{}", chain.join("."))))
            } else {
                None
            }
        };
        if let Some((kind, target)) = effect {
            self.edges_map.insert(
                (target.clone(), format!("{kind:?}")),
                Edge {
                    to: ket_core::SharedStr::from(target),
                    kind,
                },
            );
        }
    }

    fn push_self_decl(&mut self, start: usize, end: usize) {
        self.spans.push(SymbolSpanRef {
            start,
            end,
            target: SymbolRefTarget::SelfDecl,
            kind: SymbolSpanKind::Declaration,
            binding_mode: SpanBindingMode::Direct,
        });
    }

    fn record_ref(
        &mut self,
        start: usize,
        end: usize,
        name: &str,
        is_callee: bool,
        is_type_pos: bool,
        is_shorthand: bool,
    ) {
        if self.is_shadowed(name) {
            return;
        }
        let span_kind = if is_shorthand {
            SymbolSpanKind::ShorthandProperty
        } else if is_type_pos {
            SymbolSpanKind::TypeReference
        } else {
            SymbolSpanKind::Reference
        };
        let binding_mode = if is_shorthand {
            SpanBindingMode::ShorthandExpand
        } else {
            SpanBindingMode::Direct
        };
        if self.allow_self_bind && name == self.self_name {
            self.spans.push(SymbolSpanRef {
                start,
                end,
                target: SymbolRefTarget::SelfDecl,
                kind: span_kind,
                binding_mode,
            });
            return;
        }
        if let Some((tid, tmod, tkind)) = (self.resolve_sym)(name) {
            if tid == self.self_id {
                if self.allow_self_bind {
                    self.spans.push(SymbolSpanRef {
                        start,
                        end,
                        target: SymbolRefTarget::SelfDecl,
                        kind: span_kind,
                        binding_mode,
                    });
                }
                return;
            }
            let edge_kind = if is_callee {
                EdgeKind::Calls
            } else if is_type_pos || tkind == NodeKind::Type {
                EdgeKind::UsesType
            } else {
                EdgeKind::Reads
            };
            let shared_tid = ket_core::SharedStr::new(&tid);
            self.spans.push(SymbolSpanRef {
                start,
                end,
                target: SymbolRefTarget::Node {
                    node_id: shared_tid.clone(),
                },
                kind: span_kind,
                binding_mode,
            });
            self.edges_map.insert(
                (tid.clone(), format!("{edge_kind:?}")),
                Edge {
                    to: shared_tid,
                    kind: edge_kind.clone(),
                },
            );
            self.bound.push(BoundSymbol {
                identifier: name.to_string(),
                resolved_node_id: tid,
                resolved_module: tmod,
                edge_kind,
            });
        }
    }

    fn visit_ts_module_decl(&mut self, ns: &TSModuleDeclaration<'_>, is_top: bool) {
        if is_top && self.allow_self_bind {
            if let TSModuleDeclarationName::Identifier(id) = &ns.id {
                if id.name.as_str() == self.self_name {
                    self.push_self_decl(id.span.start as usize, id.span.end as usize);
                }
            }
        }
        if let Some(body) = &ns.body {
            self.visit_ts_module_body(body);
        }
    }

    fn visit_ts_module_body(&mut self, body: &TSModuleDeclarationBody<'_>) {
        match body {
            TSModuleDeclarationBody::TSModuleDeclaration(inner) => {
                self.visit_ts_module_decl(inner, false);
            }
            TSModuleDeclarationBody::TSModuleBlock(block) => {
                self.scopes.push(BTreeSet::new());
                self.precollect_block_decls(&block.body);
                for stmt in &block.body {
                    match stmt {
                        Statement::ExportNamedDeclaration(exp) => {
                            if let Some(decl) = &exp.declaration {
                                self.visit_inner_declaration(decl);
                            }
                        }
                        other => self.visit_statement(other),
                    }
                }
                self.scopes.pop();
            }
        }
    }

    fn visit_inner_declaration(&mut self, decl: &Declaration<'_>) {
        match decl {
            Declaration::FunctionDeclaration(f) => self.visit_function(f, false),
            Declaration::ClassDeclaration(c) => self.visit_class(c, false),
            Declaration::VariableDeclaration(v) => self.visit_var_decl(v, false),
            Declaration::TSTypeAliasDeclaration(t) => {
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &t.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                        if let Some(c) = &p.constraint {
                            self.visit_ts_type(c);
                        }
                        if let Some(d) = &p.default {
                            self.visit_ts_type(d);
                        }
                    }
                }
                self.visit_ts_type(&t.type_annotation);
                self.scopes.pop();
            }
            Declaration::TSInterfaceDeclaration(i) => {
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &i.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                        if let Some(c) = &p.constraint {
                            self.visit_ts_type(c);
                        }
                    }
                }
                for ext in &i.extends {
                    self.visit_interface_heritage(ext);
                }
                for sig in &i.body.body {
                    self.visit_ts_signature(sig);
                }
                self.scopes.pop();
            }
            Declaration::TSEnumDeclaration(e) => {
                for m in &e.body.members {
                    if let Some(init) = &m.initializer {
                        self.visit_expression(init, false);
                    }
                }
            }
            Declaration::TSModuleDeclaration(ns) => self.visit_ts_module_decl(ns, false),
            Declaration::TSImportEqualsDeclaration(_) => {}
        }
    }

    fn visit_top_statement(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::ExportNamedDeclaration(exp) => {
                if let Some(decl) = &exp.declaration {
                    self.visit_top_declaration(decl);
                } else if exp.source.is_none() {
                    for spec in &exp.specifiers {
                        if let ModuleExportName::IdentifierReference(id) = &spec.local {
                            self.record_ref(
                                id.span.start as usize,
                                id.span.end as usize,
                                id.name.as_str(),
                                false,
                                exp.export_kind.is_type() || spec.export_kind.is_type(),
                                false,
                            );
                        }
                    }
                }
            }
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    self.visit_function(f, true);
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    self.visit_class(c, true);
                }
                _ => {
                    if let Some(expr) = exp.declaration.as_expression() {
                        self.visit_expression(expr, false);
                    }
                }
            },
            Statement::FunctionDeclaration(f) => self.visit_function(f, true),
            Statement::ClassDeclaration(c) => self.visit_class(c, true),
            Statement::TSTypeAliasDeclaration(t) => {
                if self.allow_self_bind && t.id.name.as_str() == self.self_name {
                    self.push_self_decl(t.id.span.start as usize, t.id.span.end as usize);
                }
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &t.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                        if let Some(c) = &p.constraint {
                            self.visit_ts_type(c);
                        }
                        if let Some(d) = &p.default {
                            self.visit_ts_type(d);
                        }
                    }
                }
                self.visit_ts_type(&t.type_annotation);
                self.scopes.pop();
            }
            Statement::TSInterfaceDeclaration(i) => {
                if self.allow_self_bind && i.id.name.as_str() == self.self_name {
                    self.push_self_decl(i.id.span.start as usize, i.id.span.end as usize);
                }
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &i.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                        if let Some(c) = &p.constraint {
                            self.visit_ts_type(c);
                        }
                    }
                }
                for ext in &i.extends {
                    self.visit_interface_heritage(ext);
                }
                for sig in &i.body.body {
                    self.visit_ts_signature(sig);
                }
                self.scopes.pop();
            }
            Statement::TSEnumDeclaration(e) => {
                if self.allow_self_bind && e.id.name.as_str() == self.self_name {
                    self.push_self_decl(e.id.span.start as usize, e.id.span.end as usize);
                }
                for m in &e.body.members {
                    if let Some(init) = &m.initializer {
                        self.visit_expression(init, false);
                    }
                }
            }
            Statement::TSModuleDeclaration(ns) => self.visit_ts_module_decl(ns, true),
            Statement::VariableDeclaration(v) => self.visit_var_decl(v, true),
            other => self.visit_statement(other),
        }
    }

    fn visit_top_declaration(&mut self, decl: &Declaration<'_>) {
        match decl {
            Declaration::FunctionDeclaration(f) => self.visit_function(f, true),
            Declaration::ClassDeclaration(c) => self.visit_class(c, true),
            Declaration::VariableDeclaration(v) => self.visit_var_decl(v, true),
            Declaration::TSTypeAliasDeclaration(t) => {
                if self.allow_self_bind && t.id.name.as_str() == self.self_name {
                    self.push_self_decl(t.id.span.start as usize, t.id.span.end as usize);
                }
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &t.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                        if let Some(c) = &p.constraint {
                            self.visit_ts_type(c);
                        }
                        if let Some(d) = &p.default {
                            self.visit_ts_type(d);
                        }
                    }
                }
                self.visit_ts_type(&t.type_annotation);
                self.scopes.pop();
            }
            Declaration::TSInterfaceDeclaration(i) => {
                if self.allow_self_bind && i.id.name.as_str() == self.self_name {
                    self.push_self_decl(i.id.span.start as usize, i.id.span.end as usize);
                }
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &i.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                        if let Some(c) = &p.constraint {
                            self.visit_ts_type(c);
                        }
                    }
                }
                for ext in &i.extends {
                    self.visit_interface_heritage(ext);
                }
                for sig in &i.body.body {
                    self.visit_ts_signature(sig);
                }
                self.scopes.pop();
            }
            Declaration::TSEnumDeclaration(e) => {
                if self.allow_self_bind && e.id.name.as_str() == self.self_name {
                    self.push_self_decl(e.id.span.start as usize, e.id.span.end as usize);
                }
                for m in &e.body.members {
                    if let Some(init) = &m.initializer {
                        self.visit_expression(init, false);
                    }
                }
            }
            Declaration::TSModuleDeclaration(ns) => self.visit_ts_module_decl(ns, true),
            Declaration::TSImportEqualsDeclaration(_) => {}
        }
    }

    fn visit_var_decl(&mut self, v: &VariableDeclaration<'_>, is_top: bool) {
        for (idx, d) in v.declarations.iter().enumerate() {
            if is_top && idx == 0 && self.allow_self_bind {
                if let BindingPatternKind::BindingIdentifier(ref id) = d.id.kind {
                    if id.name.as_str() == self.self_name {
                        let s = id.span.start as usize;
                        self.push_self_decl(s, s + id.name.len());
                    }
                }
                if let Some(ann) = &d.id.type_annotation {
                    self.visit_ts_type(&ann.type_annotation);
                }
            } else {
                self.collect_binding_pattern(&d.id);
            }
            if let Some(init) = &d.init {
                self.visit_expression(init, false);
            }
        }
    }

    fn visit_function(&mut self, f: &Function<'_>, is_top: bool) {
        if is_top {
            if self.allow_self_bind {
                if let Some(id) = &f.id {
                    if id.name.as_str() == self.self_name {
                        self.push_self_decl(id.span.start as usize, id.span.end as usize);
                    }
                }
            }
        } else if let Some(id) = &f.id {
            self.bind_name(id.name.as_str());
        }
        self.scopes.push(BTreeSet::new());
        if let Some(tp) = &f.type_parameters {
            for p in &tp.params {
                self.bind_name(p.name.name.as_str());
                if let Some(c) = &p.constraint {
                    self.visit_ts_type(c);
                }
                if let Some(d) = &p.default {
                    self.visit_ts_type(d);
                }
            }
        }
        self.visit_formal_parameters(&f.params);
        if let Some(ret) = &f.return_type {
            self.visit_ts_type(&ret.type_annotation);
        }
        if let Some(body) = &f.body {
            self.visit_function_body(body);
        }
        self.scopes.pop();
    }

    fn visit_formal_parameters(&mut self, params: &FormalParameters<'_>) {
        for p in &params.items {
            self.collect_binding_pattern(&p.pattern);
        }
        if let Some(rest) = &params.rest {
            self.collect_binding_pattern(&rest.argument);
        }
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'_>) {
        self.precollect_block_decls(&body.statements);
        for stmt in &body.statements {
            self.visit_statement(stmt);
        }
    }

    fn visit_class(&mut self, c: &Class<'_>, is_top: bool) {
        if is_top {
            if self.allow_self_bind {
                if let Some(id) = &c.id {
                    if id.name.as_str() == self.self_name {
                        self.push_self_decl(id.span.start as usize, id.span.end as usize);
                    }
                }
            }
        } else if let Some(id) = &c.id {
            self.bind_name(id.name.as_str());
        }
        self.scopes.push(BTreeSet::new());
        if let Some(tp) = &c.type_parameters {
            for p in &tp.params {
                self.bind_name(p.name.name.as_str());
                if let Some(con) = &p.constraint {
                    self.visit_ts_type(con);
                }
            }
        }
        if let Some(super_cls) = &c.super_class {
            self.visit_expression(super_cls, false);
        }
        if let Some(stp) = &c.super_type_arguments {
            for t in &stp.params {
                self.visit_ts_type(t);
            }
        }
        for imp in &c.implements {
            self.visit_ts_type_name(&imp.expression);
            if let Some(tp) = &imp.type_arguments {
                for t in &tp.params {
                    self.visit_ts_type(t);
                }
            }
        }
        for elem in &c.body.body {
            match elem {
                ClassElement::MethodDefinition(m) => {
                    if m.computed {
                        self.visit_property_key(&m.key);
                    }
                    self.visit_function(&m.value, false);
                }
                ClassElement::PropertyDefinition(p) => {
                    if p.computed {
                        self.visit_property_key(&p.key);
                    }
                    if let Some(ann) = &p.type_annotation {
                        self.visit_ts_type(&ann.type_annotation);
                    }
                    if let Some(val) = &p.value {
                        self.visit_expression(val, false);
                    }
                }
                ClassElement::StaticBlock(sb) => {
                    self.scopes.push(BTreeSet::new());
                    self.precollect_block_decls(&sb.body);
                    for s in &sb.body {
                        self.visit_statement(s);
                    }
                    self.scopes.pop();
                }
                ClassElement::AccessorProperty(ap) => {
                    if ap.computed {
                        self.visit_property_key(&ap.key);
                    }
                    if let Some(ann) = &ap.type_annotation {
                        self.visit_ts_type(&ann.type_annotation);
                    }
                    if let Some(val) = &ap.value {
                        self.visit_expression(val, false);
                    }
                }
                ClassElement::TSIndexSignature(idx) => {
                    for p in &idx.parameters {
                        self.visit_ts_type(&p.type_annotation.type_annotation);
                    }
                    self.visit_ts_type(&idx.type_annotation.type_annotation);
                }
            }
        }
        self.scopes.pop();
    }

    fn visit_interface_heritage(&mut self, heritage: &TSInterfaceHeritage<'_>) {
        self.visit_expression(&heritage.expression, false);
        if let Some(tp) = &heritage.type_arguments {
            for t in &tp.params {
                self.visit_ts_type(t);
            }
        }
    }

    fn visit_ts_signature(&mut self, sig: &TSSignature<'_>) {
        match sig {
            TSSignature::TSPropertySignature(p) => {
                if let Some(ann) = &p.type_annotation {
                    self.visit_ts_type(&ann.type_annotation);
                }
            }
            TSSignature::TSMethodSignature(m) => {
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &m.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                    }
                }
                self.visit_formal_parameters(&m.params);
                if let Some(ret) = &m.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
                self.scopes.pop();
            }
            TSSignature::TSCallSignatureDeclaration(c) => {
                self.scopes.push(BTreeSet::new());
                self.visit_formal_parameters(&c.params);
                if let Some(ret) = &c.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
                self.scopes.pop();
            }
            TSSignature::TSConstructSignatureDeclaration(c) => {
                self.scopes.push(BTreeSet::new());
                self.visit_formal_parameters(&c.params);
                if let Some(ret) = &c.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
                self.scopes.pop();
            }
            TSSignature::TSIndexSignature(idx) => {
                for p in &idx.parameters {
                    self.visit_ts_type(&p.type_annotation.type_annotation);
                }
                self.visit_ts_type(&idx.type_annotation.type_annotation);
            }
        }
    }

    fn precollect_block_decls(&mut self, stmts: &[Statement<'_>]) {
        for s in stmts {
            match s {
                Statement::FunctionDeclaration(f) => {
                    if let Some(id) = &f.id {
                        self.bind_name(id.name.as_str());
                    }
                }
                Statement::ClassDeclaration(c) => {
                    if let Some(id) = &c.id {
                        self.bind_name(id.name.as_str());
                    }
                }
                Statement::VariableDeclaration(v) => {
                    for d in &v.declarations {
                        self.precollect_pattern_names(&d.id);
                    }
                }
                _ => {}
            }
        }
    }

    fn precollect_pattern_names(&mut self, pat: &BindingPattern<'_>) {
        match &pat.kind {
            BindingPatternKind::BindingIdentifier(id) => self.bind_name(id.name.as_str()),
            BindingPatternKind::ObjectPattern(obj) => {
                for p in &obj.properties {
                    self.precollect_pattern_names(&p.value);
                }
                if let Some(r) = &obj.rest {
                    self.precollect_pattern_names(&r.argument);
                }
            }
            BindingPatternKind::ArrayPattern(arr) => {
                for e in arr.elements.iter().flatten() {
                    self.precollect_pattern_names(e);
                }
                if let Some(r) = &arr.rest {
                    self.precollect_pattern_names(&r.argument);
                }
            }
            BindingPatternKind::AssignmentPattern(a) => self.precollect_pattern_names(&a.left),
        }
    }

    fn visit_block(&mut self, block: &BlockStatement<'_>) {
        self.scopes.push(BTreeSet::new());
        self.precollect_block_decls(&block.body);
        for s in &block.body {
            self.visit_statement(s);
        }
        self.scopes.pop();
    }

    fn visit_statement(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::BlockStatement(b) => self.visit_block(b),
            Statement::ExpressionStatement(e) => self.visit_expression(&e.expression, false),
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.visit_expression(arg, false);
                }
            }
            Statement::ThrowStatement(t) => self.visit_expression(&t.argument, false),
            Statement::IfStatement(i) => {
                self.visit_expression(&i.test, false);
                self.visit_statement(&i.consequent);
                if let Some(alt) = &i.alternate {
                    self.visit_statement(alt);
                }
            }
            Statement::WhileStatement(w) => {
                self.visit_expression(&w.test, false);
                self.visit_statement(&w.body);
            }
            Statement::DoWhileStatement(dw) => {
                self.visit_statement(&dw.body);
                self.visit_expression(&dw.test, false);
            }
            Statement::ForStatement(f) => {
                self.scopes.push(BTreeSet::new());
                if let Some(init) = &f.init {
                    match init {
                        ForStatementInit::VariableDeclaration(v) => self.visit_var_decl(v, false),
                        _ => {
                            if let Some(e) = init.as_expression() {
                                self.visit_expression(e, false);
                            }
                        }
                    }
                }
                if let Some(t) = &f.test {
                    self.visit_expression(t, false);
                }
                if let Some(u) = &f.update {
                    self.visit_expression(u, false);
                }
                self.visit_statement(&f.body);
                self.scopes.pop();
            }
            Statement::ForInStatement(fi) => {
                self.scopes.push(BTreeSet::new());
                if let oxc_ast::ast::ForStatementLeft::VariableDeclaration(v) = &fi.left {
                    self.visit_var_decl(v, false);
                }
                self.visit_expression(&fi.right, false);
                self.visit_statement(&fi.body);
                self.scopes.pop();
            }
            Statement::ForOfStatement(fo) => {
                self.scopes.push(BTreeSet::new());
                if let oxc_ast::ast::ForStatementLeft::VariableDeclaration(v) = &fo.left {
                    self.visit_var_decl(v, false);
                }
                self.visit_expression(&fo.right, false);
                self.visit_statement(&fo.body);
                self.scopes.pop();
            }
            Statement::SwitchStatement(sw) => {
                self.visit_expression(&sw.discriminant, false);
                for c in &sw.cases {
                    if let Some(t) = &c.test {
                        self.visit_expression(t, false);
                    }
                    for s in &c.consequent {
                        self.visit_statement(s);
                    }
                }
            }
            Statement::TryStatement(tr) => {
                self.visit_block(&tr.block);
                if let Some(h) = &tr.handler {
                    self.scopes.push(BTreeSet::new());
                    if let Some(p) = &h.param {
                        self.collect_binding_pattern(&p.pattern);
                    }
                    self.visit_block(&h.body);
                    self.scopes.pop();
                }
                if let Some(fin) = &tr.finalizer {
                    self.visit_block(fin);
                }
            }
            Statement::VariableDeclaration(v) => self.visit_var_decl(v, false),
            Statement::FunctionDeclaration(f) => self.visit_function(f, false),
            Statement::ClassDeclaration(c) => self.visit_class(c, false),
            Statement::LabeledStatement(l) => self.visit_statement(&l.body),
            _ => {}
        }
    }

    fn visit_property_key(&mut self, key: &PropertyKey<'_>) {
        if let Some(expr) = key.as_expression() {
            self.visit_expression(expr, false);
        }
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'_>) {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.record_ref(
                    id.span.start as usize,
                    id.span.end as usize,
                    id.name.as_str(),
                    false,
                    false,
                    false,
                );
            }
            AssignmentTarget::StaticMemberExpression(m) => {
                self.visit_expression(&m.object, false);
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                self.visit_expression(&m.object, false);
                self.visit_expression(&m.expression, false);
            }
            _ => {}
        }
    }

    fn visit_argument(&mut self, arg: &Argument<'_>) {
        match arg {
            Argument::SpreadElement(sp) => self.visit_expression(&sp.argument, false),
            _ => {
                if let Some(expr) = arg.as_expression() {
                    self.visit_expression(expr, false);
                }
            }
        }
    }

    fn visit_expression(&mut self, expr: &Expression<'_>, is_callee: bool) {
        match expr {
            Expression::Identifier(id) => {
                self.record_ref(
                    id.span.start as usize,
                    id.span.end as usize,
                    id.name.as_str(),
                    is_callee,
                    false,
                    false,
                );
            }
            Expression::CallExpression(call) => {
                self.record_callee_effect(&call.callee);
                self.visit_expression(&call.callee, true);
                if let Some(ta) = &call.type_arguments {
                    for t in &ta.params {
                        self.visit_ts_type(t);
                    }
                }
                for arg in &call.arguments {
                    self.visit_argument(arg);
                }
            }
            Expression::NewExpression(ne) => {
                self.record_callee_effect(&ne.callee);
                self.visit_expression(&ne.callee, true);
                if let Some(ta) = &ne.type_arguments {
                    for t in &ta.params {
                        self.visit_ts_type(t);
                    }
                }
                for arg in &ne.arguments {
                    self.visit_argument(arg);
                }
            }
            Expression::StaticMemberExpression(m) => {
                self.visit_expression(&m.object, false);
            }
            Expression::ComputedMemberExpression(m) => {
                self.visit_expression(&m.object, false);
                self.visit_expression(&m.expression, false);
            }
            Expression::PrivateFieldExpression(p) => {
                self.visit_expression(&p.object, false);
            }
            Expression::ChainExpression(ch) => match &ch.expression {
                oxc_ast::ast::ChainElement::CallExpression(call) => {
                    self.record_callee_effect(&call.callee);
                    self.visit_expression(&call.callee, true);
                    for arg in &call.arguments {
                        self.visit_argument(arg);
                    }
                }
                oxc_ast::ast::ChainElement::StaticMemberExpression(m) => {
                    self.visit_expression(&m.object, false);
                }
                oxc_ast::ast::ChainElement::ComputedMemberExpression(m) => {
                    self.visit_expression(&m.object, false);
                    self.visit_expression(&m.expression, false);
                }
                oxc_ast::ast::ChainElement::TSNonNullExpression(nn) => {
                    self.visit_expression(&nn.expression, false);
                }
                oxc_ast::ast::ChainElement::PrivateFieldExpression(pf) => {
                    self.visit_expression(&pf.object, false);
                }
            },
            Expression::TemplateLiteral(tl) => {
                for e in &tl.expressions {
                    self.visit_expression(e, false);
                }
            }
            Expression::TaggedTemplateExpression(tt) => {
                self.visit_expression(&tt.tag, true);
                for e in &tt.quasi.expressions {
                    self.visit_expression(e, false);
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            if p.computed {
                                self.visit_property_key(&p.key);
                            }
                            if p.shorthand {
                                if let Expression::Identifier(id) = &p.value {
                                    self.record_ref(
                                        p.span.start as usize,
                                        p.span.end as usize,
                                        id.name.as_str(),
                                        false,
                                        false,
                                        true,
                                    );
                                    continue;
                                }
                            }
                            self.visit_expression(&p.value, false);
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.visit_expression(&sp.argument, false);
                        }
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    match elem {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            self.visit_expression(&sp.argument, false);
                        }
                        ArrayExpressionElement::Elision(_) => {}
                        _ => {
                            if let Some(e) = elem.as_expression() {
                                self.visit_expression(e, false);
                            }
                        }
                    }
                }
            }
            Expression::BinaryExpression(b) => {
                self.visit_expression(&b.left, false);
                self.visit_expression(&b.right, false);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expression(&l.left, false);
                self.visit_expression(&l.right, false);
            }
            Expression::UnaryExpression(u) => self.visit_expression(&u.argument, false),
            Expression::UpdateExpression(u) => match &u.argument {
                oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                    self.record_ref(
                        id.span.start as usize,
                        id.span.end as usize,
                        id.name.as_str(),
                        false,
                        false,
                        false,
                    );
                }
                oxc_ast::ast::SimpleAssignmentTarget::StaticMemberExpression(m) => {
                    self.visit_expression(&m.object, false);
                }
                oxc_ast::ast::SimpleAssignmentTarget::ComputedMemberExpression(m) => {
                    self.visit_expression(&m.object, false);
                    self.visit_expression(&m.expression, false);
                }
                _ => {}
            },
            Expression::AssignmentExpression(a) => {
                self.visit_assignment_target(&a.left);
                self.visit_expression(&a.right, false);
            }
            Expression::ConditionalExpression(c) => {
                self.visit_expression(&c.test, false);
                self.visit_expression(&c.consequent, false);
                self.visit_expression(&c.alternate, false);
            }
            Expression::SequenceExpression(seq) => {
                for e in &seq.expressions {
                    self.visit_expression(e, false);
                }
            }
            Expression::AwaitExpression(a) => self.visit_expression(&a.argument, false),
            Expression::YieldExpression(y) => {
                if let Some(arg) = &y.argument {
                    self.visit_expression(arg, false);
                }
            }
            Expression::ParenthesizedExpression(p) => {
                self.visit_expression(&p.expression, is_callee);
            }
            Expression::ArrowFunctionExpression(af) => {
                self.scopes.push(BTreeSet::new());
                if let Some(tp) = &af.type_parameters {
                    for p in &tp.params {
                        self.bind_name(p.name.name.as_str());
                    }
                }
                self.visit_formal_parameters(&af.params);
                if let Some(ret) = &af.return_type {
                    self.visit_ts_type(&ret.type_annotation);
                }
                self.visit_function_body(&af.body);
                self.scopes.pop();
            }
            Expression::FunctionExpression(f) => self.visit_function(f, false),
            Expression::ClassExpression(c) => self.visit_class(c, false),
            Expression::TSAsExpression(a) => {
                self.visit_expression(&a.expression, false);
                self.visit_ts_type(&a.type_annotation);
            }
            Expression::TSSatisfiesExpression(s) => {
                self.visit_expression(&s.expression, false);
                self.visit_ts_type(&s.type_annotation);
            }
            Expression::TSNonNullExpression(nn) => {
                self.visit_expression(&nn.expression, is_callee);
            }
            Expression::TSTypeAssertion(ta) => {
                self.visit_ts_type(&ta.type_annotation);
                self.visit_expression(&ta.expression, false);
            }
            Expression::TSInstantiationExpression(ti) => {
                self.visit_expression(&ti.expression, is_callee);
                for t in &ti.type_arguments.params {
                    self.visit_ts_type(t);
                }
            }
            Expression::JSXElement(el) => {
                self.visit_jsx_element(el);
            }
            Expression::JSXFragment(frag) => {
                for ch in &frag.children {
                    self.visit_jsx_child(ch);
                }
            }
            _ => {}
        }
    }

    fn visit_jsx_element(&mut self, el: &oxc_ast::ast::JSXElement<'_>) {
        if let JSXElementName::IdentifierReference(id) = &el.opening_element.name {
            self.record_ref(
                id.span.start as usize,
                id.span.end as usize,
                id.name.as_str(),
                true,
                false,
                false,
            );
            if let Some(closing) = &el.closing_element {
                if let JSXElementName::IdentifierReference(cid) = &closing.name {
                    self.record_ref(
                        cid.span.start as usize,
                        cid.span.end as usize,
                        cid.name.as_str(),
                        true,
                        false,
                        false,
                    );
                }
            }
        }
        for attr in &el.opening_element.attributes {
            match attr {
                JSXAttributeItem::Attribute(a) => {
                    if let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value {
                        if let Some(e) = ec.expression.as_expression() {
                            self.visit_expression(e, false);
                        }
                    }
                }
                JSXAttributeItem::SpreadAttribute(sp) => {
                    self.visit_expression(&sp.argument, false);
                }
            }
        }
        for ch in &el.children {
            self.visit_jsx_child(ch);
        }
    }

    fn visit_jsx_child(&mut self, child: &JSXChild<'_>) {
        match child {
            JSXChild::Element(el) => self.visit_jsx_element(el),
            JSXChild::Fragment(frag) => {
                for c in &frag.children {
                    self.visit_jsx_child(c);
                }
            }
            JSXChild::ExpressionContainer(ec) => {
                if let Some(e) = ec.expression.as_expression() {
                    self.visit_expression(e, false);
                }
            }
            JSXChild::Spread(sp) => self.visit_expression(&sp.expression, false),
            JSXChild::Text(_) => {}
        }
    }

    fn visit_ts_type_name(&mut self, tn: &TSTypeName<'_>) {
        match tn {
            TSTypeName::IdentifierReference(id) => {
                self.record_ref(
                    id.span.start as usize,
                    id.span.end as usize,
                    id.name.as_str(),
                    false,
                    true,
                    false,
                );
            }
            TSTypeName::QualifiedName(qn) => self.visit_ts_type_name(&qn.left),
        }
    }

    fn visit_ts_type(&mut self, ty: &TSType<'_>) {
        match ty {
            TSType::TSTypeReference(tr) => {
                self.visit_ts_type_name(&tr.type_name);
                if let Some(ta) = &tr.type_arguments {
                    for t in &ta.params {
                        self.visit_ts_type(t);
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
            TSType::TSArrayType(a) => self.visit_ts_type(&a.element_type),
            TSType::TSTupleType(t) => {
                for el in &t.element_types {
                    if let Some(inner) = el.as_ts_type() {
                        self.visit_ts_type(inner);
                    } else if let oxc_ast::ast::TSTupleElement::TSNamedTupleMember(nm) = el {
                        if let Some(inner) = nm.element_type.as_ts_type() {
                            self.visit_ts_type(inner);
                        }
                    }
                }
            }
            TSType::TSFunctionType(f) => {
                self.scopes.push(BTreeSet::new());
                self.visit_formal_parameters(&f.params);
                self.visit_ts_type(&f.return_type.type_annotation);
                self.scopes.pop();
            }
            TSType::TSTypeLiteral(lit) => {
                for m in &lit.members {
                    self.visit_ts_signature(m);
                }
            }
            TSType::TSParenthesizedType(p) => self.visit_ts_type(&p.type_annotation),
            TSType::TSConditionalType(c) => {
                self.visit_ts_type(&c.check_type);
                self.visit_ts_type(&c.extends_type);
                self.visit_ts_type(&c.true_type);
                self.visit_ts_type(&c.false_type);
            }
            TSType::TSIndexedAccessType(ia) => {
                self.visit_ts_type(&ia.object_type);
                self.visit_ts_type(&ia.index_type);
            }
            TSType::TSTypeOperatorType(op) => self.visit_ts_type(&op.type_annotation),
            TSType::TSMappedType(m) => {
                self.scopes.push(BTreeSet::new());
                self.bind_name(m.type_parameter.name.name.as_str());
                if let Some(c) = &m.type_parameter.constraint {
                    self.visit_ts_type(c);
                }
                if let Some(ta) = &m.type_annotation {
                    self.visit_ts_type(ta);
                }
                self.scopes.pop();
            }
            TSType::TSTypeQuery(q) => {
                if let Some(tn) = q.expr_name.as_ts_type_name() {
                    self.visit_ts_type_name(tn);
                }
            }
            _ => {}
        }
    }
}

/// Bind a TypeScript/TSX declaration body using `oxc_parser` AST scope analysis,
/// producing lossless byte-indexed `SymbolSpanRef` spans without mutating source text.
pub(crate) fn bind_ts_body_scoped<F>(
    body: &str,
    self_id: &str,
    self_name: &str,
    resolve_sym: F,
) -> (Vec<SymbolSpanRef>, Vec<Edge>, Vec<BoundSymbol>)
where
    F: Fn(&str) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, body, SourceType::tsx()).parse();
    let allow_self_bind = !self_name.starts_with("__stmt_");

    let mut collector = BindCollector {
        self_id,
        self_name,
        allow_self_bind,
        resolve_sym,
        scopes: vec![BTreeSet::new()],
        spans: Vec::new(),
        edges_map: BTreeMap::new(),
        bound: Vec::new(),
    };

    for stmt in &parsed.program.body {
        collector.visit_top_statement(stmt);
    }

    collector.spans.sort_by_key(|s| (s.start, s.end));
    let mut deduped: Vec<SymbolSpanRef> = Vec::with_capacity(collector.spans.len());
    let mut prev_end = 0usize;
    for span in collector.spans {
        if span.start >= prev_end && span.end <= body.len() && span.start < span.end {
            prev_end = span.end;
            deduped.push(span);
        }
    }

    (
        deduped,
        collector.edges_map.into_values().collect(),
        collector.bound,
    )
}

#[derive(Debug, Clone)]
struct LocalBindingInfo {
    name: String,
    spans: Vec<(usize, usize, bool)>,
}

struct CaptureChecker<'a> {
    sentinel_targets: &'a BTreeMap<String, String>,
    scopes: Vec<BTreeMap<String, usize>>,
    bindings: Vec<LocalBindingInfo>,
    captured_bindings: BTreeSet<usize>,
    all_identifiers: BTreeSet<String>,
}

impl CaptureChecker<'_> {
    fn define_local(&mut self, name: &str, start: usize, end: usize) {
        self.all_identifiers.insert(name.to_string());
        let id = self.bindings.len();
        self.bindings.push(LocalBindingInfo {
            name: name.to_string(),
            spans: vec![(start, end, false)],
        });
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), id);
        }
    }

    fn lookup_local(&self, name: &str) -> Option<usize> {
        self.scopes.iter().rev().find_map(|s| s.get(name).copied())
    }

    fn record_ident(&mut self, name: &str, start: usize, end: usize, shorthand: bool) {
        self.all_identifiers.insert(name.to_string());
        if let Some(target_name) = self.sentinel_targets.get(name) {
            if let Some(bid) = self.lookup_local(target_name) {
                self.captured_bindings.insert(bid);
            }
            return;
        }
        if let Some(bid) = self.lookup_local(name) {
            self.bindings[bid].spans.push((start, end, shorthand));
        }
    }

    fn collect_pattern(&mut self, pat: &BindingPattern<'_>) {
        match &pat.kind {
            BindingPatternKind::BindingIdentifier(id) => {
                let s = id.span.start as usize;
                self.define_local(id.name.as_str(), s, s + id.name.len());
            }
            BindingPatternKind::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    self.collect_pattern(&prop.value);
                }
                if let Some(r) = &obj.rest {
                    self.collect_pattern(&r.argument);
                }
            }
            BindingPatternKind::ArrayPattern(arr) => {
                for el in arr.elements.iter().flatten() {
                    self.collect_pattern(el);
                }
                if let Some(r) = &arr.rest {
                    self.collect_pattern(&r.argument);
                }
            }
            BindingPatternKind::AssignmentPattern(a) => {
                self.collect_pattern(&a.left);
                self.visit_expr(&a.right);
            }
        }
    }

    fn visit_function(&mut self, f: &Function<'_>) {
        self.scopes.push(BTreeMap::new());
        for p in &f.params.items {
            self.collect_pattern(&p.pattern);
        }
        if let Some(rest) = &f.params.rest {
            self.collect_pattern(&rest.argument);
        }
        if let Some(body) = &f.body {
            for s in &body.statements {
                self.visit_stmt(s);
            }
        }
        self.scopes.pop();
    }

    fn visit_stmt(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::ExportNamedDeclaration(e) => {
                if let Some(d) = &e.declaration {
                    match d {
                        Declaration::FunctionDeclaration(f) => self.visit_function(f),
                        Declaration::VariableDeclaration(v) => {
                            for dec in &v.declarations {
                                if let Some(init) = &dec.init {
                                    self.visit_expr(init);
                                }
                            }
                        }
                        Declaration::ClassDeclaration(c) => {
                            for el in &c.body.body {
                                if let ClassElement::MethodDefinition(m) = el {
                                    self.visit_function(&m.value);
                                }
                            }
                        }
                        Declaration::TSModuleDeclaration(ns) => {
                            if let Some(TSModuleDeclarationBody::TSModuleBlock(b)) = &ns.body {
                                self.scopes.push(BTreeMap::new());
                                for s in &b.body {
                                    self.visit_stmt(s);
                                }
                                self.scopes.pop();
                            }
                        }
                        _ => {}
                    }
                }
            }
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => self.visit_function(f),
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    for el in &c.body.body {
                        if let ClassElement::MethodDefinition(m) = el {
                            self.visit_function(&m.value);
                        }
                    }
                }
                _ => {
                    if let Some(expr) = e.declaration.as_expression() {
                        self.visit_expr(expr);
                    }
                }
            },
            Statement::TSModuleDeclaration(ns) => {
                if let Some(TSModuleDeclarationBody::TSModuleBlock(b)) = &ns.body {
                    self.scopes.push(BTreeMap::new());
                    for s in &b.body {
                        self.visit_stmt(s);
                    }
                    self.scopes.pop();
                }
            }
            Statement::FunctionDeclaration(f) => self.visit_function(f),
            Statement::BlockStatement(b) => {
                self.scopes.push(BTreeMap::new());
                for s in &b.body {
                    self.visit_stmt(s);
                }
                self.scopes.pop();
            }
            Statement::VariableDeclaration(v) => {
                for dec in &v.declarations {
                    self.collect_pattern(&dec.id);
                    if let Some(init) = &dec.init {
                        self.visit_expr(init);
                    }
                }
            }
            Statement::ExpressionStatement(e) => self.visit_expr(&e.expression),
            Statement::ReturnStatement(r) => {
                if let Some(a) = &r.argument {
                    self.visit_expr(a);
                }
            }
            Statement::IfStatement(i) => {
                self.visit_expr(&i.test);
                self.visit_stmt(&i.consequent);
                if let Some(alt) = &i.alternate {
                    self.visit_stmt(alt);
                }
            }
            Statement::WhileStatement(w) => {
                self.visit_expr(&w.test);
                self.visit_stmt(&w.body);
            }
            Statement::ForStatement(f) => {
                self.scopes.push(BTreeMap::new());
                if let Some(ForStatementInit::VariableDeclaration(v)) = &f.init {
                    for dec in &v.declarations {
                        self.collect_pattern(&dec.id);
                        if let Some(init) = &dec.init {
                            self.visit_expr(init);
                        }
                    }
                }
                if let Some(t) = &f.test {
                    self.visit_expr(t);
                }
                if let Some(u) = &f.update {
                    self.visit_expr(u);
                }
                self.visit_stmt(&f.body);
                self.scopes.pop();
            }
            Statement::TryStatement(t) => {
                self.scopes.push(BTreeMap::new());
                for s in &t.block.body {
                    self.visit_stmt(s);
                }
                self.scopes.pop();
                if let Some(h) = &t.handler {
                    self.scopes.push(BTreeMap::new());
                    if let Some(p) = &h.param {
                        self.collect_pattern(&p.pattern);
                    }
                    for s in &h.body.body {
                        self.visit_stmt(s);
                    }
                    self.scopes.pop();
                }
            }
            _ => {}
        }
    }

    fn visit_expr(&mut self, expr: &Expression<'_>) {
        match expr {
            Expression::Identifier(id) => {
                self.record_ident(
                    id.name.as_str(),
                    id.span.start as usize,
                    id.span.end as usize,
                    false,
                );
            }
            Expression::CallExpression(c) => {
                self.visit_expr(&c.callee);
                for a in &c.arguments {
                    if let Some(e) = a.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::NewExpression(n) => {
                self.visit_expr(&n.callee);
                for a in &n.arguments {
                    if let Some(e) = a.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::StaticMemberExpression(m) => self.visit_expr(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.visit_expr(&m.object);
                self.visit_expr(&m.expression);
            }
            Expression::BinaryExpression(b) => {
                self.visit_expr(&b.left);
                self.visit_expr(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expr(&l.left);
                self.visit_expr(&l.right);
            }
            Expression::UnaryExpression(u) => self.visit_expr(&u.argument),
            Expression::ConditionalExpression(c) => {
                self.visit_expr(&c.test);
                self.visit_expr(&c.consequent);
                self.visit_expr(&c.alternate);
            }
            Expression::ParenthesizedExpression(p) => self.visit_expr(&p.expression),
            Expression::AwaitExpression(a) => self.visit_expr(&a.argument),
            Expression::TemplateLiteral(tl) => {
                for e in &tl.expressions {
                    self.visit_expr(e);
                }
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    if let Some(e) = el.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        if p.shorthand {
                            if let Expression::Identifier(id) = &p.value {
                                self.record_ident(
                                    id.name.as_str(),
                                    p.span.start as usize,
                                    p.span.end as usize,
                                    true,
                                );
                                continue;
                            }
                        }
                        self.visit_expr(&p.value);
                    }
                }
            }
            Expression::ArrowFunctionExpression(af) => {
                self.scopes.push(BTreeMap::new());
                for p in &af.params.items {
                    self.collect_pattern(&p.pattern);
                }
                for s in &af.body.statements {
                    self.visit_stmt(s);
                }
                self.scopes.pop();
            }
            Expression::FunctionExpression(f) => self.visit_function(f),
            Expression::TSAsExpression(a) => self.visit_expr(&a.expression),
            Expression::TSSatisfiesExpression(s) => self.visit_expr(&s.expression),
            Expression::TSNonNullExpression(nn) => self.visit_expr(&nn.expression),
            _ => {}
        }
    }
}

fn apply_ts_capture_avoidance(
    sentinel_code: String,
    sentinel_targets: &BTreeMap<String, String>,
    sentinel_replacements: &BTreeMap<String, String>,
) -> String {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &sentinel_code, SourceType::tsx()).parse();
    let mut checker = CaptureChecker {
        sentinel_targets,
        scopes: Vec::new(),
        bindings: Vec::new(),
        captured_bindings: BTreeSet::new(),
        all_identifiers: BTreeSet::new(),
    };
    for stmt in &parsed.program.body {
        checker.visit_stmt(stmt);
    }

    if checker.captured_bindings.is_empty() {
        let mut final_out = sentinel_code;
        for (sentinel, replacement) in sentinel_replacements {
            final_out = final_out.replace(sentinel, replacement);
        }
        return final_out;
    }

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut used = checker.all_identifiers;
    for target in sentinel_targets.values() {
        used.insert(target.clone());
    }
    for bid in checker.captured_bindings {
        let info = &checker.bindings[bid];
        let mut suffix = 1usize;
        let fresh = loop {
            let cand = format!("{}_{suffix}", info.name);
            if !used.contains(&cand) {
                used.insert(cand.clone());
                break cand;
            }
            suffix += 1;
        };
        for &(s, e, shorthand) in &info.spans {
            let rep = if shorthand {
                format!("{}: {fresh}", info.name)
            } else {
                fresh.clone()
            };
            edits.push((s, e, rep));
        }
    }

    edits.sort_by_key(|(s, e, _)| (*s, *e));
    let mut rewritten = String::with_capacity(sentinel_code.len() + 32);
    let mut cursor = 0usize;
    for (s, e, rep) in edits {
        if s < cursor || e > sentinel_code.len() {
            continue;
        }
        rewritten.push_str(&sentinel_code[cursor..s]);
        rewritten.push_str(&rep);
        cursor = e;
    }
    rewritten.push_str(&sentinel_code[cursor..]);
    for (sentinel, replacement) in sentinel_replacements {
        rewritten = rewritten.replace(sentinel, replacement);
    }
    rewritten
}

/// Project a TS/Svelte script node using lossless `SymbolSpanRef` projection with
/// capture-avoiding alpha-renaming, falling back cleanly for legacy `@{...}` nodes.
pub fn render_ts_node_capture_safe(
    node: &SemanticNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if !node.is_span_indexed() {
        return render_ts_template_capture_safe(&node.body, graph, node);
    }
    if node.symbol_spans.is_empty() {
        return Ok(node.body.clone());
    }

    let code = &node.body;
    let mut ordered: Vec<&SymbolSpanRef> = node.symbol_spans.iter().collect();
    ordered.sort_by_key(|s| (s.start, s.end));

    let mut any_external_renamed = false;
    for span in &ordered {
        if span.start > span.end
            || span.end > code.len()
            || !code.is_char_boundary(span.start)
            || !code.is_char_boundary(span.end)
        {
            return Err(format!(
                "Invalid symbol span {}..{} for node {}",
                span.start, span.end, node.id
            ));
        }
        if let SymbolRefTarget::Node { node_id } = &span.target {
            let target = graph.get_node(node_id).ok_or_else(|| {
                format!("Dangling symbol reference {node_id} during projection")
            })?;
            if &code[span.start..span.end] != target.name.as_str() {
                any_external_renamed = true;
            }
        }
    }

    if !any_external_renamed {
        return render_span_indexed(code, &node.symbol_spans, graph, Some(&node.name));
    }

    let mut sentinel_code = String::with_capacity(code.len() + 32);
    let mut sentinel_targets: BTreeMap<String, String> = BTreeMap::new();
    let mut sentinel_replacements: BTreeMap<String, String> = BTreeMap::new();
    let mut cursor = 0usize;
    let mut seq = 0usize;

    for span in ordered {
        if span.start < cursor {
            continue;
        }
        sentinel_code.push_str(&code[cursor..span.start]);
        let orig = &code[span.start..span.end];
        match &span.target {
            SymbolRefTarget::SelfDecl => {
                match span.binding_mode {
                    SpanBindingMode::ShorthandExpand if orig != node.name => {
                        sentinel_code.push_str(orig);
                        sentinel_code.push_str(": ");
                        sentinel_code.push_str(&node.name);
                    }
                    _ => sentinel_code.push_str(&node.name),
                }
            }
            SymbolRefTarget::Node { node_id } => {
                let target = graph.get_node(node_id).ok_or_else(|| {
                    format!("Dangling symbol reference {node_id} during projection")
                })?;
                if span.binding_mode == SpanBindingMode::ShorthandExpand && orig == target.name {
                    sentinel_code.push_str(orig);
                } else {
                    let sentinel = format!("__ket_ref_{seq}__");
                    seq += 1;
                    sentinel_targets.insert(sentinel.clone(), target.name.clone());
                    sentinel_replacements.insert(sentinel.clone(), target.name.clone());
                    if span.binding_mode == SpanBindingMode::ShorthandExpand {
                        sentinel_code.push_str(orig);
                        sentinel_code.push_str(": ");
                    }
                    sentinel_code.push_str(&sentinel);
                }
            }
        }
        cursor = span.end;
    }
    sentinel_code.push_str(&code[cursor..]);

    if sentinel_targets.is_empty() {
        return Ok(sentinel_code);
    }

    Ok(apply_ts_capture_avoidance(
        sentinel_code,
        &sentinel_targets,
        &sentinel_replacements,
    ))
}

/// Legacy fallback projector for pre-#39 `@{nodeId}` template bodies.
pub(crate) fn render_ts_template_capture_safe(
    template_body: &str,
    graph: &SemanticGraph,
    self_node: &SemanticNode,
) -> Result<String, String> {
    let mut sentinel_code = String::with_capacity(template_body.len() + 32);
    let mut sentinel_targets: BTreeMap<String, String> = BTreeMap::new();
    let bytes = template_body.as_bytes();
    let mut i = 0usize;
    let mut seq = 0usize;

    while i < bytes.len() {
        if i + 2 < bytes.len()
            && bytes[i] == b'@'
            && bytes[i + 1] == b'@'
            && bytes[i + 2] == b'{'
        {
            sentinel_code.push_str("@{");
            i += 3;
            continue;
        }
        if i + 2 < bytes.len() && bytes[i] == b'@' && bytes[i + 1] == b'{' {
            if let Some(rel_end) = template_body[i + 2..].find('}') {
                let token = &template_body[i + 2..i + 2 + rel_end];
                if !token.is_empty()
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-')
                {
                    if token == "self" {
                        sentinel_code.push_str(&self_node.name);
                    } else {
                        let target = graph.get_node(token).ok_or_else(|| {
                            format!("Dangling symbol reference @{{{token}}} during projection")
                        })?;
                        let sentinel = format!("__ket_ref_{seq}__");
                        seq += 1;
                        sentinel_targets.insert(sentinel.clone(), target.name.clone());
                        sentinel_code.push_str(&sentinel);
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
        }
        let ch = template_body[i..].chars().next().unwrap();
        sentinel_code.push(ch);
        i += ch.len_utf8();
    }

    if sentinel_targets.is_empty() {
        return resolve_template(template_body, graph, Some(self_node));
    }

    let replacements = sentinel_targets.clone();
    Ok(apply_ts_capture_avoidance(
        sentinel_code,
        &sentinel_targets,
        &replacements,
    ))
}
