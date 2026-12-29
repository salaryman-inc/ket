use oxc_allocator::Allocator;
use oxc_ast::ast::{Argument, CallExpression, Declaration, Expression, FunctionBody, Statement};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::BTreeMap;
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
struct JsParameterizedDef {
    ancestors: Vec<String>,
    title_pattern: String,
    table_source: String,
    body_source: String,
}

#[derive(serde::Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct JsSuiteSnapshot {
    static_cases: BTreeMap<String, String>,
    parameterized: Vec<JsParameterizedDef>,
}

pub(crate) fn extract_js_cases(suite_path: &str, source: &str) -> JsSuiteSnapshot {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(suite_path).unwrap_or_default();
    let parsed = Parser::new(&allocator, source, source_type).parse();
    let mut collector = JsCaseCollector {
        source,
        ancestors: Vec::new(),
        ancestor_tables: Vec::new(),
        seen_static: BTreeMap::new(),
        snapshot: JsSuiteSnapshot::default(),
    };
    collector.visit_statements(&parsed.program.body);
    collector.snapshot
}

struct JsCaseCollector<'a> {
    source: &'a str,
    ancestors: Vec<String>,
    ancestor_tables: Vec<String>,
    seen_static: BTreeMap<String, usize>,
    snapshot: JsSuiteSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsCallRole {
    Suite,
    SuiteEach,
    Case,
    CaseEach,
}

impl<'a> JsCaseCollector<'a> {
    fn visit_statements(&mut self, stmts: &[Statement<'a>]) {
        for stmt in stmts {
            self.visit_statement(stmt);
        }
    }

    fn visit_statement(&mut self, stmt: &Statement<'a>) {
        match stmt {
            Statement::ExpressionStatement(expr_stmt) => {
                self.visit_expression(&expr_stmt.expression);
            }
            Statement::BlockStatement(block) => {
                self.visit_statements(&block.body);
            }
            Statement::IfStatement(if_stmt) => {
                self.visit_statement(&if_stmt.consequent);
                if let Some(alt) = &if_stmt.alternate {
                    self.visit_statement(alt);
                }
            }
            Statement::ForStatement(for_stmt) => self.visit_statement(&for_stmt.body),
            Statement::ForOfStatement(for_of) => self.visit_statement(&for_of.body),
            Statement::ForInStatement(for_in) => self.visit_statement(&for_in.body),
            Statement::WhileStatement(while_stmt) => self.visit_statement(&while_stmt.body),
            Statement::ExportNamedDeclaration(decl) => {
                if let Some(Declaration::FunctionDeclaration(func)) = &decl.declaration {
                    if let Some(body) = &func.body {
                        self.visit_statements(&body.statements);
                    }
                }
            }
            _ => {}
        }
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        match expr {
            Expression::CallExpression(call) => self.visit_call(call),
            Expression::AwaitExpression(await_expr) => self.visit_expression(&await_expr.argument),
            Expression::ParenthesizedExpression(paren) => {
                self.visit_expression(&paren.expression);
            }
            _ => {}
        }
    }

    fn visit_call(&mut self, call: &CallExpression<'a>) {
        let Some((role, table_source)) = classify_js_call(call, self.source) else {
            return;
        };

        let title = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .and_then(extract_static_string);

        match role {
            JsCallRole::Suite | JsCallRole::SuiteEach => {
                let Some(title) = title else {
                    return;
                };
                self.ancestors.push(title);
                if role == JsCallRole::SuiteEach {
                    self.ancestor_tables.push(table_source.unwrap_or_default());
                }
                if let Some(cb) = call.arguments.get(1).and_then(Argument::as_expression) {
                    self.visit_callback_body(cb);
                }
                if role == JsCallRole::SuiteEach {
                    self.ancestor_tables.pop();
                }
                self.ancestors.pop();
            }
            JsCallRole::Case => {
                let Some(title) = title else {
                    return;
                };
                let span = call.span();
                let snippet = self
                    .source
                    .get(span.start as usize..span.end as usize)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                if !self.ancestor_tables.is_empty() {
                    self.snapshot.parameterized.push(JsParameterizedDef {
                        ancestors: self.ancestors.clone(),
                        title_pattern: title,
                        table_source: self.ancestor_tables.join("\n"),
                        body_source: snippet,
                    });
                    return;
                }
                let mut segments = self.ancestors.clone();
                segments.push(title);
                let base_key = segments.join("::");
                let entry = self.seen_static.entry(base_key.clone()).or_insert(0);
                *entry += 1;
                let case_key = if *entry == 1 {
                    base_key
                } else {
                    format!("{base_key}#{}", *entry)
                };
                self.snapshot.static_cases.insert(case_key, snippet);
            }
            JsCallRole::CaseEach => {
                let Some(title_pattern) = title else {
                    return;
                };
                let body_source = call.arguments.get(1).map_or_default(|arg| {
                    let span = arg.span();
                    self.source
                        .get(span.start as usize..span.end as usize)
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                });
                let mut combined_table = self.ancestor_tables.join("\n");
                if let Some(own_table) = table_source {
                    if !combined_table.is_empty() {
                        combined_table.push('\n');
                    }
                    combined_table.push_str(&own_table);
                }
                self.snapshot.parameterized.push(JsParameterizedDef {
                    ancestors: self.ancestors.clone(),
                    title_pattern,
                    table_source: combined_table,
                    body_source,
                });
            }
        }
    }

    fn visit_callback_body(&mut self, expr: &Expression<'a>) {
        match expr {
            Expression::ArrowFunctionExpression(arrow) => {
                self.visit_function_body(&arrow.body);
            }
            Expression::FunctionExpression(func) => {
                if let Some(body) = &func.body {
                    self.visit_function_body(body);
                }
            }
            Expression::ParenthesizedExpression(paren) => {
                self.visit_callback_body(&paren.expression);
            }
            _ => {}
        }
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.visit_statements(&body.statements);
    }
}

fn classify_js_call(
    call: &CallExpression<'_>,
    source: &str,
) -> Option<(JsCallRole, Option<String>)> {
    match &call.callee {
        Expression::CallExpression(inner) => {
            let chain = member_chain(&inner.callee)?;
            let role = classify_each_chain(&chain)?;
            let table_span = inner.span();
            let table_source = source
                .get(table_span.start as usize..table_span.end as usize)
                .map(|s| s.trim().to_owned());
            Some((role, table_source))
        }
        Expression::TaggedTemplateExpression(tagged) => {
            let chain = member_chain(&tagged.tag)?;
            let role = classify_each_chain(&chain)?;
            let table_span = tagged.span();
            let table_source = source
                .get(table_span.start as usize..table_span.end as usize)
                .map(|s| s.trim().to_owned());
            Some((role, table_source))
        }
        other => {
            let chain = member_chain(other)?;
            let first = chain.first()?.as_str();
            let role = match first {
                "describe" | "fdescribe" | "xdescribe" | "suite" => JsCallRole::Suite,
                "it" | "test" | "fit" | "xit" | "xtest" => JsCallRole::Case,
                _ => return None,
            };
            Some((role, None))
        }
    }
}

fn classify_each_chain(chain: &[String]) -> Option<JsCallRole> {
    let first = chain.first()?.as_str();
    let has_param = chain
        .iter()
        .skip(1)
        .any(|part| matches!(part.as_str(), "each" | "for"));
    if !has_param {
        return None;
    }
    match first {
        "describe" | "fdescribe" | "xdescribe" | "suite" => Some(JsCallRole::SuiteEach),
        "it" | "test" | "fit" | "xit" | "xtest" => Some(JsCallRole::CaseEach),
        _ => None,
    }
}

fn member_chain(expr: &Expression<'_>) -> Option<Vec<String>> {
    match expr {
        Expression::Identifier(ident) => Some(vec![ident.name.as_str().to_owned()]),
        Expression::StaticMemberExpression(member) => {
            let mut chain = member_chain(&member.object)?;
            chain.push(member.property.name.as_str().to_owned());
            Some(chain)
        }
        Expression::ParenthesizedExpression(paren) => member_chain(&paren.expression),
        _ => None,
    }
}

fn extract_static_string(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::StringLiteral(lit) => Some(lit.value.as_str().trim().to_owned()),
        Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() => tpl
            .quasis
            .first()
            .map(|quasi| quasi.value.raw.as_str().trim().to_owned()),
        Expression::ParenthesizedExpression(paren) => extract_static_string(&paren.expression),
        _ => None,
    }
}
