use hcl_edit::{
    expr::{Expression, ObjectKey, Traversal, TraversalOperator},
    structure::{Block, Body},
    visit::{self, Visit},
    Span,
};
use std::{collections::BTreeSet, ops::Range};

#[derive(Clone, Default)]
pub(super) struct Fact {
    pub kind: &'static str,
    pub address: String,
    pub file: String,
    pub span: Range<usize>,
    pub source: Option<String>,
    pub unknown: BTreeSet<&'static str>,
    pub actions: BTreeSet<&'static str>,
    pub effect: Option<&'static str>,
    pub links: Vec<(&'static str, String)>,
    relation: Option<&'static str>,
}

impl Fact {
    fn new(file: &str, kind: &'static str, address: String, node: &impl Span) -> Option<Self> {
        Some(Self {
            kind,
            address,
            file: file.to_owned(),
            span: node.span()?,
            ..Self::default()
        })
    }
}

impl Visit for Fact {
    fn visit_block(&mut self, b: &Block) {
        if b.ident.as_str() == "dynamic" {
            self.unknown.insert("dynamic");
        }
        visit::visit_block(self, b);
    }
    fn visit_expr(&mut self, e: &Expression) {
        match e {
            Expression::Conditional(c) => {
                self.unknown.insert("conditional");
                let relation = self.relation.take();
                self.visit_expr(&c.cond_expr);
                self.relation = relation;
                self.visit_expr(&c.true_expr);
                self.visit_expr(&c.false_expr);
                return;
            }
            Expression::FuncCall(_) | Expression::ForExpr(_) => {
                self.unknown.insert("computed");
            }
            _ => {}
        }
        visit::visit_expr(self, e);
    }
    fn visit_traversal(&mut self, t: &Traversal) {
        let mut attrs = Vec::new();
        for op in &t.operators {
            if let TraversalOperator::GetAttr(a) = op.value() {
                attrs.push(a.as_str());
            } else {
                self.unknown.insert("indexed");
            }
        }
        if let (Some(root), [name, rest @ ..]) = (t.expr.as_variable(), attrs.as_slice()) {
            let target = match (root.as_str(), rest) {
                ("data", [resource, ..]) => format!("data.{name}.{resource}"),
                ("module", [output, ..]) => format!("module.{name}.output.{output}"),
                (r, _) => format!("{r}.{name}"),
            };
            self.links
                .push((self.relation.unwrap_or("references"), target));
        } else {
            self.unknown.insert("unresolved");
        }
        visit::visit_traversal(self, t);
    }
}

fn field<'a>(expr: &'a Expression, name: &str) -> Option<&'a Expression> {
    expr.as_object()?.iter().find_map(|(k, v)| {
        let key = match k {
            ObjectKey::Ident(i) => i.as_str(),
            ObjectKey::Expression(e) => e.as_str()?,
        };
        (key == name).then(|| v.expr())
    })
}

fn items(e: &Expression) -> Vec<&Expression> {
    e.as_array().map_or_else(|| vec![e], |a| a.iter().collect())
}

fn statements(policy: &Expression, owner: &mut Fact, facts: &mut Vec<Fact>) -> Option<()> {
    let doc = policy
        .as_func_call()
        .filter(|f| f.name.name.as_str() == "jsonencode")?
        .args
        .iter()
        .next()?;
    for (i, s) in items(field(doc, "Statement")?).into_iter().enumerate() {
        let mut statement = Fact::new(
            &owner.file,
            "statement",
            format!("{}.statement.{i}", owner.address),
            s,
        )?;
        owner
            .links
            .push(("has_statement", statement.address.clone()));
        statement.effect = match field(s, "Effect").and_then(Expression::as_str) {
            Some("Allow") => Some("Allow"),
            Some("Deny") => Some("Deny"),
            _ => {
                statement.unknown.insert("unresolved");
                None
            }
        };
        if let Some(condition) = field(s, "Condition") {
            statement.visit_expr(condition);
            statement.unknown.insert("conditional");
        }
        if let Some(actions) = field(s, "Action") {
            for action in items(actions) {
                if let Some(known) = [
                    "kms:Sign",
                    "kms:Verify",
                    "kms:Decrypt",
                    "kms:Encrypt",
                    "kms:DescribeKey",
                    "kms:GetPublicKey",
                    "kms:*",
                    "*",
                ]
                .into_iter()
                .find(|a| Some(*a) == action.as_str())
                {
                    statement.actions.insert(known);
                } else {
                    statement.visit_expr(action);
                    statement.unknown.insert("unresolved");
                }
            }
        } else {
            statement.unknown.insert("unresolved");
        }
        statement.relation = Some("policy_resource");
        if let Some(resource) = field(s, "Resource") {
            let before = statement.links.len();
            statement.visit_expr(resource);
            if statement.links.len() == before {
                statement.unknown.insert("unresolved");
            }
        } else {
            statement.unknown.insert("unresolved");
        }
        facts.push(statement);
    }
    Some(())
}

fn label(block: &Block, index: usize) -> Option<&str> {
    let s = block.labels.get(index)?.as_str();
    (!s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)))
    .then_some(s)
}

pub(super) fn file(path: &str, text: &str) -> Option<Vec<Fact>> {
    let body = text.parse::<Body>().ok()?;
    if body.attributes().next().is_some() {
        return None;
    }
    let mut facts = Vec::new();
    for b in body.blocks() {
        let (kind, address) = match b.ident.as_str() {
            "locals" => {
                for a in b.body.attributes() {
                    let mut f = Fact::new(path, "local", format!("local.{}", a.key.as_str()), a)?;
                    f.visit_expr(&a.value);
                    facts.push(f);
                }
                continue;
            }
            "terraform" => continue,
            "resource" => ("resource", format!("{}.{}", label(b, 0)?, label(b, 1)?)),
            "data" => ("data", format!("data.{}.{}", label(b, 0)?, label(b, 1)?)),
            "variable" => ("variable", format!("var.{}", label(b, 0)?)),
            "module" => ("module", format!("module.{}", label(b, 0)?)),
            "output" => ("output", format!("output.{}", label(b, 0)?)),
            "provider" => ("provider", format!("provider.{}", label(b, 0)?)),
            _ => return None,
        };
        let mut f = Fact::new(path, kind, address, b)?;
        if kind == "provider" {
            if let Some(alias) = b.body.get_attribute("alias") {
                let name = alias.value.as_str()?;
                if !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                {
                    return None;
                }
                f.address.push('.');
                f.address.push_str(name);
            }
        }
        for a in b.body.attributes() {
            f.relation = None;
            let key = a.key.as_str();
            match (kind, key) {
                (_, "provider") => {
                    let target = match &a.value {
                        Expression::Variable(v) => Some(v.as_str().to_owned()),
                        Expression::Traversal(t) => {
                            t.expr
                                .as_variable()
                                .and_then(|v| match t.operators.as_slice() {
                                    [op] => match op.value() {
                                        TraversalOperator::GetAttr(attr) => {
                                            Some(format!("{}.{}", v.as_str(), attr.as_str()))
                                        }
                                        _ => None,
                                    },
                                    _ => None,
                                })
                        }
                        _ => None,
                    };
                    if let Some(t) = target {
                        f.links.push(("references", format!("provider.{t}")));
                    } else {
                        f.unknown.insert("unresolved");
                    }
                    continue;
                }
                ("module", "source") => {
                    f.source = a.value.as_str().map(str::to_owned);
                    continue;
                }
                (_, "for_each" | "count") => {
                    f.unknown.insert("expansion");
                }
                ("module", k) if !matches!(k, "version" | "providers" | "depends_on") => {
                    let mut input =
                        Fact::new(path, "input", format!("{}.input.{k}", f.address), a)?;
                    input.visit_expr(&a.value);
                    input
                        .links
                        .push(("receives_input", format!("{}.var.{k}", f.address)));
                    f.links.push(("module_input", input.address.clone()));
                    facts.push(input);
                    continue;
                }
                (_, "policy") if f.address.starts_with("aws_iam_role_policy.") => {
                    if statements(&a.value, &mut f, &mut facts).is_none() {
                        f.unknown.insert("unresolved");
                        f.visit_expr(&a.value);
                    }
                    continue;
                }
                _ => {}
            }
            f.relation = match key {
                "task_role_arn" => Some("task_role"),
                "role" if f.address.starts_with("aws_iam_role_policy.") => Some("has_policy"),
                "security_group_id" | "vpc_security_group_ids" | "security_groups" => {
                    Some("security_group")
                }
                _ => None,
            };
            let before = f.links.len();
            f.visit_expr(&a.value);
            if f.relation.is_some() && f.links.len() == before {
                f.unknown.insert("unresolved");
            }
        }
        f.relation = None;
        for child in b.body.blocks() {
            f.visit_block(child);
        }
        facts.push(f);
    }
    Some(facts)
}
