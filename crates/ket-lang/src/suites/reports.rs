//! Machine-readable test report invocation and parsing for Vitest, Jest, and pytest.

use super::Runner;
use crate::WitnessExecOutput;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

/// Outcome of an individual test case extracted from a runner report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseOutcome {
    Passed,
    Failed,
    Error,
    TimedOut,
    Skipped,
}

/// Normalized result for one test case with a stable suite-relative case ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseResult {
    pub id: String,
    pub case_key: String,
    pub group: String,
    pub display_name: String,
    pub outcome: CaseOutcome,
    pub detail: Option<String>,
}

/// Parsed per-case results for one suite execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuiteReport {
    pub cases: Vec<CaseResult>,
    pub suite_errors: Vec<String>,
}

impl SuiteReport {
    pub(super) fn case_by_id(&self, id: &str) -> Option<&CaseResult> {
        self.cases.iter().find(|case| case.id == id)
    }
}

/// Distinct failure modes when collecting or parsing a runner report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum SuiteReportError {
    MissingReport(String),
    InvalidReport(String),
    TimedOut(String),
    CollectionFailure(String),
    RunnerError(String),
}

impl fmt::Display for SuiteReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingReport(msg) => write!(f, "Missing test report: {msg}"),
            Self::InvalidReport(msg) => write!(f, "Invalid test report: {msg}"),
            Self::TimedOut(msg) => write!(f, "Test timed out: {msg}"),
            Self::CollectionFailure(msg) => write!(f, "Collection failure: {msg}"),
            Self::RunnerError(msg) => write!(f, "Runner error: {msg}"),
        }
    }
}

pub(super) const fn report_file_name(runner: Runner) -> &'static str {
    match runner {
        Runner::Vitest | Runner::Jest => "report.json",
        Runner::Pytest => "report.xml",
        Runner::Cargo => "report.txt",
    }
}

pub(super) fn command_with_report_args(
    runner: Runner,
    command: &[String],
    report_path: &Path,
    selector: &str,
) -> Result<(String, Vec<String>), String> {
    let (program, base_args) = command.split_first().ok_or("Missing test command")?;
    let report = report_path.to_string_lossy().into_owned();
    let extra: Vec<String> = match runner {
        Runner::Vitest => vec!["--reporter=json".into(), format!("--outputFile={report}")],
        Runner::Jest => vec!["--json".into(), format!("--outputFile={report}")],
        Runner::Pytest => vec![format!("--junitxml={report}")],
        Runner::Cargo => vec![],
    };
    let mut args = Vec::with_capacity(base_args.len() + extra.len() + 1);
    if let Some(pos) = base_args.iter().position(|arg| arg == "--") {
        args.extend(base_args[..pos].iter().cloned());
        args.extend(extra);
        args.extend(base_args[pos..].iter().cloned());
    } else {
        args.extend(base_args.iter().cloned());
        args.extend(extra);
    }
    args.push(selector.to_owned());
    Ok((program.clone(), args))
}

pub(super) fn parse_runner_report(
    runner: Runner,
    suite_path: &str,
    report_path: &Path,
    output: &WitnessExecOutput,
) -> Result<SuiteReport, SuiteReportError> {
    if output.timed_out {
        return Err(SuiteReportError::TimedOut(format!(
            "{runner:?} {suite_path}: {}",
            output.status_desc
        )));
    }
    let raw = match std::fs::read_to_string(report_path) {
        Ok(content) => content,
        Err(err) => {
            if runner == Runner::Pytest {
                if let Some(classified) = classify_pytest_exit_without_report(suite_path, output) {
                    return Err(classified);
                }
            }
            if let Some(code) = output.exit_code {
                if !matches!(code, 0 | 1) {
                    return Err(SuiteReportError::RunnerError(format!(
                        "{runner:?} {suite_path} exited with code {code} without writing report ({err}): {}",
                        summarize_output(output)
                    )));
                }
            }
            return Err(SuiteReportError::MissingReport(format!(
                "{runner:?} {suite_path} did not write {}: {err} ({})",
                report_path.display(),
                summarize_output(output)
            )));
        }
    };
    if raw.trim().is_empty() {
        return Err(SuiteReportError::InvalidReport(format!(
            "{runner:?} {suite_path} wrote an empty report file"
        )));
    }
    match runner {
        Runner::Vitest | Runner::Jest => parse_js_json_report(runner, suite_path, &raw, output),
        Runner::Pytest => parse_pytest_junit_report(suite_path, &raw, output),
        Runner::Cargo => Err(SuiteReportError::InvalidReport(
            "Cargo does not use external report files".into(),
        )),
    }
}

fn classify_pytest_exit_without_report(
    suite_path: &str,
    output: &WitnessExecOutput,
) -> Option<SuiteReportError> {
    match output.exit_code {
        Some(2) => Some(SuiteReportError::CollectionFailure(format!(
            "Pytest {suite_path} failed during collection or was interrupted (exit 2): {}",
            summarize_output(output)
        ))),
        Some(5) => Some(SuiteReportError::CollectionFailure(format!(
            "Pytest {suite_path} collected no tests (exit 5): {}",
            summarize_output(output)
        ))),
        Some(code @ (3 | 4)) => Some(SuiteReportError::RunnerError(format!(
            "Pytest {suite_path} exited with error code {code}: {}",
            summarize_output(output)
        ))),
        _ => None,
    }
}

fn summarize_output(output: &WitnessExecOutput) -> String {
    let combined = format!("{}{}", output.stderr.trim(), output.stdout.trim());
    let trimmed = combined.trim();
    if trimmed.is_empty() {
        output.status_desc.clone()
    } else if trimmed.chars().count() > 400 {
        let prefix: String = trimmed.chars().take(400).collect();
        format!("{prefix}...")
    } else {
        trimmed.to_owned()
    }
}

fn is_timeout_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("test timed out")
        || lower.contains("hook timed out")
        || lower.contains("exceeded timeout of")
        || lower.contains("timeout - async callback was not invoked")
        || lower.contains("timed out in ")
        || lower.contains("failed: timeout")
        || lower.contains("timeout >")
}

fn is_hook_error_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("beforeall hook")
        || lower.contains("afterall hook")
        || lower.contains("beforeeach hook")
        || lower.contains("aftereach hook")
        || lower.contains("\"beforeall\" hook")
        || lower.contains("\"afterall\" hook")
        || lower.contains("\"beforeeach\" hook")
        || lower.contains("\"aftereach\" hook")
        || lower.contains("failed on setup")
        || lower.contains("failed on teardown")
        || lower.contains("test suite failed to run")
}

fn is_collection_error_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("collection failure")
        || lower.contains("error collecting")
        || lower.contains("test suite failed to run")
        || lower.contains("failed to load url")
        || lower.contains("cannot find module")
        || lower.contains("syntaxerror")
        || lower.contains("importerror")
        || lower.contains("modulenotfounderror")
        || lower.contains("indentationerror")
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsJsonReport {
    #[serde(default)]
    num_runtime_error_test_suites: u64,
    #[serde(default)]
    num_failed_test_suites: u64,
    #[serde(default)]
    success: Option<bool>,
    #[serde(default)]
    test_results: Vec<JsFileResult>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsFileResult {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    assertion_results: Vec<JsAssertionResult>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsAssertionResult {
    #[serde(default)]
    ancestor_titles: Vec<String>,
    #[serde(default)]
    full_name: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    failure_messages: Vec<String>,
}

fn disambiguate(counts: &mut BTreeMap<String, usize>, base: &str) -> String {
    let entry = counts.entry(base.to_owned()).or_insert(0);
    *entry += 1;
    if *entry == 1 {
        base.to_owned()
    } else {
        format!("{base}#{}", *entry)
    }
}

/// Parse a Vitest or Jest JSON report into normalized per-case outcomes.
pub fn parse_js_json_report(
    runner: Runner,
    suite_path: &str,
    raw: &str,
    output: &WitnessExecOutput,
) -> Result<SuiteReport, SuiteReportError> {
    let report: JsJsonReport = serde_json::from_str(raw).map_err(|err| {
        SuiteReportError::InvalidReport(format!(
            "{runner:?} {suite_path} JSON parse error: {err}"
        ))
    })?;

    if report.num_runtime_error_test_suites > 0 {
        let detail = report
            .test_results
            .iter()
            .filter(|file| !file.message.trim().is_empty())
            .map(|file| file.message.trim())
            .collect::<Vec<_>>()
            .join("\n");
        let msg = if detail.is_empty() {
            summarize_output(output)
        } else {
            detail
        };
        return Err(SuiteReportError::CollectionFailure(format!(
            "{runner:?} {suite_path} runtime/collection failure: {msg}"
        )));
    }

    let mut cases = Vec::new();
    let mut suite_errors = Vec::new();
    let mut seen_keys = BTreeMap::new();

    for file in &report.test_results {
        if file.assertion_results.is_empty() {
            if file.status.eq_ignore_ascii_case("failed") || !file.message.trim().is_empty() {
                let msg = if file.message.trim().is_empty() {
                    summarize_output(output)
                } else {
                    file.message.trim().to_owned()
                };
                if is_timeout_message(&msg) {
                    return Err(SuiteReportError::TimedOut(format!(
                        "{runner:?} {suite_path}: {msg}"
                    )));
                }
                return Err(SuiteReportError::CollectionFailure(format!(
                    "{runner:?} {suite_path} failed without running assertions: {msg}"
                )));
            }
            continue;
        }

        let mut file_has_non_pass = false;
        for assertion in &file.assertion_results {
            let mut segments: Vec<&str> = assertion
                .ancestor_titles
                .iter()
                .map(String::as_str)
                .map(str::trim)
                .filter(|segment| !segment.is_empty())
                .collect();
            let title = assertion.title.trim();
            if !title.is_empty() {
                segments.push(title);
            }
            if segments.is_empty() {
                let full = assertion.full_name.trim();
                if full.is_empty() {
                    return Err(SuiteReportError::InvalidReport(format!(
                        "{runner:?} {suite_path} contains a test case without title or fullName"
                    )));
                }
                segments.push(full);
            }
            let base_key = segments.join("::");
            let case_key = disambiguate(&mut seen_keys, &base_key);
            let detail_text = assertion
                .failure_messages
                .iter()
                .map(String::as_str)
                .map(str::trim)
                .filter(|msg| !msg.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            let detail = (!detail_text.is_empty()).then_some(detail_text);

            let status_lower = assertion.status.trim().to_ascii_lowercase();
            let outcome = match status_lower.as_str() {
                "passed" => CaseOutcome::Passed,
                "pending" | "skipped" | "todo" | "disabled" => CaseOutcome::Skipped,
                "error" => {
                    if detail.as_deref().is_some_and(is_timeout_message) {
                        CaseOutcome::TimedOut
                    } else {
                        CaseOutcome::Error
                    }
                }
                "failed" => {
                    if detail.as_deref().is_some_and(is_timeout_message) {
                        CaseOutcome::TimedOut
                    } else if detail.as_deref().is_some_and(is_hook_error_message) {
                        CaseOutcome::Error
                    } else {
                        CaseOutcome::Failed
                    }
                }
                other => {
                    return Err(SuiteReportError::InvalidReport(format!(
                        "{runner:?} {suite_path} reported unknown case status '{other}'"
                    )));
                }
            };
            if matches!(
                outcome,
                CaseOutcome::Failed | CaseOutcome::Error | CaseOutcome::TimedOut
            ) {
                file_has_non_pass = true;
            }
            cases.push(CaseResult {
                id: format!("suite:{suite_path}:{case_key}"),
                group: base_key,
                display_name: format!("{runner:?} {suite_path}::{case_key}"),
                case_key,
                outcome,
                detail,
            });
        }

        if file.status.eq_ignore_ascii_case("failed") && !file_has_non_pass {
            let msg = if file.message.trim().is_empty() {
                "Test suite failed despite no failing assertions".to_owned()
            } else {
                file.message.trim().to_owned()
            };
            if is_timeout_message(&msg) {
                return Err(SuiteReportError::TimedOut(format!(
                    "{runner:?} {suite_path}: {msg}"
                )));
            }
            suite_errors.push(msg);
        }
    }

    if cases.is_empty() {
        if report.num_failed_test_suites > 0 || report.success == Some(false) || !output.success {
            return Err(SuiteReportError::CollectionFailure(format!(
                "{runner:?} {suite_path} collected no test cases: {}",
                summarize_output(output)
            )));
        }
        return Err(SuiteReportError::CollectionFailure(format!(
            "{runner:?} {suite_path} collected zero test cases"
        )));
    }

    validate_runner_exit_consistency(runner, suite_path, output, report.success, &cases, &suite_errors)?;
    Ok(SuiteReport {
        cases,
        suite_errors,
    })
}

fn validate_runner_exit_consistency(
    runner: Runner,
    suite_path: &str,
    output: &WitnessExecOutput,
    report_success: Option<bool>,
    cases: &[CaseResult],
    suite_errors: &[String],
) -> Result<(), SuiteReportError> {
    if let Some(code) = output.exit_code {
        if !matches!(code, 0 | 1) {
            return Err(SuiteReportError::RunnerError(format!(
                "{runner:?} {suite_path} exited with unexpected code {code}: {}",
                summarize_output(output)
            )));
        }
    } else {
        return Err(SuiteReportError::RunnerError(format!(
            "{runner:?} {suite_path} terminated without exit code: {}",
            output.status_desc
        )));
    }

    let any_problem = !suite_errors.is_empty()
        || cases.iter().any(|case| {
            matches!(
                case.outcome,
                CaseOutcome::Failed | CaseOutcome::Error | CaseOutcome::TimedOut
            )
        });

    if !output.success && !any_problem {
        return Err(SuiteReportError::RunnerError(format!(
            "{runner:?} {suite_path} exited non-zero ({}) with no failing or errored cases in report: {}",
            output.status_desc,
            summarize_output(output)
        )));
    }
    if output.success && (any_problem || report_success == Some(false)) {
        return Err(SuiteReportError::InvalidReport(format!(
            "{runner:?} {suite_path} exited 0 but report indicates failures"
        )));
    }
    Ok(())
}

/// Parse a pytest `JUnit` XML report into normalized per-case outcomes.
pub fn parse_pytest_junit_report(
    suite_path: &str,
    raw: &str,
    output: &WitnessExecOutput,
) -> Result<SuiteReport, SuiteReportError> {
    let doc = XmlParser::new(raw).parse_root().map_err(|err| {
        SuiteReportError::InvalidReport(format!("Pytest {suite_path} XML parse error: {err}"))
    })?;

    let mut testcases = Vec::new();
    let mut declared_errors = 0u64;
    collect_junit_testcases(&doc, &mut testcases, &mut declared_errors)?;

    let mut cases = Vec::new();
    let mut suite_errors = Vec::new();
    let mut seen_keys = BTreeMap::new();

    for node in testcases {
        let classname = node.attr("classname").unwrap_or_default().trim();
        let raw_name = node.attr("name").unwrap_or_default().trim();
        if raw_name.is_empty() {
            return Err(SuiteReportError::InvalidReport(format!(
                "Pytest {suite_path} XML contains a <testcase> without a name attribute"
            )));
        }

        let error_elem = node.child("error");
        let failure_elem = node.child("failure");
        let skipped_elem = node.child("skipped");

        if let Some(err_node) = error_elem {
            let detail = format_junit_detail(err_node);
            if is_collection_error_message(&detail)
                || (classname.is_empty() && output.exit_code == Some(2))
            {
                return Err(SuiteReportError::CollectionFailure(format!(
                    "Pytest {suite_path} collection failure: {detail}"
                )));
            }
        }

        let class_part = normalize_pytest_classname(suite_path, classname);
        let base_key = if class_part.is_empty() {
            raw_name.to_owned()
        } else {
            format!("{class_part}::{raw_name}")
        };
        let case_key = disambiguate(&mut seen_keys, &base_key);
        let param_base = raw_name.split('[').next().unwrap_or(raw_name);
        let group = if class_part.is_empty() {
            param_base.to_owned()
        } else {
            format!("{class_part}::{param_base}")
        };

        let (outcome, detail) = if let Some(err_node) = error_elem {
            let text = format_junit_detail(err_node);
            if is_timeout_message(&text) {
                (CaseOutcome::TimedOut, Some(text))
            } else {
                (CaseOutcome::Error, Some(text))
            }
        } else if let Some(fail_node) = failure_elem {
            let text = format_junit_detail(fail_node);
            if is_timeout_message(&text) {
                (CaseOutcome::TimedOut, Some(text))
            } else {
                (CaseOutcome::Failed, Some(text))
            }
        } else if let Some(skip_node) = skipped_elem {
            (CaseOutcome::Skipped, Some(format_junit_detail(skip_node)))
        } else {
            (CaseOutcome::Passed, None)
        };

        cases.push(CaseResult {
            id: format!("suite:{suite_path}:{case_key}"),
            group,
            display_name: format!("Pytest {suite_path}::{case_key}"),
            case_key,
            outcome,
            detail,
        });
    }

    if output.exit_code == Some(2) {
        return Err(SuiteReportError::CollectionFailure(format!(
            "Pytest {suite_path} failed during collection or was interrupted (exit 2): {}",
            summarize_output(output)
        )));
    }
    if output.exit_code == Some(5) || cases.is_empty() {
        return Err(SuiteReportError::CollectionFailure(format!(
            "Pytest {suite_path} collected no test cases: {}",
            summarize_output(output)
        )));
    }

    let counted_errors = cases
        .iter()
        .filter(|case| matches!(case.outcome, CaseOutcome::Error | CaseOutcome::TimedOut))
        .count() as u64;
    if declared_errors > counted_errors {
        suite_errors.push(format!(
            "Pytest {suite_path} reported {declared_errors} suite error(s)"
        ));
    }

    validate_runner_exit_consistency(Runner::Pytest, suite_path, output, None, &cases, &suite_errors)?;
    Ok(SuiteReport {
        cases,
        suite_errors,
    })
}

fn normalize_pytest_classname(suite_path: &str, classname: &str) -> String {
    if classname.is_empty() {
        return String::new();
    }
    let trimmed = suite_path
        .strip_prefix("./")
        .unwrap_or(suite_path)
        .trim_end_matches(".py");
    let full_module = trimmed.replace('/', ".");
    let stem = trimmed.rsplit('/').next().unwrap_or(trimmed);

    if classname == full_module || classname == stem {
        return String::new();
    }
    if let Some(rest) = classname.strip_prefix(&format!("{full_module}.")) {
        return rest.replace('.', "::");
    }
    if let Some(rest) = classname.strip_prefix(&format!("{stem}.")) {
        return rest.replace('.', "::");
    }
    if classname.ends_with(&format!(".{stem}")) {
        return String::new();
    }
    if let Some((_, rest)) = classname.split_once(&format!(".{stem}.")) {
        return rest.replace('.', "::");
    }
    classname.replace('.', "::")
}

fn format_junit_detail(elem: &XmlElement) -> String {
    let mut parts = Vec::new();
    if let Some(kind) = elem.attr("type").map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(kind.to_owned());
    }
    if let Some(msg) = elem
        .attr("message")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(msg.to_owned());
    }
    let body = elem.text.trim();
    if !body.is_empty() && !parts.iter().any(|p| p == body) {
        parts.push(body.to_owned());
    }
    if parts.is_empty() {
        elem.name.clone()
    } else {
        parts.join(": ")
    }
}

fn collect_junit_testcases<'a>(
    elem: &'a XmlElement,
    out: &mut Vec<&'a XmlElement>,
    declared_errors: &mut u64,
) -> Result<(), SuiteReportError> {
    match elem.name.as_str() {
        "testsuites" => {
            for child in &elem.children {
                collect_junit_testcases(child, out, declared_errors)?;
            }
            Ok(())
        }
        "testsuite" => {
            if let Some(err_count) = elem
                .attr("errors")
                .and_then(|val| val.trim().parse::<u64>().ok())
            {
                *declared_errors += err_count;
            }
            for child in &elem.children {
                match child.name.as_str() {
                    "testcase" => out.push(child),
                    "testsuite" => collect_junit_testcases(child, out, declared_errors)?,
                    _ => {}
                }
            }
            Ok(())
        }
        other => Err(SuiteReportError::InvalidReport(format!(
            "Expected JUnit <testsuites> or <testsuite> root element, found <{other}>"
        ))),
    }
}

#[derive(Debug)]
struct XmlElement {
    name: String,
    attrs: BTreeMap<String, String>,
    children: Vec<Self>,
    text: String,
}

impl XmlElement {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.get(key).map(String::as_str)
    }

    fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|child| child.name == name)
    }
}

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn skip_misc(&mut self) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<!--") {
                let end = self
                    .rest()
                    .find("-->")
                    .ok_or("Unterminated XML comment")?;
                self.pos += end + 3;
            } else if self.rest().starts_with("<?") {
                let end = self
                    .rest()
                    .find("?>")
                    .ok_or("Unterminated XML processing instruction")?;
                self.pos += end + 2;
            } else if self.rest().starts_with("<!DOCTYPE") {
                let end = self
                    .rest()
                    .find('>')
                    .ok_or("Unterminated XML DOCTYPE")?;
                self.pos += end + 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<XmlElement, String> {
        if self.rest().starts_with('\u{feff}') {
            self.pos += '\u{feff}'.len_utf8();
        }
        self.skip_misc()?;
        let elem = self.parse_element()?;
        self.skip_misc()?;
        if !self.rest().is_empty() {
            return Err("Unexpected trailing content after root XML element".into());
        }
        Ok(elem)
    }

    fn parse_name(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            let preview: String = self.rest().chars().take(20).collect();
            return Err(format!("Expected XML identifier near '{preview}'"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_attr_value(&mut self) -> Result<String, String> {
        let quote = self
            .rest()
            .chars()
            .next()
            .filter(|ch| matches!(ch, '"' | '\''))
            .ok_or("Expected quoted XML attribute value")?;
        self.pos += quote.len_utf8();
        let start = self.pos;
        let end = self
            .rest()
            .find(quote)
            .ok_or("Unterminated XML attribute value")?;
        let raw = &self.src[start..start + end];
        self.pos = start + end + quote.len_utf8();
        unescape_xml(raw)
    }

    fn parse_element(&mut self) -> Result<XmlElement, String> {
        if !self.rest().starts_with('<') {
            return Err("Expected '<' to start XML element".into());
        }
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attrs = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Ok(XmlElement {
                    name,
                    attrs,
                    children: Vec::new(),
                    text: String::new(),
                });
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break;
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(format!("Expected '=' after XML attribute '{attr_name}'"));
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_attr_value()?;
            attrs.insert(attr_name, value);
        }

        let mut children = Vec::new();
        let mut text = String::new();
        loop {
            if self.rest().is_empty() {
                return Err(format!("Unclosed XML element <{name}>"));
            }
            if self.rest().starts_with("</") {
                self.pos += 2;
                let close_name = self.parse_name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return Err(format!("Expected '>' closing </{close_name}>"));
                }
                self.pos += 1;
                if close_name != name {
                    return Err(format!(
                        "Mismatched closing XML tag </{close_name}> for <{name}>"
                    ));
                }
                break;
            }
            if self.rest().starts_with("<!--") {
                let end = self
                    .rest()
                    .find("-->")
                    .ok_or("Unterminated XML comment")?;
                self.pos += end + 3;
            } else if self.rest().starts_with("<![CDATA[") {
                self.pos += 9;
                let end = self
                    .rest()
                    .find("]]>")
                    .ok_or("Unterminated XML CDATA section")?;
                text.push_str(&self.rest()[..end]);
                self.pos += end + 3;
            } else if self.rest().starts_with('<') {
                children.push(self.parse_element()?);
            } else {
                let next_tag = self.rest().find('<').unwrap_or_else(|| self.rest().len());
                let chunk = &self.rest()[..next_tag];
                text.push_str(&unescape_xml(chunk)?);
                self.pos += next_tag;
            }
        }

        Ok(XmlElement {
            name,
            attrs,
            children,
            text,
        })
    }
}

fn unescape_xml(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            return Err("Unterminated XML entity reference".into());
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                let code = u32::from_str_radix(&num[2..], 16)
                    .map_err(|_| format!("Invalid hex XML entity '&{entity};'"))?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| format!("Invalid Unicode code point '&{entity};'"))?;
                out.push(ch);
            }
            num if num.starts_with('#') => {
                let code = num[1..]
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid decimal XML entity '&{entity};'"))?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| format!("Invalid Unicode code point '&{entity};'"))?;
                out.push(ch);
            }
            other => return Err(format!("Unknown XML entity '&{other};'")),
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}
