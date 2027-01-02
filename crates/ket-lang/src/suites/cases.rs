//! Static per-case source extraction and red-to-green evidence evaluation for JS, TS, and Python suites.

use super::reports::{CaseOutcome, CaseResult, SuiteReport};
use super::Runner;
use ket_core::WitnessResult;
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Deserialize, Debug, Clone, PartialEq, Eq)]
struct PythonCaseDef {
    decorators: String,
    body: String,
}

#[derive(serde::Deserialize, Debug, Clone, PartialEq, Eq)]
struct JsParameterizedDef {
    ancestors: Vec<String>,
    title_pattern: String,
    table_source: String,
    body_source: String,
}

#[derive(serde::Deserialize, Debug, Default, Clone, PartialEq, Eq)]
struct JsSuiteSnapshot {
    static_cases: BTreeMap<String, String>,
    parameterized: Vec<JsParameterizedDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequiredGroup {
    pub(crate) name: String,
    pub(crate) case_ids: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct EvidencePlan {
    pub(crate) unchanged: bool,
    pub(crate) required_cases: BTreeSet<String>,
    pub(crate) required_groups: Vec<RequiredGroup>,
    pub(crate) require_any_red: bool,
}

pub(crate) fn build_evidence_plan(
    language: &str,
    suite_path: &str,
    old_source: Option<&str>,
    new_source: &str,
    old_report: Option<&SuiteReport>,
    green_report: &SuiteReport,
) -> EvidencePlan {
    let Some(old_src) = old_source else {
        return EvidencePlan {
            unchanged: false,
            required_cases: green_report.cases.iter().map(|c| c.id.clone()).collect(),
            required_groups: Vec::new(),
            require_any_red: false,
        };
    };

    if old_src == new_source {
        return EvidencePlan {
            unchanged: true,
            ..EvidencePlan::default()
        };
    }

    let Some(old_rep) = old_report else {
        return EvidencePlan {
            unchanged: false,
            required_cases: green_report.cases.iter().map(|c| c.id.clone()).collect(),
            required_groups: Vec::new(),
            require_any_red: false,
        };
    };

    let old_ids: BTreeSet<&str> = old_rep.cases.iter().map(|c| c.id.as_str()).collect();
    let mut required_cases = BTreeSet::new();
    let mut required_groups = Vec::new();

    for case in &green_report.cases {
        if !old_ids.contains(case.id.as_str()) {
            required_cases.insert(case.id.clone());
        }
    }

    if language == "py" {
        collect_python_modifications(
            old_src,
            new_source,
            green_report,
            &mut required_cases,
            &mut required_groups,
        );
    } else if language == "ts" {
        collect_js_modifications(
            suite_path,
            old_src,
            new_source,
            &old_ids,
            green_report,
            &mut required_cases,
            &mut required_groups,
        );
    }

    let require_any_red = required_cases.is_empty() && required_groups.is_empty();
    EvidencePlan {
        unchanged: false,
        required_cases,
        required_groups,
        require_any_red,
    }
}

fn collect_python_modifications(
    old_src: &str,
    new_src: &str,
    green_report: &SuiteReport,
    required_cases: &mut BTreeSet<String>,
    required_groups: &mut Vec<RequiredGroup>,
) {
    let load = |src: &str| {
        crate::official::analyze::<BTreeMap<String, PythonCaseDef>>("py", "cases", "", src)
    };
    let (Ok(old_cases), Ok(new_cases)) = (load(old_src), load(new_src)) else {
        required_cases.extend(green_report.cases.iter().map(|c| c.id.clone()));
        return;
    };

    let mut by_group: BTreeMap<&str, Vec<&CaseResult>> = BTreeMap::new();
    for case in &green_report.cases {
        by_group.entry(case.group.as_str()).or_default().push(case);
    }

    for (group_key, new_def) in &new_cases {
        let Some(group_cases) = by_group.get(group_key.as_str()) else {
            continue;
        };
        let is_param =
            group_cases.len() > 1 || group_cases.iter().any(|case| case.case_key.contains('['));

        match old_cases.get(group_key) {
            None => {
                for case in group_cases {
                    required_cases.insert(case.id.clone());
                }
            }
            Some(old_def) => {
                if old_def.body != new_def.body {
                    if !is_param && group_cases.len() == 1 {
                        required_cases.insert(group_cases[0].id.clone());
                    } else {
                        required_groups.push(RequiredGroup {
                            name: group_key.clone(),
                            case_ids: group_cases.iter().map(|c| c.id.clone()).collect(),
                        });
                    }
                } else if old_def.decorators != new_def.decorators {
                    let has_new_row = group_cases
                        .iter()
                        .any(|case| required_cases.contains(&case.id));
                    if !has_new_row {
                        if !is_param && group_cases.len() == 1 {
                            required_cases.insert(group_cases[0].id.clone());
                        } else {
                            required_groups.push(RequiredGroup {
                                name: group_key.clone(),
                                case_ids: group_cases.iter().map(|c| c.id.clone()).collect(),
                            });
                        }
                    }
                }
            }
        }
    }
}

fn collect_js_modifications(
    suite_path: &str,
    old_src: &str,
    new_src: &str,
    old_ids: &BTreeSet<&str>,
    green_report: &SuiteReport,
    required_cases: &mut BTreeSet<String>,
    required_groups: &mut Vec<RequiredGroup>,
) {
    let load =
        |src: &str| crate::official::analyze::<JsSuiteSnapshot>("ts", "cases", suite_path, src);
    let (Ok(old_snap), Ok(new_snap)) = (load(old_src), load(new_src)) else {
        required_cases.extend(green_report.cases.iter().map(|c| c.id.clone()));
        return;
    };

    for case in &green_report.cases {
        if !old_ids.contains(case.id.as_str()) {
            continue;
        }
        if let Some(new_body) = new_snap.static_cases.get(&case.case_key) {
            if old_snap.static_cases.get(&case.case_key) != Some(new_body) {
                required_cases.insert(case.id.clone());
            }
        }
    }

    for new_spec in &new_snap.parameterized {
        let matched: Vec<&CaseResult> = green_report
            .cases
            .iter()
            .filter(|case| matches_js_spec(new_spec, &case.case_key))
            .collect();
        if matched.is_empty() {
            continue;
        }
        let matching_old = old_snap.parameterized.iter().find(|old_spec| {
            old_spec.ancestors == new_spec.ancestors
                && old_spec.title_pattern == new_spec.title_pattern
        });
        let group_name = if new_spec.ancestors.is_empty() {
            new_spec.title_pattern.clone()
        } else {
            format!(
                "{}::{}",
                new_spec.ancestors.join("::"),
                new_spec.title_pattern
            )
        };
        match matching_old {
            None => {
                for case in matched {
                    required_cases.insert(case.id.clone());
                }
            }
            Some(old_spec) => {
                if old_spec.body_source != new_spec.body_source {
                    required_groups.push(RequiredGroup {
                        name: group_name,
                        case_ids: matched.iter().map(|c| c.id.clone()).collect(),
                    });
                } else if old_spec.table_source != new_spec.table_source {
                    let has_new_row = matched.iter().any(|case| required_cases.contains(&case.id));
                    if !has_new_row {
                        required_groups.push(RequiredGroup {
                            name: group_name,
                            case_ids: matched.iter().map(|c| c.id.clone()).collect(),
                        });
                    }
                }
            }
        }
    }
}

/// Evaluate per-case green and red-to-green evidence according to the computed plan.
pub(crate) fn evaluate_suite_reports(
    runner: Runner,
    suite_path: &str,
    old_report: Option<&SuiteReport>,
    red_report: Option<&SuiteReport>,
    green_report: &SuiteReport,
    plan: &EvidencePlan,
) -> (bool, Vec<WitnessResult>) {
    let mut ok = true;
    let mut results = Vec::new();

    if !green_report.suite_errors.is_empty() {
        ok = false;
        results.push(WitnessResult {
            witness_id: format!("suite:{suite_path}"),
            description: format!("{runner:?} {suite_path}"),
            passed: false,
            error: Some(format!(
                "Suite error on candidate: {}",
                green_report.suite_errors.join("; ")
            )),
            sandbox: None,
            counterexample: None,
        });
    }

    if !plan.unchanged {
        if let Some(red) = red_report {
            if !red.suite_errors.is_empty() {
                ok = false;
                results.push(WitnessResult {
                    witness_id: format!("suite:{suite_path}"),
                    description: format!("{runner:?} {suite_path}"),
                    passed: false,
                    error: Some(format!(
                        "Red-to-green rejected: suite error on the base frontier: {}",
                        red.suite_errors.join("; ")
                    )),
                    sandbox: None,
                    counterexample: None,
                });
                return (ok, results);
            }
        }
    }

    let mut passed_count = 0usize;
    let mut any_skipped = false;

    for green_case in &green_report.cases {
        let is_required = !plan.unchanged && plan.required_cases.contains(&green_case.id);
        let old_outcome = old_report
            .and_then(|rep| rep.case_by_id(&green_case.id))
            .map(|c| c.outcome);

        if is_required {
            let red_case = red_report.and_then(|rep| rep.case_by_id(&green_case.id));
            if let Err(reason) = evaluate_required_red_case(red_case) {
                ok = false;
                results.push(WitnessResult {
                    witness_id: green_case.id.clone(),
                    description: green_case.display_name.clone(),
                    passed: false,
                    error: Some(reason),
                    sandbox: None,
                    counterexample: None,
                });
                continue;
            }
        }

        match green_case.outcome {
            CaseOutcome::Passed => {
                passed_count += 1;
                results.push(WitnessResult {
                    witness_id: green_case.id.clone(),
                    description: green_case.display_name.clone(),
                    passed: true,
                    error: None,
                    sandbox: None,
                    counterexample: None,
                });
            }
            CaseOutcome::Failed => {
                ok = false;
                results.push(WitnessResult {
                    witness_id: green_case.id.clone(),
                    description: green_case.display_name.clone(),
                    passed: false,
                    error: Some(format_case_error("Test failed on candidate", green_case)),
                    sandbox: None,
                    counterexample: None,
                });
            }
            CaseOutcome::Error => {
                ok = false;
                results.push(WitnessResult {
                    witness_id: green_case.id.clone(),
                    description: green_case.display_name.clone(),
                    passed: false,
                    error: Some(format_case_error(
                        "Setup/runtime error on candidate",
                        green_case,
                    )),
                    sandbox: None,
                    counterexample: None,
                });
            }
            CaseOutcome::TimedOut => {
                ok = false;
                results.push(WitnessResult {
                    witness_id: green_case.id.clone(),
                    description: green_case.display_name.clone(),
                    passed: false,
                    error: Some(format_case_error("Test timed out on candidate", green_case)),
                    sandbox: None,
                    counterexample: None,
                });
            }
            CaseOutcome::Skipped => {
                any_skipped = true;
                let allowed_preexisting_skip = (plan.unchanged
                    || (!is_required && old_outcome == Some(CaseOutcome::Skipped)))
                    && old_outcome != Some(CaseOutcome::Passed);
                if !allowed_preexisting_skip {
                    ok = false;
                    results.push(WitnessResult {
                        witness_id: green_case.id.clone(),
                        description: green_case.display_name.clone(),
                        passed: false,
                        error: Some(format_case_error(
                            "Skipped test case cannot satisfy verification",
                            green_case,
                        )),
                        sandbox: None,
                        counterexample: None,
                    });
                }
            }
        }
    }

    if !plan.unchanged {
        if let Some(red) = red_report {
            for group in &plan.required_groups {
                if let Err(reason) = evaluate_required_group(group, red, green_report) {
                    ok = false;
                    results.push(WitnessResult {
                        witness_id: format!("suite:{suite_path}:{}", group.name),
                        description: format!("{runner:?} {suite_path}::{}", group.name),
                        passed: false,
                        error: Some(reason),
                        sandbox: None,
                        counterexample: None,
                    });
                }
            }

            if plan.require_any_red {
                if let Err(reason) = evaluate_changed_suite_fallback(red, green_report) {
                    ok = false;
                    results.push(WitnessResult {
                        witness_id: format!("suite:{suite_path}"),
                        description: format!("{runner:?} {suite_path}"),
                        passed: false,
                        error: Some(reason),
                        sandbox: None,
                        counterexample: None,
                    });
                }
            }
        }
    }

    if passed_count == 0 && ok {
        ok = false;
        let reason = if any_skipped {
            format!("All test cases in {suite_path} were skipped")
        } else {
            format!("No passing test cases reported for {suite_path}")
        };
        results.push(WitnessResult {
            witness_id: format!("suite:{suite_path}"),
            description: format!("{runner:?} {suite_path}"),
            passed: false,
            error: Some(reason),
            sandbox: None,
            counterexample: None,
        });
    }

    (ok, results)
}

fn evaluate_required_red_case(red_case: Option<&CaseResult>) -> Result<(), String> {
    let Some(case) = red_case else {
        return Err("Red-to-green rejected: intended case did not run on the base frontier".into());
    };
    match case.outcome {
        CaseOutcome::Failed => Ok(()),
        CaseOutcome::Passed => {
            Err("Red-to-green rejected: already passes on the base frontier".into())
        }
        CaseOutcome::Skipped => Err(format_case_error(
            "Red-to-green rejected: skipped on the base frontier",
            case,
        )),
        CaseOutcome::TimedOut => Err(format_case_error(
            "Red-to-green rejected: timed out on the base frontier",
            case,
        )),
        CaseOutcome::Error => Err(format_case_error(
            "Red-to-green rejected: errored on the base frontier (not a test failure)",
            case,
        )),
    }
}

fn evaluate_required_group(
    group: &RequiredGroup,
    red_report: &SuiteReport,
    green_report: &SuiteReport,
) -> Result<(), String> {
    let mut saw_red_to_green = false;
    for id in &group.case_ids {
        let Some(red_case) = red_report.case_by_id(id) else {
            return Err(format!(
                "Red-to-green rejected: parameterized case {id} did not run on the base frontier"
            ));
        };
        match red_case.outcome {
            CaseOutcome::Error => {
                return Err(format_case_error(
                    "Red-to-green rejected: parameterized case errored on the base frontier",
                    red_case,
                ));
            }
            CaseOutcome::TimedOut => {
                return Err(format_case_error(
                    "Red-to-green rejected: parameterized case timed out on the base frontier",
                    red_case,
                ));
            }
            CaseOutcome::Failed => {
                if green_report
                    .case_by_id(id)
                    .is_some_and(|c| c.outcome == CaseOutcome::Passed)
                {
                    saw_red_to_green = true;
                }
            }
            CaseOutcome::Passed | CaseOutcome::Skipped => {}
        }
    }
    if saw_red_to_green {
        Ok(())
    } else {
        Err(format!(
            "Red-to-green rejected: modified parameterized suite '{}' already passes on the base frontier",
            group.name
        ))
    }
}

fn evaluate_changed_suite_fallback(
    red_report: &SuiteReport,
    green_report: &SuiteReport,
) -> Result<(), String> {
    for red_case in &red_report.cases {
        match red_case.outcome {
            CaseOutcome::Error => {
                return Err(format_case_error(
                    "Red-to-green rejected: changed suite errored on the base frontier",
                    red_case,
                ));
            }
            CaseOutcome::TimedOut => {
                return Err(format_case_error(
                    "Red-to-green rejected: changed suite timed out on the base frontier",
                    red_case,
                ));
            }
            CaseOutcome::Passed | CaseOutcome::Failed | CaseOutcome::Skipped => {}
        }
    }
    let transitioned = green_report.cases.iter().any(|green_case| {
        green_case.outcome == CaseOutcome::Passed
            && red_report
                .case_by_id(&green_case.id)
                .is_some_and(|red_case| red_case.outcome == CaseOutcome::Failed)
    });
    if transitioned {
        Ok(())
    } else {
        Err("Red-to-green rejected: changed suite already passes on the base frontier".into())
    }
}

fn format_case_error(prefix: &str, case: &CaseResult) -> String {
    match case.detail.as_deref() {
        Some(detail) if !detail.is_empty() => format!("{prefix}: {detail}"),
        _ => prefix.to_owned(),
    }
}

fn strip_duplicate_suffix(segment: &str) -> &str {
    if let Some((head, tail)) = segment.rsplit_once('#') {
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            return head;
        }
    }
    segment
}

fn matches_js_spec(spec: &JsParameterizedDef, case_key: &str) -> bool {
    let segments: Vec<&str> = case_key.split("::").collect();
    if segments.len() != spec.ancestors.len() + 1 {
        return false;
    }
    for (pattern, actual) in spec.ancestors.iter().zip(&segments[..spec.ancestors.len()]) {
        if !matches_js_template(pattern, actual) {
            return false;
        }
    }
    let title = strip_duplicate_suffix(segments[spec.ancestors.len()]);
    matches_js_template(&spec.title_pattern, title)
}

pub(super) fn matches_js_template(pattern: &str, actual: &str) -> bool {
    let mut chunks = Vec::new();
    let mut current = String::new();
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut has_placeholder = false;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'%' {
                current.push('%');
                i += 2;
                continue;
            }
            if matches!(
                next,
                b'p' | b's' | b'd' | b'i' | b'f' | b'j' | b'o' | b'#' | b'$'
            ) {
                has_placeholder = true;
                chunks.push(std::mem::take(&mut current));
                i += 2;
                continue;
            }
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'#' {
                has_placeholder = true;
                chunks.push(std::mem::take(&mut current));
                i += 2;
                continue;
            }
            if next.is_ascii_alphabetic() || next == b'_' {
                has_placeholder = true;
                chunks.push(std::mem::take(&mut current));
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
                {
                    i += 1;
                }
                continue;
            }
        }
        let ch = pattern[i..].chars().next().unwrap_or_default();
        current.push(ch);
        i += ch.len_utf8();
    }
    chunks.push(current);

    if !has_placeholder {
        return actual == chunks[0];
    }

    let mut rest = actual;
    if let Some(first) = chunks.first() {
        let Some(after) = rest.strip_prefix(first.as_str()) else {
            return false;
        };
        rest = after;
    }
    if chunks.len() > 2 {
        for middle in &chunks[1..chunks.len() - 1] {
            let Some(pos) = rest.find(middle.as_str()) else {
                return false;
            };
            rest = &rest[pos + middle.len()..];
        }
    }
    if let Some(last) = chunks.last() {
        rest.ends_with(last.as_str())
    } else {
        true
    }
}
