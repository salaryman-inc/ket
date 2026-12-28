//! Compiler-style plain-text verification summary formatting for `ket_check` and `ket_land`.

use ket_core::{
    CausalConflict, StructuralConflict, SuperpositionNode, VerificationResult, WitnessResult,
};
use std::fmt::Write as _;

const MAX_SUMMARY_TYPE_ERRORS: usize = 20;
const MAX_TYPE_ERROR_LINES: usize = 4;
const MAX_TYPE_ERROR_CHARS: usize = 400;
const MAX_SUMMARY_FAILED_WITNESSES: usize = 20;
const MAX_WITNESS_ERROR_LINES: usize = 8;
const MAX_WITNESS_ERROR_CHARS: usize = 600;
const MAX_PASSED_WITNESSES_LISTED: usize = 8;
const MAX_CONFLICTS_PER_KIND: usize = 10;
const MAX_TOTAL_SUMMARY_CHARS: usize = 8_000;

/// Options controlling header wording for [`format_verification_summary`].
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SummaryOptions {
    pub(super) tests_only: bool,
    pub(super) typecheck_only: bool,
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return text.to_string();
    }
    let prefix: String = text.chars().take(max_chars).collect();
    let omitted = total_chars - max_chars;
    format!("{prefix}… [truncated, {omitted} chars omitted]")
}

fn format_elapsed_ms(ms: f64) -> String {
    if !ms.is_finite() || ms <= 0.0 {
        return "0ms".to_string();
    }
    if ms < 1.0 {
        return "<1ms".to_string();
    }
    format!("{}ms", ms.round() as u64)
}

fn pluralize(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// Strip ephemeral temporary sandbox workspace path prefixes (such as `/tmp/.tmpXYZ/sources/`)
/// so compiler diagnostics display clean workspace-relative paths.
fn strip_ephemeral_workspace_prefix(input: &str) -> String {
    let mut out = input.to_string();
    for marker in ["/sources/", "\\sources\\"] {
        if let Some(pos) = out.find(marker) {
            let prefix = &out[..pos];
            let is_temp = prefix.contains(".tmp")
                || prefix.contains("/tmp/")
                || prefix.contains("/var/folders/")
                || prefix.contains("ket-");
            if is_temp {
                let start = prefix
                    .rfind(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | '"' | '\''))
                    .map_or(0, |i| i + 1);
                let tail = &out[pos + marker.len()..];
                out = format!("{}{tail}", &out[..start]);
            }
        }
    }
    out
}

/// Normalize TypeScript `file(line,col): msg` into compiler-native `file:line:col: msg`.
fn normalize_tsc_location(line: &str) -> Option<String> {
    let open = line.find('(')?;
    let rest = &line[open + 1..];
    let close = rest.find(')')?;
    let coords = &rest[..close];
    let (ln, col) = coords.split_once(',')?;
    let ln = ln.trim();
    let col = col.trim();
    if ln.is_empty()
        || col.is_empty()
        || !ln.bytes().all(|b| b.is_ascii_digit())
        || !col.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let file = line[..open].trim();
    if file.is_empty() || file.contains(char::is_whitespace) {
        return None;
    }
    let after = rest[close + 1..].trim_start();
    let msg = after
        .strip_prefix(':')
        .or_else(|| after.strip_prefix('-'))
        .map_or(after, str::trim_start);
    Some(format!("{file}:{ln}:{col}: {msg}"))
}

/// Normalize Python `file: SyntaxError: msg (file, line N)` into `file:N:1: SyntaxError: msg`.
fn normalize_python_line_location(line: &str) -> Option<String> {
    let (file_part, rest) = line.split_once(": ")?;
    let file = file_part.trim();
    if file.is_empty() || file.contains(char::is_whitespace) || file.contains(':') {
        return None;
    }
    let marker = ", line ";
    let idx = rest.rfind(marker)?;
    let after_marker = &rest[idx + marker.len()..];
    let digits_len = after_marker.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    let line_no = &after_marker[..digits_len];
    Some(format!("{file}:{line_no}:1: {rest}"))
}

/// Normalize a raw compiler diagnostic into concise `file:line:col: message` form with bounded size.
pub(super) fn normalize_compiler_diagnostic(raw: &str) -> String {
    let cleaned = strip_ephemeral_workspace_prefix(raw.trim());
    let mut lines: Vec<String> = Vec::new();
    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        let normalized = normalize_tsc_location(trimmed)
            .or_else(|| normalize_python_line_location(trimmed))
            .unwrap_or_else(|| trimmed.to_string());
        lines.push(normalized);
        if lines.len() >= MAX_TYPE_ERROR_LINES {
            break;
        }
    }
    if lines.is_empty() {
        return truncate_chars(&cleaned, MAX_TYPE_ERROR_CHARS);
    }
    let total_non_empty = cleaned.lines().filter(|l| !l.trim().is_empty()).count();
    let mut joined = lines.join("\n    ");
    if total_non_empty > lines.len() {
        let omitted = total_non_empty - lines.len();
        let _ = write!(joined, "\n    ... (+{omitted} more lines)");
    }
    truncate_chars(&joined, MAX_TYPE_ERROR_CHARS)
}

fn format_witness_error(err: &str) -> String {
    let cleaned = strip_ephemeral_workspace_prefix(err.trim());
    let non_empty: Vec<&str> = cleaned
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    if non_empty.is_empty() {
        return String::new();
    }
    let shown = non_empty.len().min(MAX_WITNESS_ERROR_LINES);
    let mut out = non_empty[..shown].join("\n    ");
    if non_empty.len() > shown {
        let omitted = non_empty.len() - shown;
        let _ = write!(out, "\n    ... (+{omitted} more lines)");
    }
    truncate_chars(&out, MAX_WITNESS_ERROR_CHARS)
}

fn format_failed_witness_block(w: &WitnessResult) -> String {
    let mut block = String::new();
    let desc = w.description.trim();
    if desc.is_empty() || desc == w.witness_id {
        let _ = write!(block, "  FAIL {}", w.witness_id);
    } else {
        let _ = write!(block, "  FAIL {} ({desc})", w.witness_id);
    }
    if let Some(ref err) = w.error {
        let formatted = format_witness_error(err);
        if !formatted.is_empty() {
            let _ = write!(block, "\n    {formatted}");
        }
    }
    if let Some(ref ce) = w.counterexample {
        let mut parts = Vec::new();
        if let Some(ref prop) = ce.property_name {
            parts.push(format!("property={prop}"));
        }
        if let Some(ref inv) = ce.invariant_violated {
            parts.push(format!("invariant={inv}"));
        }
        if let Some(ref inp) = ce.minimal_input {
            parts.push(format!("input={}", truncate_chars(inp, 160)));
        }
        if !parts.is_empty() {
            let _ = write!(block, "\n    counterexample: {}", parts.join(", "));
        }
    }
    block
}

fn format_conflict_counts(
    superpositions: &[SuperpositionNode],
    causal_conflicts: &[CausalConflict],
    structural_conflicts: &[StructuralConflict],
) -> Vec<String> {
    let mut parts = Vec::new();
    if !superpositions.is_empty() {
        parts.push(pluralize(
            superpositions.len(),
            "superposition",
            "superpositions",
        ));
    }
    if !causal_conflicts.is_empty() {
        parts.push(pluralize(
            causal_conflicts.len(),
            "causal conflict",
            "causal conflicts",
        ));
    }
    if !structural_conflicts.is_empty() {
        parts.push(pluralize(
            structural_conflicts.len(),
            "structural conflict",
            "structural conflicts",
        ));
    }
    parts
}

fn append_conflicts_section(
    out: &mut String,
    superpositions: &[SuperpositionNode],
    causal_conflicts: &[CausalConflict],
    structural_conflicts: &[StructuralConflict],
) {
    if superpositions.is_empty() && causal_conflicts.is_empty() && structural_conflicts.is_empty() {
        return;
    }
    out.push_str("\nConflicts:");
    for sup in superpositions.iter().take(MAX_CONFLICTS_PER_KIND) {
        let variant_ids: Vec<&str> = sup.variants.iter().map(|v| v.patch_id.as_str()).collect();
        let _ = write!(
            out,
            "\n  superposition: {}::{} ({}, {} variants: {})",
            sup.base.module,
            sup.base.name,
            sup.node_id,
            sup.variants.len(),
            variant_ids.join(", ")
        );
    }
    if superpositions.len() > MAX_CONFLICTS_PER_KIND {
        let _ = write!(
            out,
            "\n  ... (+{} more superpositions)",
            superpositions.len() - MAX_CONFLICTS_PER_KIND
        );
    }
    for cc in causal_conflicts.iter().take(MAX_CONFLICTS_PER_KIND) {
        let _ = write!(
            out,
            "\n  causal conflict: {} — {}",
            cc.patch_id,
            truncate_chars(cc.reason.trim(), 240)
        );
    }
    if causal_conflicts.len() > MAX_CONFLICTS_PER_KIND {
        let _ = write!(
            out,
            "\n  ... (+{} more causal conflicts)",
            causal_conflicts.len() - MAX_CONFLICTS_PER_KIND
        );
    }
    for sc in structural_conflicts.iter().take(MAX_CONFLICTS_PER_KIND) {
        let _ = write!(
            out,
            "\n  structural conflict: {} ({:?}) — {}",
            sc.node_id,
            sc.kind,
            truncate_chars(sc.reason.trim(), 240)
        );
    }
    if structural_conflicts.len() > MAX_CONFLICTS_PER_KIND {
        let _ = write!(
            out,
            "\n  ... (+{} more structural conflicts)",
            structural_conflicts.len() - MAX_CONFLICTS_PER_KIND
        );
    }
}

/// Format a concise compiler- and test-runner-style plain-text summary for `ket_check` and `ket_land`.
pub(super) fn format_verification_summary(
    ok: bool,
    verification: Option<&VerificationResult>,
    structural_conflicts: &[StructuralConflict],
    superpositions: &[SuperpositionNode],
    causal_conflicts: &[CausalConflict],
    opts: SummaryOptions,
) -> String {
    let mut out = String::new();
    let conflict_parts =
        format_conflict_counts(superpositions, causal_conflicts, structural_conflicts);
    let has_conflicts = !conflict_parts.is_empty();

    if let Some(res) = verification {
        let effective_ok = ok && res.ok && !has_conflicts;
        let status = if effective_ok { "PASS" } else { "FAIL" };
        let elapsed = format_elapsed_ms(res.timings.total_ms);
        let type_part = if opts.tests_only {
            "typecheck skipped (testsOnly)".to_string()
        } else {
            pluralize(res.type_errors.len(), "type error", "type errors")
        };
        let total_w = res.witness_results.len();
        let passed_w = res.witness_results.iter().filter(|w| w.passed).count();
        let failed_w = total_w - passed_w;
        let wit_part = if opts.typecheck_only {
            "tests skipped (typecheckOnly)".to_string()
        } else if total_w == 0 {
            "0 witnesses".to_string()
        } else if failed_w == 0 {
            format!("{passed_w}/{total_w} witnesses passed")
        } else {
            format!("{failed_w}/{total_w} witnesses failed")
        };

        let mut header_parts = vec![type_part, wit_part];
        header_parts.extend(conflict_parts);
        let cache_tag = if res.timings.cache_hits > 0 && res.timings.cache_misses == 0 {
            " [cached]"
        } else {
            ""
        };
        let _ = write!(
            out,
            "{status} ({elapsed}) — {}{cache_tag}",
            header_parts.join(", ")
        );

        if !res.type_errors.is_empty() {
            out.push_str("\nType errors:");
            for err in res.type_errors.iter().take(MAX_SUMMARY_TYPE_ERRORS) {
                let _ = write!(out, "\n  {}", normalize_compiler_diagnostic(err));
            }
            if res.type_errors.len() > MAX_SUMMARY_TYPE_ERRORS {
                let _ = write!(
                    out,
                    "\n  ... (+{} more type errors)",
                    res.type_errors.len() - MAX_SUMMARY_TYPE_ERRORS
                );
            }
        }

        if failed_w > 0 {
            out.push_str("\nFailed witnesses:");
            for w in res
                .witness_results
                .iter()
                .filter(|w| !w.passed)
                .take(MAX_SUMMARY_FAILED_WITNESSES)
            {
                let _ = write!(out, "\n{}", format_failed_witness_block(w));
            }
            if failed_w > MAX_SUMMARY_FAILED_WITNESSES {
                let _ = write!(
                    out,
                    "\n  ... (+{} more failed witnesses)",
                    failed_w - MAX_SUMMARY_FAILED_WITNESSES
                );
            }
        } else if passed_w > 0 && passed_w <= MAX_PASSED_WITNESSES_LISTED {
            let names: Vec<&str> = res
                .witness_results
                .iter()
                .filter(|w| w.passed)
                .map(|w| w.witness_id.as_str())
                .collect();
            let _ = write!(out, "\nPassed witnesses: {}", names.join(", "));
        }
    } else if has_conflicts {
        let _ = write!(out, "FAIL — {}", conflict_parts.join(", "));
    } else if ok {
        out.push_str("PASS");
    } else {
        out.push_str("FAIL");
    }

    append_conflicts_section(
        &mut out,
        superpositions,
        causal_conflicts,
        structural_conflicts,
    );

    truncate_chars(&out, MAX_TOTAL_SUMMARY_CHARS)
}

/// Format a concise plain-text rejection summary for policy or authorization failures.
pub(super) fn format_rejection_summary(reason: &str, detail: Option<&str>) -> String {
    match detail.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => truncate_chars(&format!("FAIL (rejected) — {reason}: {d}"), 1_000),
        None => truncate_chars(&format!("FAIL (rejected) — {reason}"), 1_000),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::VerificationTimings;

    #[test]
    fn formats_passing_summary_with_elapsed_and_cache_indicator() {
        let res = VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![
                WitnessResult {
                    witness_id: "w_tax".into(),
                    description: "tax calculation".into(),
                    passed: true,
                    error: None,
                    sandbox: None,
                    counterexample: None,
                },
                WitnessResult {
                    witness_id: "suite:tests/test_pricing.py::test_total".into(),
                    description: "test_total".into(),
                    passed: true,
                    error: None,
                    sandbox: None,
                    counterexample: None,
                },
            ],
            timings: VerificationTimings {
                total_ms: 142.4,
                cache_hits: 2,
                cache_misses: 0,
                ..VerificationTimings::default()
            },
            sandbox: None,
        };
        let summary =
            format_verification_summary(true, Some(&res), &[], &[], &[], SummaryOptions::default());
        assert!(
            summary.starts_with("PASS (142ms) — 0 type errors, 2/2 witnesses passed [cached]"),
            "{summary}"
        );
        assert!(summary.contains("Passed witnesses: w_tax"), "{summary}");
    }

    #[test]
    fn normalizes_tsc_and_python_diagnostics_and_caps_huge_logs() {
        let huge_stderr = "x".repeat(5_000);
        let res = VerificationResult {
            ok: false,
            type_errors: vec![
                "/tmp/.tmpABC123/sources/src/pricing.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.".into(),
                "/tmp/.tmpABC123/sources/src/calc.py: SyntaxError: invalid syntax (calc.py, line 7)".into(),
            ],
            witness_results: vec![WitnessResult {
                witness_id: "suite:tests/test_pricing.py::test_tax".into(),
                description: "test_tax".into(),
                passed: false,
                error: Some(format!("AssertionError: expected 9 got 8\n{huge_stderr}")),
                sandbox: None,
                counterexample: None,
            }],
            timings: VerificationTimings {
                total_ms: 218.2,
                cache_misses: 1,
                ..VerificationTimings::default()
            },
            sandbox: None,
        };
        let summary = format_verification_summary(
            false,
            Some(&res),
            &[],
            &[],
            &[],
            SummaryOptions::default(),
        );
        assert!(
            summary.starts_with("FAIL (218ms) — 2 type errors, 1/1 witnesses failed"),
            "{summary}"
        );
        assert!(
            summary.contains("src/pricing.ts:12:5: error TS2322:"),
            "expected normalized TS file:line:col: {summary}"
        );
        assert!(
            summary.contains("src/calc.py:7:1: SyntaxError:"),
            "expected normalized Python file:line:col: {summary}"
        );
        assert!(
            summary.contains("truncated"),
            "huge witness log must be bounded: {summary}"
        );
        assert!(
            summary.len() < 2_000,
            "summary should stay compact: {}",
            summary.len()
        );
    }
}
