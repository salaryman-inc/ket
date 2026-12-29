use ket_lang::{create_default_language_registry, source_merge, text_merge};
use std::{fs, process::Command};

#[test]
fn source_units_and_line_fallback_compare_with_git() {
    let registry = create_default_language_registry();
    let dir = tempfile::tempdir().unwrap();
    for (lang, base, clean_lines) in [
        ("ts", "function f(){ let x = 1; return x + 2; }", false),
        ("ts", "class C { a(){return 1;} b(){return 2;} }", false),
        (
            "ts",
            "function f(){\r\n  let x = 1;\r\n  x++;\r\n  x++;\r\n  return x + 2;\r\n}",
            true,
        ),
        (
            "rs",
            "fn f() -> i64 {\n    let mut x = 1;\n    x += 4;\n    x += 4;\n    x + 2\n}",
            true,
        ),
    ] {
        let adapter = registry.get_adapter(lang).unwrap();
        let a = base.replace('1', "10");
        let b = base.replace('2', "20");
        let expected = a.replace('2', "20");
        for (name, source) in [("base", base), ("a", &a), ("b", &b)] {
            fs::write(dir.path().join(name), source).unwrap();
        }
        let git = Command::new("git")
            .current_dir(dir.path())
            .args(["merge-file", "-p", "a", "base", "b"])
            .output()
            .unwrap();
        assert_eq!(git.status.code(), Some(i32::from(!clean_lines)));
        let lines = text_merge::merge(base.as_bytes(), a.as_bytes(), b.as_bytes()).unwrap();
        assert_eq!(lines.conflicts.is_empty(), clean_lines);
        if clean_lines {
            assert_eq!(lines.resolve(&[]).unwrap(), expected);
            assert_eq!(git.stdout, expected.as_bytes());
        }
        for pair in [[a.as_str(), b.as_str()], [&b, &a]] {
            assert_eq!(
                source_merge::merge(adapter.as_ref(), base, &pair).unwrap(),
                expected
            );
        }
    }
}

#[test]
fn incompatible_expression_invalid_parse_and_unavailable_handler_fail_closed() {
    let registry = create_default_language_registry();
    let ts = registry.get_adapter("ts").unwrap();
    let base = "function f(){\n  return (1 +\n    3 +\n    2);\n}";
    let a = base.replace('1', "10");
    let b = base.replace('2', "20");
    assert!(
        text_merge::merge(base.as_bytes(), a.as_bytes(), b.as_bytes())
            .unwrap()
            .conflicts
            .is_empty()
    );
    assert!(source_merge::merge(ts.as_ref(), base, &[&a, &b])
        .unwrap_err()
        .contains("byte"));
    let third = base.replace("  return", "  log();\n  return");
    assert!(source_merge::merge(ts.as_ref(), base, &[&third, &a, &b])
        .unwrap_err()
        .contains("byte"));
    assert!(source_merge::merge(ts.as_ref(), base, &[&a, &base.replace('2', ")")]).is_err());
    assert!(source_merge::merge(
        registry.get_adapter("py").unwrap().as_ref(),
        base,
        &[&a, &b]
    )
    .is_err());
}

#[test]
fn insertions_preserve_both_contributions_and_formatting() {
    let registry = create_default_language_registry();
    let ts = registry.get_adapter("ts").unwrap();
    let base = "function order() {\n  const n = 1;\n  return n;\n}";
    let a = base.replace("  const", "  validate();\n  const");
    let b = base.replace("  return", "  log();\n  return");
    assert_eq!(
        source_merge::merge(ts.as_ref(), base, &[&a, &b]).unwrap(),
        a.replace("  return", "  log();\n  return")
    );
}

#[test]
fn official_workers_reconcile_independent_edits_and_reject_competing_changes() {
    let registry = create_default_language_registry();
    for (lang, base) in [
        (
            "ts",
            "export class Pair { left(){return 1;} right(){return 2;} }",
        ),
        (
            "svelte",
            "export class Pair { left(){return 1;} right(){return 2;} }",
        ),
        ("svelte", "export function pair(){const x=1;return x+2;}"),
        (
            "py",
            "class Pair:\n    def left(self): return 1\n    def right(self): return 2",
        ),
        (
            "py",
            "def pair():\n    x = 1\n    x += 4\n    x += 4\n    return x + 2",
        ),
        (
            "rs",
            "fn pair() -> i64 {\n let mut x = 1;\n x += 4;\n x += 4;\n x + 2\n}",
        ),
    ] {
        let adapter = registry.get_adapter(lang).unwrap();
        let first = base.replace('1', "10");
        let second = base.replace('2', "20");
        let expected = first.replace('2', "20");
        let candidate = source_merge::merge(adapter.as_ref(), base, &[&first, &second]).unwrap();
        assert_eq!(candidate, expected, "{lang}");
        assert!(
            source_merge::merge(adapter.as_ref(), base, &[&first, &base.replace('1', "11")])
                .is_err()
        );
    }
}
