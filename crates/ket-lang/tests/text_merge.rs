use ket_lang::text_merge::{merge, validate, Choice, MAX_BYTES};
use std::{fs, process::Command};

#[test]
fn source_fixtures_match_git_for_unambiguous_cases() {
    let dir = tempfile::tempdir().unwrap();
    for (base, a, b, expected) in [
        (
            "one\ntwo\nthree\n",
            "ONE\ntwo\nthree\n",
            "one\ntwo\nTHREE\n",
            "ONE\ntwo\nTHREE\n",
        ),
        ("", "same", "same", "same"),
        (
            "\u{feff}a\r\n space \nend",
            "\u{feff}A\r\n space \nend",
            "\u{feff}a\r\n space \nEND",
            "\u{feff}A\r\n space \nEND",
        ),
        ("x\ny\nz\n", "", "x\ny\nz\n", ""),
        (
            "foo\nrepeat\nrepeat\nbar\n",
            "FOO\nrepeat\nrepeat\nbar\n",
            "foo\nrepeat\nrepeat\nBAR\n",
            "FOO\nrepeat\nrepeat\nBAR\n",
        ),
    ] {
        for (name, text) in [("a", a), ("base", base), ("b", b)] {
            fs::write(dir.path().join(name), text).unwrap();
        }
        let git = Command::new("git")
            .current_dir(dir.path())
            .args(["merge-file", "-p", "a", "base", "b"])
            .output()
            .unwrap();
        assert!(git.status.success(), "{git:?}");
        assert_eq!(git.stdout, expected.as_bytes());
        for (left, right) in [(a, b), (b, a)] {
            let plan = merge(base.as_bytes(), left.as_bytes(), right.as_bytes()).unwrap();
            assert_eq!(plan.resolve(&[]).unwrap(), expected);
        }
    }
}

#[test]
fn overlaps_are_recoverable_in_either_order() {
    for (base, a, b) in [
        ("a\n", "x\na\n", "y\na\n"),
        ("a\nb\n", "b\n", "A\nb\n"),
        ("a\na\nb\n", "a\nb\n", "A\na\nb\n"),
        ("a\nb\nc\n", "b\nc\na\n", "A\nb\nc\n"),
        ("", "x", "y"),
    ] {
        for (left, right) in [(a, b), (b, a)] {
            let plan = merge(base.as_bytes(), left.as_bytes(), right.as_bytes()).unwrap();
            assert_eq!(plan.conflicts.len(), 1, "{plan:?}");
            assert!(plan.resolve(&[]).is_err());
            assert_eq!(plan.resolve(&[Choice::Take(1)]).unwrap(), left);
            assert_eq!(plan.resolve(&[Choice::Take(2)]).unwrap(), right);
        }
    }
}

#[test]
fn two_conflicts_preserve_clean_edits_and_exact_manual_bytes() {
    let plan = merge(b"a\nb\nc\nd\ne", b"A\nb\nC\nd\nE", b"x\nb\ny\nd\ne").unwrap();
    assert_eq!(plan.conflicts.len(), 2);
    assert_eq!(
        plan.resolve(&[Choice::Take(1), Choice::Take(2)]).unwrap(),
        "A\nb\ny\nd\nE"
    );
    assert_eq!(
        plan.resolve(&[Choice::Manual(" \r\n".into()), Choice::Take(1)])
            .unwrap(),
        " \r\nb\nC\nd\nE"
    );
    assert!(plan.resolve(&[Choice::Take(0), Choice::Take(2)]).is_err());
}

#[test]
fn budget_and_binary_fallbacks() {
    for bytes in [
        vec![0],
        vec![255],
        vec![65; MAX_BYTES + 1],
        vec![65; 262_145],
        vec![10; 100_001],
    ] {
        assert!(validate(&bytes).is_err());
    }
    let a = "a\n".repeat(2100);
    let b = "b\n".repeat(2100);
    assert!(merge(a.as_bytes(), b.as_bytes(), b"")
        .unwrap_err()
        .contains("budget"));
}

#[test]
fn repeated_line_alignment_is_symmetric_and_lossless() {
    let inputs: Vec<String> = (1..32)
        .map(|mut n| {
            let mut s = String::new();
            while n > 1 {
                s.push_str(if n % 2 == 0 { "a\n" } else { "b\n" });
                n /= 2;
            }
            s
        })
        .collect();
    for base in &inputs {
        for first in &inputs {
            let unchanged = merge(base.as_bytes(), first.as_bytes(), base.as_bytes()).unwrap();
            assert_eq!(&unchanged.resolve(&[]).unwrap(), first);
            for second in &inputs {
                let forward = merge(base.as_bytes(), first.as_bytes(), second.as_bytes()).unwrap();
                let reverse = merge(base.as_bytes(), second.as_bytes(), first.as_bytes()).unwrap();
                assert_eq!(forward.clean, reverse.clean);
                assert_eq!(forward.conflicts.len(), reverse.conflicts.len());
                assert_eq!(
                    forward.resolve(&vec![Choice::Take(1); forward.conflicts.len()]),
                    reverse.resolve(&vec![Choice::Take(2); reverse.conflicts.len()])
                );
            }
        }
    }
}
