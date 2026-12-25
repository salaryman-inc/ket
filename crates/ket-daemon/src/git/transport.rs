use super::{check_path, io, Result};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Seek, Write};
use std::path::Path;
use std::process::Command;

/// Git's regular-file modes. Symlinks and gitlinks stay in the index, never in the ingestion tree.
pub(super) struct Checkout {
    pub dir: tempfile::TempDir,
    pub modes: BTreeMap<String, String>,
}

pub(super) struct Git<'a>(pub &'a Path);

impl Git<'_> {
    fn invoke(&self, args: &[&str], index: Option<&Path>, input: &[u8]) -> Result<Vec<u8>> {
        let mut cmd = Command::new("git");
        cmd.current_dir(self.0)
            .args([
                "-c",
                "user.name=ket-frontier",
                "-c",
                "user.email=ket@kethub.dev",
            ])
            .args(args);
        if let Some(path) = index {
            cmd.env("GIT_INDEX_FILE", path);
        }
        if !input.is_empty() || args.contains(&"--stdin") {
            let mut file = tempfile::tempfile().map_err(io)?;
            file.write_all(input).map_err(io)?;
            file.rewind().map_err(io)?;
            cmd.stdin(file);
        }
        let out = cmd.output().map_err(io)?;
        if !out.status.success() {
            return Err(format!(
                "git {} failed: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(out.stdout)
    }

    pub(super) fn run(&self, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8(self.invoke(args, None, &[])?)
            .map_err(io)?
            .trim()
            .to_string())
    }

    pub(super) fn tip(&self, remote: Option<&str>, branch: &str) -> Result<String> {
        if let Some(name) = remote {
            self.run(&["remote", "get-url", "--", name])?;
            self.run(&["check-ref-format", &format!("refs/heads/{branch}")])?;
            self.run(&[
                "fetch",
                "--no-tags",
                "--",
                name,
                &format!("refs/heads/{branch}"),
            ])?;
        }
        let reference = if remote.is_some() {
            "FETCH_HEAD".to_string()
        } else if branch == "HEAD" {
            branch.to_string()
        } else {
            format!("refs/heads/{branch}")
        };
        self.run(&[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{reference}^{{commit}}"),
        ])
    }

    pub(super) fn checkout(&self, sha: &str) -> Result<Checkout> {
        let dir = tempfile::tempdir().map_err(io)?;
        let mut modes = BTreeMap::new();
        let mut paths = Vec::new();
        let mut requests = String::new();
        let listing =
            String::from_utf8(self.invoke(&["ls-tree", "-rz", sha], None, &[])?).map_err(io)?;
        for line in listing.split_terminator('\0') {
            let (head, path) = line.split_once('\t').ok_or("invalid Git tree entry")?;
            check_path(path)?;
            let mut items = head.split(' ');
            let mode = items.next().ok_or("missing Git mode")?;
            modes.insert(path.to_string(), mode.to_string());
            if matches!(mode, "100644" | "100755") {
                requests.push_str(items.nth(1).ok_or("missing Git object ID")?);
                requests.push('\n');
                paths.push(path);
            }
        }
        if !paths.is_empty() {
            let data = self.invoke(&["cat-file", "--batch"], None, requests.as_bytes())?;
            let mut rest = data.as_slice();
            for path in paths {
                let pos = rest
                    .iter()
                    .position(|b| *b == b'\n')
                    .ok_or("missing Git blob")?;
                let len = std::str::from_utf8(&rest[..pos])
                    .map_err(io)?
                    .split(' ')
                    .nth(2)
                    .ok_or("missing Git blob size")?
                    .parse::<usize>()
                    .map_err(io)?;
                let file = dir.path().join(path);
                if file.exists() {
                    return Err(format!("colliding paths in Git tree at {path}"));
                }
                fs::create_dir_all(file.parent().unwrap()).map_err(io)?;
                rest = &rest[pos + 1..];
                fs::write(file, rest.get(..len).ok_or("short Git blob")?).map_err(io)?;
                rest = rest.get(len + 1..).ok_or("missing blob separator")?;
            }
        }
        Ok(Checkout { dir, modes })
    }

    /// Use an isolated index. Only files changed by the Frontier projection are replaced.
    pub(super) fn commit(
        &self,
        parent: Option<&str>,
        modes: &BTreeMap<String, String>,
        changes: &BTreeMap<String, Option<Vec<u8>>>,
        message: &str,
    ) -> Result<String> {
        let scratch = tempfile::tempdir().map_err(io)?;
        let index = scratch.path().join("index");
        self.invoke(
            &["read-tree", parent.unwrap_or("--empty")],
            Some(&index),
            &[],
        )?;
        let mut entries = String::new();
        for (path, contents) in changes {
            check_path(path)?;
            let mode = modes.get(path).map_or("100644", String::as_str);
            if !matches!(mode, "100644" | "100755") {
                return Err(format!("cannot replace Git link {path}"));
            }
            if let Some(bytes) = contents {
                let hash = String::from_utf8(self.invoke(
                    &["hash-object", "-w", "--stdin"],
                    None,
                    bytes,
                )?)
                .map_err(io)?;
                write!(entries, "{mode} {}\t{path}\0", hash.trim()).unwrap();
            } else {
                write!(
                    entries,
                    "0 {}\t{path}\0",
                    "0".repeat(parent.map_or(40, str::len))
                )
                .unwrap();
            }
        }
        if !entries.is_empty() {
            self.invoke(
                &["update-index", "-z", "--index-info"],
                Some(&index),
                entries.as_bytes(),
            )?;
        }
        let tree =
            String::from_utf8(self.invoke(&["write-tree"], Some(&index), &[])?).map_err(io)?;
        let mut args = vec!["commit-tree", tree.trim(), "-m", message];
        if let Some(base) = parent {
            if tree.trim() == self.run(&["rev-parse", &format!("{base}^{{tree}}")])? {
                return Ok(base.to_string());
            }
            args.extend(["-p", base]);
        }
        self.run(&args)
    }
}
