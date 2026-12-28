use super::Result;
use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

/// Build deterministic Git histories in one process, including independent siblings
/// with the same parent. Mark 1 is the base revision.
#[derive(Debug, Default)]
pub(super) struct History(String);

impl History {
    pub(super) fn commit(
        &mut self,
        name: &str,
        mark: usize,
        parent: Option<usize>,
        files: &[(&str, &str)],
    ) {
        writeln!(self.0, "commit refs/heads/{name}\nmark :{mark}\ncommitter Bench <bench@example.invalid> 1700000000 +0000\ndata {}\n{name}",name.len()).unwrap();
        if let Some(id) = parent {
            writeln!(self.0, "from :{id}").unwrap();
        }
        for (path, code) in files {
            writeln!(
                self.0,
                "M 100644 inline {path}\ndata {}\n{code}",
                code.len()
            )
            .unwrap();
        }
        self.0.push('\n');
    }
}

#[derive(Debug)]
pub(super) struct Repo {
    root: TempDir,
    pub(super) jj: bool,
}

impl Repo {
    pub(super) fn new(history: &History, start: &str, jj: bool) -> Result<Self> {
        let repo = Self {
            root: tempfile::tempdir()?,
            jj,
        };
        fs::create_dir(repo.path())?;
        repo.git(&["init", "-q", "--template=", "-b", "bench"])?;
        let input = repo.root.path().join("history");
        fs::write(&input, &history.0)?;
        let out = repo
            .command("git")
            .args(["fast-import", "--quiet"])
            .stdin(fs::File::open(&input)?)
            .output()?;
        checked("git fast-import", &out)?;
        repo.git(&["checkout", "-q", "-B", "bench", start])?;
        if jj {
            repo.jj(&["git", "init", "--colocate"])?;
        }
        Ok(repo)
    }

    pub(super) fn path(&self) -> std::path::PathBuf {
        self.root.path().join("work")
    }

    fn command(&self, tool: &str) -> Command {
        let mut cmd = Command::new(tool);
        cmd.current_dir(self.path())
            .stdin(Stdio::null())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.root.path().join("empty-config"))
            .env("GIT_CONFIG_COUNT", "0")
            .env("GIT_AUTHOR_NAME", "Bench")
            .env("GIT_AUTHOR_EMAIL", "bench@example.invalid")
            .env("GIT_COMMITTER_NAME", "Bench")
            .env("GIT_COMMITTER_EMAIL", "bench@example.invalid")
            .env("GIT_AUTHOR_DATE", "1700000000 +0000")
            .env("GIT_COMMITTER_DATE", "1700000000 +0000")
            .env("JJ_CONFIG", self.root.path().join("empty-config"))
            .env("JJ_USER", "Bench")
            .env("JJ_EMAIL", "bench@example.invalid");
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_CONFIG_PARAMETERS",
            "GIT_NAMESPACE",
        ] {
            cmd.env_remove(key);
        }
        cmd
    }

    fn run(&self, tool: &str, args: &[&str]) -> Result<String> {
        let out = self.command(tool).args(args).output()?;
        checked(&format!("{tool} {args:?}"), &out)?;
        Ok(String::from_utf8(out.stdout)?)
    }

    pub(super) fn git(&self, args: &[&str]) -> Result<String> {
        self.run("git", args)
    }

    pub(super) fn jj(&self, args: &[&str]) -> Result<String> {
        self.run("jj", args)
    }

    fn jj_conflict(&self) -> Result<bool> {
        Ok(!self
            .jj(&[
                "log",
                "--no-graph",
                "-r",
                "@ & conflicts()",
                "-T",
                "commit_id",
            ])?
            .is_empty())
    }

    fn resolve_jj(&self) -> Result<bool> {
        if self.jj_conflict()? {
            self.jj(&["resolve", "--tool", "mergiraf"])?;
            return self.jj_conflict();
        }
        Ok(false)
    }

    /// A failed command counts as a conflict only with evidence in the index.
    fn git_conflict(&self, args: &[&str]) -> Result<bool> {
        let out = self.command("git").args(args).output()?;
        if out.status.code() == Some(1) && !self.git(&["ls-files", "-u"])?.is_empty() {
            return Ok(true);
        }
        checked(args[0], &out)?;
        Ok(false)
    }

    pub(super) fn excise(&self, range: &str) -> Result<bool> {
        if self.jj {
            self.jj(&["abandon", range])?;
            return self.resolve_jj();
        }
        self.git_conflict(&["revert", "--no-commit", range])
    }

    /// Each sibling is exactly one commit. Replay it onto the running integration head.
    pub(super) fn reapply(&self, side: &str) -> Result<bool> {
        if self.jj {
            self.jj(&["rebase", "-r", side, "-d", "@"])?;
            self.jj(&["edit", side])?;
            return self.resolve_jj();
        }
        self.git_conflict(&["cherry-pick", "--no-commit", side])
    }

    pub(super) fn merge(&self, side: &str) -> Result<bool> {
        if self.jj {
            self.jj(&["new", "@", side])?;
            return self.resolve_jj();
        }
        self.git_conflict(&["merge", "--no-ff", "--no-commit", side])
    }

    pub(super) fn commit(&self) -> Result<()> {
        if self.jj {
            self.jj(&["describe", "-m", "merged"])?;
            if self.jj_conflict()? {
                return Err("unresolved jj merge".into());
            }
        } else {
            self.git(&["add", "-u"])?;
            self.git(&["commit", "-qm", "merged"])?;
        }
        Ok(())
    }

    pub(super) fn proposal(&self, prod: &str, branch: &str) -> Result<bool> {
        let out = self
            .command("git")
            .args(["merge-tree", "--write-tree", prod, branch])
            .output()?;
        if out.status.code() == Some(1) && !out.stdout.is_empty() {
            return Ok(true);
        }
        checked("git merge-tree", &out)?;
        Ok(false)
    }
}

pub(super) fn checked(label: &str, out: &Output) -> Result<()> {
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "{label} failed ({}): {}{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    )
    .into())
}

pub(super) fn bytes(dir: &Path) -> Result<u64> {
    let mut size = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            size += bytes(&entry.path())?;
        } else {
            size += entry.metadata()?.len();
        }
    }
    Ok(size)
}
