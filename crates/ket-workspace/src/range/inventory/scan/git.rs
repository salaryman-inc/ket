//! Read Git plumbing through a private bare repository with no source configuration.
use super::{excluded, skip, stage, Counts, ProjectIgnores};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;

fn diagnostics_enabled() -> bool {
    std::env::var_os("KET_CI_DIAGNOSTICS").is_some_and(|value| value == "1")
}

fn trace_error(stage: &str, error: &io::Error) {
    if diagnostics_enabled() {
        eprintln!(
            "inventory Git {stage} failed (kind={:?}, os_code={:?})",
            error.kind(),
            error.raw_os_error()
        );
    }
}

fn check_status(stage: &str, status: std::process::ExitStatus) -> io::Result<()> {
    if status.success() {
        return Ok(());
    }
    if diagnostics_enabled() {
        eprintln!("inventory Git {stage} failed ({status})");
    }
    Err(INVALID.into())
}

fn regular(path: &Path) -> io::Result<bool> {
    let kind = path.symlink_metadata()?.file_type();
    if !kind.is_dir() && !kind.is_file() {
        return Err(INVALID.into());
    }
    Ok(kind.is_dir())
}

fn prepare(git: &Path, bare: &Path) -> io::Result<()> {
    if !regular(git)? || !regular(&git.join("objects"))? || !regular(&git.join("refs"))? {
        return Err(INVALID.into());
    }
    fs::create_dir_all(bare.join("refs"))?;
    let mut sha256 = false;
    let mut pending = vec![git.join("HEAD"), git.join("refs"), git.join("objects")];
    if git.join("packed-refs").try_exists()? {
        pending.push(git.join("packed-refs"));
    }
    while let Some(path) = pending.pop() {
        let rel = path.strip_prefix(git).map_err(io::Error::other)?;
        if rel.starts_with("objects")
            && rel.file_name().is_some_and(|n| {
                n.eq_ignore_ascii_case("alternates") || n.eq_ignore_ascii_case("http-alternates")
            })
        {
            return Err(INVALID.into());
        }
        if regular(&path)? {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        } else if !rel.starts_with("objects") {
            fs::create_dir_all(bare.join(rel).parent().ok_or(INVALID)?)?;
            let bytes = fs::read(&path)?;
            sha256 |= bytes
                .split(u8::is_ascii_whitespace)
                .any(|word| word.len() == 64 && word.iter().all(u8::is_ascii_hexdigit));
            fs::write(bare.join(rel), bytes)?;
        }
    }
    if sha256 {
        fs::write(bare.join("config"), b"[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectFormat = sha256\n")?;
    }
    Ok(())
}

fn oid(bytes: &[u8]) -> io::Result<&str> {
    let id = std::str::from_utf8(bytes).map_err(io::Error::other)?.trim();
    if !matches!(id.len(), 40 | 64) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(INVALID.into());
    }
    Ok(id)
}

fn entries(bytes: &[u8], counts: &mut Counts) -> io::Result<Vec<(String, String)>> {
    let mut files = vec![];
    for line in bytes.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let tab = line.iter().position(|&b| b == b'\t').ok_or(INVALID)?;
        let Some(header) = line[..tab]
            .strip_prefix(b"100644 blob ")
            .or_else(|| line[..tab].strip_prefix(b"100755 blob "))
        else {
            skip(counts, "link_or_special");
            continue;
        };
        let Ok(path) = std::str::from_utf8(&line[tab + 1..]) else {
            skip(counts, "invalid_encoding");
            continue;
        };
        if !excluded(path, counts) {
            files.push((path.to_owned(), oid(header)?.to_owned()));
        }
    }
    files.sort_by_key(|(path, _)| {
        !matches!(path.rsplit('/').next(), Some(".gitignore" | ".ketignore"))
    });
    Ok(files)
}

fn extract(
    command: &mut Command,
    root: &Path,
    files: &[(String, String)],
    counts: &mut Counts,
) -> io::Result<()> {
    let mut child = command
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result: io::Result<()> = (|| {
        let mut stdin = child.stdin.take().ok_or(INVALID)?;
        let mut stdout = BufReader::new(child.stdout.take().ok_or(INVALID)?);
        let mut ignores = ProjectIgnores::new(root);
        for (path, id) in files {
            if !matches!(path.rsplit('/').next(), Some(".gitignore" | ".ketignore"))
                && ignores
                    .ignored(Path::new(path), false)
                    .map_err(io::Error::other)?
            {
                skip(counts, "ignored");
                continue;
            }
            writeln!(stdin, "{id}")?;
            let mut header = String::new();
            stdout.read_line(&mut header)?;
            let size: u64 = header
                .trim()
                .strip_prefix(&format!("{id} blob "))
                .ok_or(INVALID)?
                .parse()
                .map_err(io::Error::other)?;
            let mut body = (&mut stdout).take(size);
            stage(root, path, &mut body)?;
            if body.limit() != 0 {
                return Err(INVALID.into());
            }
            let mut newline = [0];
            stdout.read_exact(&mut newline)?;
            if newline != *b"\n" {
                return Err(INVALID.into());
            }
        }
        Ok(())
    })();
    let status = child.wait()?;
    result?;
    check_status("cat-file", status)
}

pub(super) fn export(
    source: &Path,
    rev: &str,
    root: &Path,
    scratch: &Path,
    counts: &mut Counts,
) -> io::Result<(Option<String>, String)> {
    if rev.is_empty()
        || rev.starts_with('-')
        || !rev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/~^".contains(&b))
    {
        return Err(INVALID.into());
    }
    let git = if source.join(".git").try_exists()? {
        source.join(".git")
    } else {
        source.to_owned()
    };
    let bare = scratch.join("repo");
    prepare(&git, &bare).inspect_err(|e| trace_error("prepare", e))?;
    let command = || {
        let mut cmd = Command::new("git");
        cmd.current_dir(scratch)
            .env_clear()
            .env("GIT_DIR", &bare)
            .env("GIT_OBJECT_DIRECTORY", git.join("objects"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", scratch)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stderr(Stdio::null())
            .stdin(Stdio::null());
        cmd
    };
    let read = |args: &[&str]| {
        let output = command()
            .args(args)
            .output()
            .inspect_err(|e| trace_error(args[0], e))?;
        check_status(args[0], output.status)?;
        Ok(output.stdout)
    };
    let resolve = |spec: String| {
        read(&["rev-parse", "--verify", "--end-of-options", &spec])
            .and_then(|v| oid(&v).map(str::to_owned))
    };
    let object = resolve(format!("{rev}^{{}}"))?;
    let tree = resolve(format!("{object}^{{tree}}"))?;
    let commit = (object != tree).then_some(object);
    let files = entries(&read(&["ls-tree", "-rz", &tree])?, counts)?;
    extract(&mut command(), root, &files, counts).inspect_err(|e| trace_error("cat-file", e))?;
    Ok((commit, tree))
}
