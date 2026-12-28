//! Binary filters have no workspace mount, network, inherited environment or writable files.

use super::{unix_kill_process_group, BoundedStdinWriter, STDIN_JOIN_TIMEOUT};
use std::io::Read;
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_OUTPUT: u64 = 32 << 20;

#[cfg(target_os = "macos")]
fn command(tool: &Path) -> Command {
    let path = super::seatbelt_escape(tool);
    let profile = format!(
        r#"(version 1)
        (deny default)
        (allow process-exec (literal "{path}"))
        (allow sysctl-read)
        (allow file-read* (literal "/") (literal "/dev/null") (literal "{path}") (subpath "/usr/lib") (subpath "/System/Library"))"#
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "ulimit -c 0 && ulimit -t 5 && exec /usr/bin/env -i LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0 /usr/bin/sandbox-exec -p \"$@\"",
        "ket",
        &profile,
    ])
    .arg(tool);
    cmd
}

#[cfg(target_os = "linux")]
fn command(tool: &Path) -> Command {
    let mut cmd = Command::new("/usr/bin/bwrap");
    cmd.args(["--unshare-all", "--die-with-parent", "--cap-drop", "ALL"]);
    for dir in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
        if Path::new(dir).is_dir() {
            cmd.args(["--ro-bind", dir, dir]);
        }
    }
    cmd.arg("--ro-bind").arg(tool).args([
        "/filter",
        "--ro-bind",
        "/usr/bin/prlimit",
        "/limit",
        "--remount-ro",
        "/",
        "--",
        "/limit",
        "--core=0",
        "--cpu=5",
        "--as=536870912",
        "--nproc=1",
        "--",
        "/filter",
    ]);
    cmd
}

pub(crate) fn run(binary: &[u8], input: &[u8], args: &[String]) -> std::io::Result<Vec<u8>> {
    let dir = tempfile::tempdir()?;
    let tool = dir.path().canonicalize()?.join("filter");
    std::fs::write(&tool, binary)?;
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o500))?;
    let mut cmd = command(&tool);
    cmd.args(args)
        .current_dir("/")
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("SOURCE_DATE_EPOCH", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let writer = BoundedStdinWriter::spawn(child.stdin.take().unwrap(), input.to_vec());
    let mut reader = child.stdout.take().unwrap().take(MAX_OUTPUT + 1);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = tx.send(reader.read_to_end(&mut bytes).map(|_| bytes));
    });
    let start = Instant::now();
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break Ok(()),
            Ok(Some(status)) => {
                break Err(std::io::Error::other(format!("sandbox exited {status}")))
            }
            Err(e) => break Err(e),
            Ok(None) => {}
        }
        if start.elapsed() >= Duration::from_secs(10) {
            break Err(std::io::Error::other("recipe timeout"));
        }
        #[cfg(target_os = "macos")]
        if super::macos_pgid_rss_bytes(child.id()) > 512 << 20 {
            break Err(std::io::Error::other("recipe memory limit"));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if result.is_err() {
        unix_kill_process_group(child.id());
        let _ = child.kill();
        let _ = child.wait();
    }
    writer.finish(STDIN_JOIN_TIMEOUT);
    result?;
    let bytes = rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(std::io::Error::other)??;
    if bytes.len() as u64 > MAX_OUTPUT {
        return Err(std::io::Error::other("recipe output limit"));
    }
    Ok(bytes)
}
