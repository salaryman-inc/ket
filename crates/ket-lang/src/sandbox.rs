//! Scrubbed-environment, timeout-bounded witness execution helper.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Default per-witness wall-clock execution timeout.
pub const DEFAULT_WITNESS_TIMEOUT: Duration = Duration::from_secs(10);

const SAFE_BOOTSTRAP_ENV_KEYS: &[&str] = &[
    "PATH",
    "Path",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    #[cfg(windows)]
    "ProgramData",
    "LANG",
    "LC_ALL",
];

#[derive(Debug, Clone)]
pub struct WitnessExecOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub status_desc: String,
    pub stdout: String,
    pub stderr: String,
}

/// Execute a witness process with a scrubbed environment (preventing secret leakage) and a strict
/// wall-clock timeout (killing runaway processes and failing closed).
pub fn run_sandboxed_witness(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
) -> std::io::Result<WitnessExecOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();

    for key in SAFE_BOOTSTRAP_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("TMP", cwd)
        .env("TEMP", cwd)
        .env("TMPDIR", cwd)
        .env("PYTHONDONTWRITEBYTECODE", "1");

    let mut child = cmd.spawn()?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    });

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();

    if timed_out {
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: None,
            timed_out: true,
            status_desc: format!("Witness timed out after {}ms", timeout.as_millis()),
            stdout,
            stderr,
        });
    }

    let st = status.expect("child exited");
    Ok(WitnessExecOutput {
        success: st.success(),
        exit_code: st.code(),
        timed_out: false,
        status_desc: format!("Witness exited with status {st}"),
        stdout,
        stderr,
    })
}
