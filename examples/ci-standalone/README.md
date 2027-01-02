# Portable Standalone Ket CI Examples

These examples demonstrate reproducible standalone `ket check` and `ket land` automation on clean Linux, macOS, and Windows runners without installing or starting `ket daemon`.

See [docs/ci-standalone-cli-contract.md](../../docs/ci-standalone-cli-contract.md) and [docs/cli-contract.md](../../docs/cli-contract.md) for the full contract, exit codes, and redaction guarantees.

## Portable Python 3 Helper (`check_and_land.py`)

`check_and_land.py` uses only the Python 3 standard library, closes `stdin` (`DEVNULL`), consumes `#426` structured `--json` reports from `stdout` (or JSON error envelopes from `stderr`), prints a deterministic summary JSON document, and propagates Ket's exact exit code without weakening mandatory verification.

### Dry-Run Verification (`ket check`)

```bash
KET_HOME="$RUNNER_TEMP/ket-home" \
TMPDIR="$RUNNER_TEMP/ket-tmp" \
python3 examples/ci-standalone/check_and_land.py check \
  --dir . \
  --actor ci-bot \
  --cert-file "$RUNNER_TEMP/ci-bot.cert.json" \
  --fresh
```

### Verified Landing with Explicit Credentials (`ket land`)

```bash
KET_HOME="$RUNNER_TEMP/ket-home" \
TMPDIR="$RUNNER_TEMP/ket-tmp" \
python3 examples/ci-standalone/check_and_land.py land \
  --dir . \
  --key-file "$RUNNER_TEMP/ci-bot.key.json" \
  --cert-file "$RUNNER_TEMP/ci-bot.cert.json" \
  -m "Automated CI update"
```

### Windows PowerShell (`pwsh`)

```powershell
$env:KET_HOME = Join-Path $env:RUNNER_TEMP "ket-home"
$env:TEMP = Join-Path $env:RUNNER_TEMP "ket-tmp"
python examples/ci-standalone/check_and_land.py check `
  --dir . `
  --actor ci-bot `
  --cert-file (Join-Path $env:RUNNER_TEMP "ci-bot.cert.json")
```

## GitHub Actions Matrix Snippet (Linux, macOS, Windows)

```yaml
jobs:
  ket-verify:
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest, windows-latest]
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@<pinned-40-char-sha>
        with:
          persist-credentials: false
      - name: Verify standalone with structured output
        shell: bash
        env:
          KET_HOME: ${{ runner.temp }}/ket-home
          TMPDIR: ${{ runner.temp }}/ket-tmp
        run: |
          mkdir -p "$KET_HOME" "$TMPDIR"
          python3 examples/ci-standalone/check_and_land.py check --dir . --fresh
          ket fsck --json < /dev/null
```

## Exit Code Handling in CI Scripts

- `0`: Verified / landed cleanly.
- `3` (`E_VERIFICATION_FAILED`): Type error, witness/test failure, or verification timeout.
- `4` (`E_CONFLICT`): Superposition or causal/structural conflict with the live Frontier.
- `5` (`E_STALE_STATE` / `E_STALE_PLAN`): Frontier moved or contention retries exhausted.
- `6` (`E_PERMISSION_DENIED`): Capability, policy, or certificate denial.
- `7` (`E_SERVICE_UNAVAILABLE`): Active local daemon ownership transition or unreachable remote.
- `8` (`E_MISSING_DEPENDENCY`): Missing `.ket` workspace, missing external tool (`tsc`, `python3`, `cargo`, test runner), missing sandbox primitive, or `deps_changed`.
- `130` (`E_CANCELLED`): Cancelled by `SIGINT`/`SIGTERM` or outer CI timeout.
