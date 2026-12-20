# Config-write isolation (D1)

`d1_config_isolation.py` is the reusable guard for tests that write client
configuration. It never trusts redirected environment variables alone.

```sh
# Run the D1 command only after an OS-level proof.
python3 scripts/tests/d1_config_isolation.py -- <command> [args...]

# Prove the guard on this machine without running a command.
python3 scripts/tests/d1_config_isolation.py --check-only
```

Run `--check-only` in the disposable macOS guest/runner, not on a developer
profile with real client credentials. The proof attempts only writes that the
sandbox must deny, but a broken sandbox is still a failure on a disposable
machine, not on a real profile.

What it does:

1. Derives the real config roots from the **original** environment: `HOME`,
   `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `PROGRAMDATA`, `OneDrive`, the four
   XDG directories and, on Windows, the shell Known Folders.
2. Starts a write sandbox that denies every one of those roots. macOS seatbelt
   (`sandbox-exec`) is the proven backend.
3. Proves the denial with exclusive sentinel writes and a successful control
   write inside the disposable sandbox. A successful write to a real config path
   is a hard failure.
4. Runs the command with `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, the
   XDG set, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `HERMES_HOME` and `TMPDIR`/`TEMP`/
   `TMP` redirected into the sandbox. The workspace and Cargo/Rustup homes stay
   writable so the toolchain works.
5. Snapshots real config metadata (no file contents) before and after and fails
   if anything changed, even when the command failed. Unchanged is reported only
   after the command has finished.

Exit codes: `0` passed, `2` no proven backend so **nothing ran**, `3` proof or
postcheck failed, otherwise the command's own status. There is no environment-
variable-only fallback.

## Platform support

| Platform | Status |
| --- | --- |
| macOS | Proven with seatbelt; integrate into the hosted macOS lane |
| Linux | Refuses to run (exit 2): no proven OS backend. Use a disposable guest |
| Windows | Refuses to run (exit 2): real profile Known Folders are not proven writable-denied |

Do not weaken the Windows/Linux refusal to make a test job pass. Add a backend
first, with the same positive control and postcheck.

## First adopter

A D1 lane that currently runs ignored config-writing tests should wrap them:

```sh
python3 scripts/tests/d1_config_isolation.py -- \
  cargo nextest run --locked --workspace --profile ci --run-ignored only
```

Narrow `--run-ignored only` to the D1 test binary once the suite has its own
filter. Run `--check-only` first on a fresh hosted macOS runner to confirm the
proof, then include the wrapped command in the same job.

## Tests

```sh
python3 -m unittest discover -s scripts/tests -p 'test_d1_config_isolation.py'
```

The integration tests use a fake "real" home tree under a temporary directory,
so they never touch the developer's own config. They are skipped where
`sandbox-exec` is unavailable; the fail-closed tests still run.