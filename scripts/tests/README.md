# Config-write isolation (D1)

`d1_config_isolation.py` is the reusable guard for tests that write client
configuration. It never trusts redirected environment variables alone and never
writes into a real client config directory, even when the sandbox policy is
misconfigured.

```sh
# Run the D1 command only after an OS-level proof.
python3 scripts/tests/d1_config_isolation.py -- <command> [args...]

# Prove the guard on a disposable macOS machine without running a command.
python3 scripts/tests/d1_config_isolation.py --check-only
```

What it does:

1. Requires a canonical, existing account home. Missing, relative, filesystem-
   root, broken-symlink and non-directory homes are refused. Configured roots
   are canonicalised too: `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `HERMES_HOME`,
   `CLAUDE_DESKTOP_CONFIG_DIR`, the four XDG directories and, on Windows, the
   shell Known Folders. A configured root that is absent, relative or ambiguous
   is refused.
2. Adds credential-bearing candidates: client dot directories, `.claude.json`,
   Claude Desktop `Library/Application Support/Claude`, XDG client directories,
   and each explicit config root. Valid symlinks are protected at their canonical
   target; broken symlinks are refused.
3. Validates the canonical allocation parent **before** creating anything, then
   creates a fresh mode-0700 sandbox. An existing `--sandbox` path is refused so
   pre-existing entries can never be staged.
4. Denies writes under the protected roots and denies reads of every config
   candidate, so the child cannot read real credentials.
5. Uses the root-owned `/usr/bin/sandbox-exec` launcher and verifies every
   expected denial with non-mutating syscalls inside the sandbox:
   - `open(O_WRONLY)` without writing for write-data;
   - same-file `link()` for write-create (expects `EEXIST` when allowed and a
     permission denial when protected);
   - `open(O_RDONLY)` without reading data for read denial.
   A control create/write/read/link/remove cycle runs only in the fresh sandbox.
   A returned exit status of 0 is not accepted alone: the parent re-parses every
   result and requires the exact expected coverage.
6. Snapshots metadata of the exact same protected candidates before and after,
   and aborts on any traversal error. The postcheck runs after a failed proof,
   a failed child and an unstartable child as well as on success.
7. Runs the child with `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, the XDG
   set, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `HERMES_HOME`,
   `CLAUDE_DESKTOP_CONFIG_DIR` and `TMPDIR`/`TEMP`/`TMP` redirected into the
   sandbox. The workspace and Cargo/Rustup homes remain writable, but a writable
   toolchain root that overlaps a protected candidate is refused.

Exit codes: `0` passed, `2` no proven backend or unsafe root so **nothing ran**,
`3` proof, coverage, traversal or postcheck failure, otherwise the child status.
There is no environment-variable-only fallback. No network/egress isolation is
claimed.

## Platform support

| Platform | Status |
| --- | --- |
| macOS | Proven with `/usr/bin/sandbox-exec`; integrate into the hosted macOS lane |
| Linux | Refuses to run (exit 2): no proven OS backend. Use a disposable guest |
| Windows | Refuses to run (exit 2): real profile Known Folders are not proven writable-denied |

Do not weaken the Windows/Linux refusal to make a test job pass. Add a backend
first, with the same non-mutating checks, exact coverage, private staging and
postcheck.

## Limits

- The macOS proof covers the operations used by this guard (`write-data`,
  `write-create`, `read`) through real syscalls under Seatbelt. It cannot prove
  every possible sandbox operation or a future macOS behaviour change.
- Same-file `link()` is the create-policy probe; the control run proves that the
  mechanism works on the sandbox filesystem. A filesystem that cannot answer it
  fails the proof.
- `sandbox-exec`/Seatbelt is deprecated; if it disappears or changes, the guard
  fails closed instead of falling back to environment variables.
- No network/egress isolation is claimed. Loopback fixtures are not the subject
  of this guard.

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

The integration tests use fake "real" home trees under a temporary directory and
a disposable sandbox, so they never touch the developer's own config. They are
skipped where `sandbox-exec` is unavailable; root and fail-closed tests still
run.