# Config-write tests — hosted runner standard (Round 5)

The 25 ignored config-write cases run only as the last steps of the `macos-15`
desktop job (`macos_suites` in `.github/workflows/desktop-probe.yml`), on a
GitHub-hosted runner. A hosted runner is a disposable virtual machine; that is
the isolation standard for these tests. Tart, throwaway accounts, cold or offline builds, pinned source
archives, trusted pins, and post-cancellation cleanup are not required and are
not used by this standard.

## Rules

- Both markers must be true before a test may mutate anything:
  `GITHUB_ACTIONS=true` and `RUNNER_ENVIRONMENT=github-hosted`.
  `isolated_mutation_test_tempdir` asserts both, and every ignored case calls
  it before its first mutation. A local run refuses by panicking.
- The job redirects `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`,
  `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`,
  `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `HERMES_HOME`,
  `CLAUDE_DESKTOP_CONFIG_DIR`, `TMPDIR`, `TEMP` and `TMP` below
  `RUNNER_TEMP`. Cargo's own cache and rustup home stay at their original
  locations so the ordinary cached toolchain still resolves.
- Before and after the suite (even after a build or test failure) the job
  hashes the original runner `~/.claude`, `~/.codex` and
  `~/Library/Application Support/Claude*`. Only the digest is printed; a
  mismatch fails the job. Configuration contents are never printed.
- Cargo is the ordinary online, cached invocation:
  `cargo test --locked -p alloto-core --lib -- --ignored --format pretty --color never`.
  There is no offline flag, cold build, pinned archive, trusted pin or
  temporary account.
- The job summary lists every case with executed/pass/fail/not-run, grouped
  Execute 20, File operations 3, Recovery record 2. A build failure, a missing
  case, an extra or duplicate case, or an `ignored` result fails the job
  instead of passing.
- `ci-gate` requires the suite by name on every MergeSpan queue candidate that
  changes product code, and on scheduled and manual runs. Pull requests do not
  run macOS jobs, so a failure here first shows up on the candidate.
- Do not run the write suite locally, including under Tart, and do not export
  the two markers to make it run. Production write gates stay closed in this
  change.

macOS 15 runs all 25 cases. Windows is intentionally absent: seven cases are
`#[cfg(unix)]`, so a Windows job would only compile and run 18. The four new
round trips preserve the existing 0644 and 0600 modes of a config inside a
0755 directory; they are Unix-only (Linux/macOS), and macOS 15 remains the
required hosted run. Add Windows later only as a complete matrix.

## Optional manual CLI setup smoke

A separate manual-only `cli-setup-smoke` job in `.github/workflows/ci.yml` has
one opt-in `workflow_dispatch` boolean, `cli_setup_smoke` (default `false`).
It is not in `ci-gate.needs`. It uses the same original-home snapshot and
post-hash checks as the 25 cases, but runs on its own hosted macOS 15 ARM64
runner. Before any override it hashes the original
runner HOME, then creates one owned private direct child
`R=$(mktemp -d "$RUNNER_TEMP/alloto-installed-smoke-XXXXXX")` under the
canonical absolute `RUNNER_TEMP`, and launches with the installed-smoke layout:
`HOME=CFFIXED_USER_HOME=$R/home`, `TMPDIR=$R/tmp/`, and
`XDG_{CONFIG,CACHE,DATA,STATE}_HOME=$R/app-state/{config,cache,data,state}`.
It rejects directory links, requires the private root and dirs, and unsets
`CLAUDE_CONFIG_DIR`/`CODEX_HOME` and the Windows/other client overrides so the
native fixtures live at `$HOME/.claude` and `$HOME/.codex` and the setup state
is `$HOME/Library/Application Support/Alloto/desktop`. It builds the real
`alloto-desktop --features test-endpoint` binary and runs the setup CLI against
the existing #74 `scripts/client-verification/loopback_server.py`:

- `status` with no arguments (the read-only install inventory), unchanged
  synthetic configs, and no setup state root created.
- `configure --client claude-code|codex --key-stdin`, repeated, through the
  real positive parser path, with separate targets.
- One-target `undo` after an unmanaged edit while the other target stays
  configured, a clean `undo --all`, and a mixed `undo --all` where the conflict
  row stays unchanged with exit 1 while the second target is restored.
- Report JSON schema and exit statuses, private live/state/backup modes, exact
  synthetic Codex `auth.json` and `config.toml` restoration, and no synthetic
  key in any captured output.

The state check requires owner-only directories and files, exact `0600` live
Codex auth and retained official-auth backups, and a `0700` lock directory. An
empty lock file may be `0600` or `0644`, but only when it is a regular file, has
no symlink, has the runner owner, has zero bytes, and has no group/other write
bit. Credential-bearing files and backups get no such exemption.

The smoke uses controlled `PATH` with synthetic `claude`/`codex` shims, so
install discovery sees only the synthetic commands. The setup CLI runs with
`CLAUDE_CONFIG_DIR`/`CODEX_HOME` unset, so it reads and writes the native
fixtures under the synthetic `$HOME/.claude` and `$HOME/.codex`, never a real
user directory. The binary reads only the explicit integer
`ALLOTO_TEST_ENDPOINT_PORT` from the fixture; the assertions require the
literal `127.0.0.1` origin and reject `api.alloto.ai`.
Pull-request, queue-candidate, scheduled and default manual runs skip the job,
so the 25-case inventory and the required `ci` check semantics do not change.
No client is launched, no real user configuration or key is read, and no new
workflow or verification script is added. A compile is not a result: only the
executed commands and their exit statuses are recorded. The smoke fails closed
when the reviewed B write gates are not open in the built revision.

## Manual native post-upgrade undo trial

`.github/workflows/desktop-post-upgrade-undo.yml` is a separate manual-only
`workflow_dispatch` on a standard hosted macOS runner. One arch is selected per
dispatch through the required `runner` choice: `macos-15-intel` (native
x86_64) is the default and first option, and `macos-15` (native arm64) remains
available through the same workflow and harness. The selection drives
`runs-on`, and both the guard and the harness require that label's exact
native `RUNNER_ARCH` (`X64` or `ARM64`), `uname -m` machine (`x86_64` or
`arm64`), and `hw.optional.arm64` probe, so an emulated or mislabelled host
fails closed. It is not part of `ci.yml`, `ci-gate`, or any automatic trigger.
Dispatch it from `main` with two distinct full lowercase 64-hex reviewed SHAs:
`reviewed_old_sha` must be the pinned
`e1c2f25fdac1e70ae3f76bc3b18474baa8e9f1c8bd84f9ba6d1777fc6708fda0` trial
baseline, and `reviewed_new_sha` must equal the main dispatch `GITHUB_SHA`.
Both commits must carry the two open setup write gates; the old must be an
ancestor of the successor. The pinned old packager and Core already choose the
native Intel x86_64 or ARM64 Rust target from the running host, and the existing
version injection still patches the successor copy only, so this selection does
not patch pinned source beyond that injection.

The pinned `e1c2f25` snapshot predates the ARM64-or-X64 setup-CLI gate: its
compiled test-endpoint CLI accepts only `RUNNER_ARCH=ARM64`
(`crates/alloto-desktop/src/ui/ordinary.rs`), even though its packager and Core
build Intel. The harness therefore preflights the pinned snapshot's own gate and
stops an Intel selection with a precise message instead of building. A reviewed
main commit (`b95fb55`, #108) carries the ARM64-or-X64 setup-CLI gate;
re-pinning `reviewed_old_sha` to it would enable the Intel cell. Until that pin
is approved, dispatch `macos-15` (ARM64) for this cell.

`scripts/tests/post_upgrade_undo_trial.py` snapshots both commits with
`git archive` under one private, canonical `RUNNER_TEMP/alloto-installed-smoke-`
child. The old snapshot stays version `0.1.0`; the new snapshot is patched to
`0.1.1` only inside its temporary copy. It then builds two independent real
unsigned `scripts/release/package-macos.sh --test-endpoint` DMGs, one per
snapshot, on the selected runner. Each DMG carries the selected packager arch
suffix (`x64` on Intel, `aarch64` on ARM64), and each staged executable must
lipo-report that single native architecture. Each DMG is rehashed before
mount; the mounted and installed executables must match the digest of the
adjacent staged `Alloto.app` and the selected native architecture, and the
installed digest is rechecked before every CLI launch. `Alloto.app` is copied
with `ditto --noclone` to the same scratch install path. Only the installed
executable is run.

The fixture reuses the #98 layout: synthetic `HOME`/`CFFIXED_USER_HOME`,
`TMPDIR`, and the four XDG roots under the private root, native `.claude` and
`.codex` files, a controlled `PATH`, and the #74 loopback server. The old
installed CLI configures both Claude Code and Codex. The trial requires a v2
configure journal (staged and written begins plus commit), one applied record
per client, private baselines, and the original Codex auth bytes in a `0600`
backup. Backup reads and inventories require owned, owner-private, single-link
regular files beneath real `0700` directories inside the scratch root.
The trial appends non-managed Claude editor/note and Codex sandbox edits,
installs the successor over the same `Alloto.app` path, re-checks the journal
and backup identity, and runs the successor's installed `undo --all`.

Success requires two `not_configured` rows, byte-identical old configure records
in `history`, the exact pre-undo journal bytes retained as a prefix (with old and
final line counts reported separately), no appended begins for old configure
mutations, no active records,
both managed fields removed, the later user edits preserved, and the original
Codex auth bytes restored at `0600`. The read-only `status` command is not used:
it cannot prove that the successor recognized the old journal. The trial reports
only the commands that actually ran for the selected arch and claims no GUI,
Settings, Key, Windows, signed-build, release, or updater behavior. No real
client configuration, credential, keychain item, production endpoint, signing
identity, environment approval, upload, or deployment is used. Local
verification is inert:
`python3 -B scripts/tests/test_post_upgrade_undo_trial.py`,
`actionlint .github/workflows/desktop-post-upgrade-undo.yml`, and
`git diff --check`.

## Obsolete and dormant paths (retained, not run)

These belong to the withdrawn offline/Tart/trusted-pins line. They are kept in
the tree but are not part of the current standard. Do not delete them here;
their removal is the user's decision.

Workflows:

- `.github/workflows/d1-isolation.yml`
- `.github/workflows/d1-toolchain-preflight.yml`
- `.github/workflows/d1-dependency-trial.yml`
- `.github/workflows/d1-registry-intake.yml`
- `.github/workflows/d1-git-source-intake.yml`
- `.github/workflows/d-claude-isolation.yml`
- `.github/workflows/d-claude-disk-trial.yml`

Scripts and fixtures:

- `scripts/tests/d1_config_isolation.py` and
  `scripts/tests/test_d1_config_isolation.py`
- `scripts/tests/d1_hosted_isolation.py` and
  `scripts/tests/test_d1_hosted_isolation.py`
- `scripts/tests/d1_toolchain_preflight.py` and
  `scripts/tests/test_d1_toolchain_preflight.py`
- `scripts/tests/d1_dependency_inputs.py`,
  `scripts/tests/d1_dependency_trial.py`,
  `scripts/tests/d1_registry_intake.py`,
  `scripts/tests/d1_git_source_intake.py`,
  `scripts/tests/d1_workspace_source_intake.py`,
  `scripts/tests/d1_workspace_successor_inputs.py`, their `test_d1_*`
  modules, and the two `d1_*` manifests/`d1_trusted_pins.json`
- `scripts/tests/d_claude_isolation.py`,
  `scripts/tests/d_claude_fixture.py`,
  `scripts/tests/d_claude_disk_trial.py`, their `test_d_claude_*` modules,
  and the `d_claude_*` manifests/Markdown notes

For the current change, local verification is nonwriting only:

```sh
actionlint .github/workflows/ci.yml .github/workflows/desktop-probe.yml
cargo fmt --all -- --check
```

A compile-only check (for example `cargo test --locked -p alloto-core --lib
--no-run`) is optional only when the local cache is already present and the
run stays bounded. Never run the `--ignored` suite locally.

---

## Historical draft material (obsolete; kept for reference)

### What the guard checks

1. Looks up the effective OS account's home independently of `HOME` and
   protects both locations when they differ. It includes configured client
   roots (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `HERMES_HOME`,
   `CLAUDE_DESKTOP_CONFIG_DIR` and the four XDG directories) and both homes'
   client defaults, including `~/.config/Claude-3p/configLibrary`. A missing
   account home or a supplied root that is relative, absent or redirected
   blocks the command. An unset inherited `HOME` is not required.
2. Refuses symlinks rather than inspecting their targets: this includes links
   in protected paths' ancestors and inside candidate directories. The parent
   snapshots metadata (not file contents), including lexical ancestor and root
   identities, and checks the same locations after the proof or command. Any
   traversal error or observed change fails the guard.
3. Validates the parent before allocation. The default is `/private/tmp` on
   macOS, not an inherited temporary-directory setting. `--sandbox PATH`
   requires an absolute, nonexistent path under a validated parent outside
   both homes and all configured roots. The staging directory is private.
4. Uses `/usr/bin/sandbox-exec` and the macOS `sandbox_check` SPI to query
   `file-write-create` on genuinely absent names, `file-write-data` on existing
   targets, and `file-read-data`/`file-read-metadata` on existing config
   candidates. The probes do not open the protected files or attempt a write,
   link, create or removal in a protected tree. All staging writes are inside
   the disposable sandbox.
5. Requires every exact path/operation pair to be permitted under a permissive
   reference profile first. The same queries must then report the exact
   parent-defined outcomes under the enforcing profile, including an allowed
   fresh-create control inside the sandbox. A missing entry, unexpected result,
   duplicate, or unavailable or ambiguous query blocks the command. The
   enforcing profile protects both homes and configured roots, with writable
   staging, workspace and explicitly configured Cargo/Rustup locations only
   where those write allowances do not overlap protected config.
6. If the proof passes, runs the command with home, client config and temp
   variables redirected into staging. This is a targeted filesystem policy
   check, not verification of every filesystem operation or a network sandbox.

Linux and Windows refuse to launch (exit `2`). A failed proof or metadata
postcheck returns `3`. Otherwise the guard returns the command's exit status
(`0` for a successful `--check-only`). A missing or changed private macOS SPI
is not a reason to fall back to environment-only isolation.

## Hosted boundary scaffold — disabled

**No hosted isolation proof exists. This scaffold does not authorize candidate
execution or config-writing tests.** The #22 wrapper and required CI are
unchanged. `.github/workflows/d1-isolation.yml` is dispatch-only from `main` and
contains only a refusal step: it reports `refused` and exits `2` without
checkout, candidate fetch, toolchain installation, `sudo`, or test execution.
The `d1_hosted_isolation.py` CLI also exits `2` before using any arguments or
opening any paths, including its draft internal helper modes. No flag,
environment variable, or candidate SHA can open either gate.

The immutable list in `scripts/tests/d1_trusted_pins.json` still contains only
the reviewed `45d1ad4` guard commit and the `29b0da0` merge that preserves it.
The new #17 head `582c923` is not authorized. No moving PR ref can grant trust.

The dormant helper keeps the draft synthetic-account/scratch checks, snapshot,
bounded artifact staging, and offline build/test logic. Its artifact selector
requires one `profile.test` library artifact with the exact path Cargo ID
`path+file://<reviewed-source>/crates/alloto-core#0.1.0`, the corresponding
manifest and `src/lib.rs`, and the unit-test executable under `target/debug/deps`.
Result accounting requires each of the 21 named terminal rows exactly once
(`execute` 16, `fsops` 3, `store` 2), a single final footer consistent with those
rows, and zero failures/ignored tests for success. A terse or summary-only result
is not evidence. These checks have synthetic coverage only.

Do not enable the workflow or helper until a separate review verifies both:

1. **Cold dependency and toolchain provenance.** The network-enabled candidate
   fetch and mutable toolchain action were removed, not replaced by a proven
   fetcher. Cold preparation must use independently reviewed, allowlisted and
   pinned dependency inputs (including transitive registry and git sources),
   verify their checksums/revisions, and use an independently pinned toolchain
   and immutable installer or artifacts. Candidate Cargo manifests, lockfiles,
   config, and environment must not drive a network-enabled command. The
   candidate build and test must stay offline and OS-denied network access.
2. **Full process-tree shutdown and account cleanup.** The draft bounded runner
   only waits for and can kill its direct child. It does not prove descendant
   termination before staging, postchecks, or cleanup, including on timeout,
   output overflow, or cancellation. Draft deletion checks account absence by
   both name and UID after deletion, but that lookup has not been verified on
   the hosted image and does not prove process quiescence. A hosted proof needs
   OS-backed containment and verified teardown of both throwaway accounts.

## Trusted dependency ledger — inert

`d1_dependency_inputs.py` is the #36 A2 dependency-only work package. It
derives package identities, checksums, and Git commits only from the exact
reviewed `5c2d40d` `Cargo.lock` (`REVIEWED_LOCK_SHA256`). Its scoped origins are
the crates.io index, the exact `zed-industries/gpui` revision, and the three
workspace packages. A different lock is rejected: any delta needs a separately
reviewed exact-SHA ledger first. There is no URL, path, flag, environment, or
automatic-expansion input.

The module does not prepare a fixture, freeze files, fetch, build, or use a
cache, and its CLI only refuses with exit `2`. The separate Round 4 A2 trial
below exercises the fixture-scale download/vendor/offline boundary; it does not
prove the full closure. The later registry-intake slice derives and verifies
only the 638 immutable crates.io archives when manually dispatched from `main`.
The later Git-source-intake slice verifies only the 18 Git-pinned GPUI
workspace package manifests at their fixed commit and root tree when manually
dispatched from `main`. The full 659-package closure, the three workspace
packages, cold offline build, hosted toolchain provenance, network isolation,
process cleanup, and cancellation remain unproved. Synthetic coverage:

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d1_dependency_inputs.py' -v
```

## Toolchain preflight — Round 4 A first slice

Workflow: `.github/workflows/d1-toolchain-preflight.yml`
Check: `toolchain-preflight`

This is a separate, input-free `workflow_dispatch` job for the exact
`alloto-ai/alloto-desktop` `main` ref on a GitHub-hosted `macos-15` runner. An
exact shell guard runs before the pinned trusted checkout action and checks
the manual event, repository, ref, workflow ref and 64-character SHA; the
action checks out that exact SHA and a post-check binds `HEAD` to it. The job
uses a read-only token. It does not use a candidate, `#17`, `sudo`, new
accounts, rustup, a dependency closure, publish, deploy, or the inert `#31`
gate.

The script downloads the official pinned Rust channel manifest and
`rust-1.100.1-<host>.tar.xz` archive, verifies their exact hashes, and
independently checks the channel's version/commit and archive URL/hash plus the
archive's components and `rustc`/`cargo` bytes. It extracts only the reviewed
components and installs them with the archive's official `install.sh` into a
private synthetic temp prefix; no rustup remote or self-update path is used.

Before any installed file is opened, the verifier walks the physical Darwin
temp ancestry and the installed prefix with no-follow directory handles. It
rejects links and special files throughout the prefix, including in installer
bookkeeping. It then checks the component list and hashes every file in the
reviewed `rustc`, `cargo` and `rust-std` manifests against the verified archive.
The `bin`, top-level `lib` files and host `bin`/`lib` inventories must match;
missing, changed or unexpected relevant files fail closed. Release, commit
and host probes run only after that tree proof.

An empty `CARGO_HOME` and target are created and a fixed dependency-free example
is compiled with `cargo build --locked --offline` and run under a `sandbox-exec`
profile that denies all networking and writes outside the temp tree. A real
loopback listener first accepts an unsandboxed same-user control, then the same
connection is denied through the profile with `EPERM`/`EACCES` only, and the
same still-live listener accepts a second unsandboxed control afterwards. A
timeout or connection refusal is not accepted as denial. The report records the
runner, 64-character `GITHUB_SHA`, channel/archive hashes, component tree
hashes, network checks, build/run exit codes and the example marker.
Prerequisites fail closed. The script prints bounded JSON directly to the job
log; neither the script nor the workflow writes a report file.

This slice does not prove the full Alloto dependency closure, process-tree
cleanup, cancellation, accounts or a candidate. Run only the benign synthetic
tests and actionlint on a host:

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d1_toolchain_preflight.py' -v
actionlint .github/workflows/d1-toolchain-preflight.yml
```

## Dependency trial — Round 4 A2

Workflow: `.github/workflows/d1-dependency-trial.yml`
Check: `dependency-trial`

This is a separate, input-free `workflow_dispatch` job for the exact
`alloto-ai/alloto-desktop` `main` ref on a GitHub-hosted `macos-15` runner. It
does not use a candidate, `#17`, `#31`, `#36`, `sudo`, new accounts, process-tree
cleanup, cancellation, publish, deploy, or any client/user configuration. It
reuses the reviewed `#40` toolchain module and `#42` inventory module only after
their exact pinned SHA-256 bytes have been checked; the same check runs before
ordinary tests or any import/execution of those modules. It records the `#42`
pinned Alloto dependency inventory as the baseline handoff without building or
running Alloto.

The fixture is the reviewed `#36` draft fixture (`a289f9a`): one crates.io
package (`cfg-if` 1.0.0, checksum
`baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd`) and one
local Git package. The fixture source hashes, registry checksum, manifest/lock
and deterministic Git commit `df71bbd10f27845f2e9547c8ef90b61da22e8257` (tree
`91cf1d3f4d0d4a63a01bdfada3c873d72ac95510`) are independently checked before
use. The reviewed `.cargo/config.toml` fixes the crates.io sparse protocol and
disables Git CLI fetching; the only Git URL is the private local `file://`
fixture.

The script materializes the reviewed `Cargo.toml`, `Cargo.lock`,
`.cargo/config.toml` and local Git repository in a private `0700` scratch tree
from pinned bytes, freezes files to `0444` and directories to `0555`, and takes
a snapshot that records content, mode, owner, device and inode before any
network step. The trial-local downloader allows only the two exact `#40`
`https://static.rust-lang.org/` URLs and
`https://static.crates.io/crates/cfg-if/cfg-if-1.0.0.crate`. It rejects all
redirects before following them and verifies the pinned SHA-256 of each
response. This is an application-level rule, not OS per-host egress control.

The script reconstructs a fresh sanitized vendor source from the verified crate
archive and the verified local Git input, writes Cargo's
`.cargo-checksum.json` entries, authenticates the vendor tree, and freezes it
read-only. A sanitized read-only `CARGO_HOME/config.toml` maps `crates-io` and
the exact local Git source to that vendor directory. Both build profiles deny
data reads of ambient `.cargo/config` and `.cargo/config.toml`, with an exact
exception for that build's frozen, hash-checked fixture `.cargo/config.toml`.
This supplements the preflight config audit. The `CARGO_HOME` contains no
registry index or cache; the directory source replaces `crates-io` entirely.
The frozen source, vendor source, build config and toolchain are re-verified
immediately before the build, and the separate build target must be empty.

The locked offline build and the fixture binary run under an OS profile that
denies networking and writes to the source, vendor and build-config roots; only
the disposable target/home/tmp/logs are writable. A real loopback listener
tests the ordinary build profile's denial with unsandboxed positive controls
before and after. The two
dependency-resolving Cargo invocations use `--locked --offline` under OS
network denial; the earlier version-only `cargo -V` probe is unsandboxed. The
negative build retains the Git vendor package but omits `cfg-if`. It must fail
with Cargo's exact offline diagnostic naming `cfg-if` from the negative
directory source replacing `crates-io` and the reviewed fixture that requires
it. The frozen manifest and lock pin `cfg-if` at 1.0.0; Cargo's diagnostic
does not print the version. The report goes directly to the job log; no report
file is written.

This trial proves only the two-package fixture boundary. The full 659-package
Alloto closure, the `#31` gate, the `#36` candidate runner, process-tree
cleanup, cancellation, accounts, and hosted candidate execution remain
unproved and need separate reviewed work. The workflow is not dispatched by
this branch; it must be merged and manually dispatched from `main`. Run only
the benign synthetic tests and actionlint on a host:

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d1_dependency_trial.py' -v
python3 -B -m unittest discover -s scripts/tests -p 'test_d1_dependency_inputs.py' -v
actionlint .github/workflows/d1-dependency-trial.yml
```

## Registry intake — Round 4 A2 continuation

Workflow: `.github/workflows/d1-registry-intake.yml`
Check: `registry-intake`

This is a separate, input-free `workflow_dispatch` job for the exact
`alloto-ai/alloto-desktop` `main` ref on a GitHub-hosted `macos-15` runner. An
exact shell guard runs before the pinned trusted checkout action and checks
the manual event, repository, ref, workflow ref and 64-character SHA plus the
trusted `github-hosted`/`macOS`/`ARM64` runner markers; the action checks out
that exact SHA and a post-check binds `HEAD` to it. The Python launch check
repeats the same context and runner checks. Both the synthetic tests and the
intake use the approved isolated interpreter invocation
`/usr/bin/python3 -I -B -S`, so ambient Python startup hooks, user site and
`PYTHON*` overrides are ignored. The job uses a read-only token. It does not
use a candidate, `#17`, `#31`, `#36`, `sudo`, new accounts, a build, a cache,
publish, deploy, or client/user configuration.

The script verifies the `#42` module bytes before import/exec and requires the
exact reviewed `5c2d40d` lock and ledger pins. It filters the ledger to the 638
registry packages and derives exactly one lower-case URL of the form
`https://static.crates.io/crates/<name>/<name>-<version>.crate` from each exact
ledger name and version; there is no URL, path, flag or environment override.
Any non-approved source, unsafe identity character, non-HTTPS URL, userinfo,
port, query, fragment, percent escape or uppercase URL fails before transport.

For every archive the downloader uses an empty proxy handler and an
unauthenticated opener with no auth, cookie or netrc handler, sends only one
fixed User-Agent, refuses redirects before following them, requires status 200
and the exact response URL, and hashes capped response chunks directly in
memory. No archive file is ever persisted and there is no cleanup step that
could hide retention. The fixed TLS context removes `SSL_CERT_FILE`,
`SSL_CERT_DIR` and `SSLKEYLOGFILE` before context creation and restores them
afterwards, requires certificate and hostname verification and TLS 1.2 as the
minimum version, checks that key logging is disabled, and fails closed without
any weaker fallback. Integrity rests on the pinned Cargo.lock SHA-256 metadata,
not certificate pinning.

The downloader bounds each archive to 64 MiB and the total to 2 GiB. It also
checks any declared `Content-Length`, so a silent short read or an invalid or
repeated length header fails, and catches HTTP framing/truncation errors such
as `IncompleteRead`. These failures produce a bounded JSON failure report with
the current package identity, verified count and a finished timestamp; they
never produce a traceback or a stale `running` status. The 60-second request
timeout is a per-socket-operation timeout, not a wall-clock deadline; the
workflow's 45-minute job timeout bounds the whole run. The bounded report goes
directly to the job log and no report file is written. The redirect/proxy rule
is an application-level policy, not OS per-host egress control.

When manually dispatched, this slice is limited to showing that the 638
immutable registry archives are available at their fixed crates.io URLs and
match the reviewed checksums; the hosted run has not happened yet. The 18
Git-pinned packages, three workspace packages, cold offline build, lifecycle,
cancellation, process cleanup, accounts, candidate execution and the full
closure remain separate unproved work. The workflow is not dispatched by this
branch; it must be merged and manually dispatched from `main`. Run only the
benign synthetic tests and actionlint on a host:

```sh
/usr/bin/python3 -I -B -S -m unittest discover -s scripts/tests -p 'test_d1_registry_intake.py' -v
/usr/bin/python3 -I -B -S -m unittest discover -s scripts/tests -p 'test_d1_dependency_inputs.py' -v
actionlint .github/workflows/d1-registry-intake.yml
```

## Git source intake — Round 4 A2 continuation

Workflow: `.github/workflows/d1-git-source-intake.yml`
Check: `git-source-intake`

This is a separate, input-free `workflow_dispatch` job for the exact
`alloto-ai/alloto-desktop` `main` ref on a GitHub-hosted `macos-15` runner. An
exact shell guard runs before the pinned trusted checkout action and checks
the manual event, repository, ref, workflow ref, 64-character SHA plus the
trusted `github-hosted`/`macOS`/`ARM64` runner markers; the action checks out
that exact SHA and a post-check binds `HEAD` to it. The Python launch check
repeats the same context and runner checks. Both the synthetic tests and the
intake use the approved isolated interpreter invocation
`/usr/bin/python3 -I -B -S`. The job uses a read-only token. It does not use a
candidate, `#17`, `#31`, `#36`, `sudo`, new accounts, a build, a cache,
publish, deploy, or client/user configuration. The separate #58
registry-intake slice verified the 638 crates.io archives on hosted macOS;
this slice does not repeat or claim that work.

The script verifies the `#42` module bytes before import/exec and requires the
exact reviewed `5c2d40d` lock and ledger pins plus agreement with the `#42`
module origin and revision constants. It derives the 18 Git package identities
(name, version and the fixed
`git+https://github.com/zed-industries/gpui?rev=531fd5df2f7fb9c6f8406f885c5254dfa5755ba9#531fd5df2f7fb9c6f8406f885c5254dfa5755ba9`
source) from the reviewed ledger, and re-validates the exact lower-case HTTPS
`github.com/zed-industries/gpui` origin and full 40-character pin before use;
the fetch re-checks the single-entry origin and revision allowlists before it
runs Git. Any other origin, revision, checksum, identity or count fails closed;
there is no URL, path, flag or environment override.

The script creates a private `0700` scratch directory under the fixed Darwin
temp parent, initialises a bare SHA-1 repository from an empty template and
runs one depth-1 fetch of only the pinned commit from the fixed HTTPS origin.
The child environment is built from scratch (no ambient `HOME`, `GIT_*`,
proxy, `SSL_*` or credential variables): global and system Git config are
`/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_COUNT=0`, ceiling
directories are pinned to the scratch root, and only the `https` transport
protocol is allowed. `core.hooksPath` points at an empty scratch directory;
there are no tags, no submodules, no checkout, no repo-controlled hook,
filter, script or asset execution, no proxy, no credential helper or askpass
prompt, netrc/credential-store use is unavailable through the empty
environment and cleared helper, HTTP empty and proactive authentication are
explicitly disabled (`http.emptyAuth=false`, `http.proactiveAuth=none`), no
redirects (`http.followRedirects=false`), no fallback origin and no weaker TLS
policy (`http.sslVerify=true`). The scratch repository must contain no refs,
no `FETCH_HEAD`, no packed refs, no remote/url/hook config keys and only the
empty-template object store layout (an empty legacy `branches` directory is
tolerated).

The script rehashes the raw commit and root tree objects with Git's own SHA-1
object format, requires the commit to equal the reviewed pin, and bounds the
accepted fetched store (256 MiB and 50000 objects), tree listing (20000
entries), tree/commit objects and each `Cargo.toml` manifest (256 KiB, at most
512 candidates). It reads only regular-file `Cargo.toml` blobs from the pinned
tree; symlink and gitlink entries are never followed. It parses each manifest
as a bounded TOML subset, resolves `[workspace.package]` version inheritance,
and requires every one of the 18 ledger identities to match exactly one
workspace manifest in the pinned commit tree. The tree ID is recorded, not
independently pinned by the `#42` ledger. The 300-second fetch and 60-second
plumbing deadlines apply before shutdown; the workflow's 30-minute job timeout
bounds the run. Each Git command's stdout and stderr are capped while read.
On overflow or timeout, the runner attempts to terminate the direct child and
waits up to five seconds, then attempts to kill it and waits up to five more
seconds if necessary. It fails explicitly if reaping cannot be confirmed and
never echoes captured output. The output cap is not a cap on the fetch
transport's pack download.
The accepted-store bounds are enforced only after the single fixed-origin
shallow fetch and before any manifest is read; the Python layer does not impose
a streaming byte cap on Git's HTTP transport, and process-tree cleanup and
cancellation on timeout are not proved. An oversized report falls back to a
bounded failed document and the process exits nonzero even if verification
otherwise passed. The private scratch repository is removed after the run and
nothing is retained for a build or cache. The bounded report goes directly to
the job log and no report file is written.

When manually dispatched, this slice is limited to verifying the fixed commit,
its root tree and the 18 workspace package manifest identities; the 638
crates.io archives (the separate #58 slice), the three workspace packages,
cold offline build, lifecycle, cancellation, process cleanup, accounts,
candidate execution and the full 659-package closure remain separate unproved
work. The workflow is not dispatched by this branch; it must be merged and
manually dispatched from `main`. Run only the benign synthetic tests and
actionlint on a host:

```sh
/usr/bin/python3 -I -B -S -m unittest discover -s scripts/tests -p 'test_d1_git_source_intake.py' -v
/usr/bin/python3 -I -B -S -m unittest discover -s scripts/tests -p 'test_d1_dependency_inputs.py' -v
actionlint .github/workflows/d1-git-source-intake.yml
```

### Historical verification (obsolete)

Run only the hosted scaffold's synthetic tests on a real host:

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d1_hosted_isolation.py' -v
```

This command creates no accounts, runs no `sudo` or native probes, and executes
no candidate code. The #22 wrapper's separate macOS integration tests exercise
the native policy query; run them only in a disposable guest, not as part of
the hosted scaffold verification.
