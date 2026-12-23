# macOS Intel in-place update proof (trial, verify first)

This directory is an independent, push-only acceptance harness for one
user-selected macOS Intel in-place update. It is **not** a release workflow, it
is **not** referenced by `ci.yml`, and it must not land on `main` before the
hosted run is reported and the user decides.

The harness was written against the reviewed prep stage and now binds to the
product-owned in-place trial seam (the same names the product implements:
`inplace-update-test`, `--inplace-test`, `ALLOTO_UPDATE_TEST_{ROOT,PORT,CASE}`).
It still fails closed unless that compiled fixture confinement contract is
recognized in source and its marker strings are proven compiled into both the
old and new executables before any launch. See
[Current hosted blocker](#current-hosted-blocker) for the product-side ABI
status, including the still-open no-ready timeout defect.

## What is proven, when the interface exists

The installed **app**, not the harness, performs the update. The harness only:

1. builds an isolated old and new side with the real repository packager and
   verifies the update helper is packaged beside the executable and in the
   update archive,
2. builds the repository's existing `alloto-update-sign` helper from the
   updater's own manifest/lockfile into a private proof target, signs the exact
   new app archive with the established inert test key, and independently
   verifies the signatures,
3. copies the verified old app into an isolated `Applications/Alloto.app`
   before any trigger and proves that old baseline once in the fixture build's
   explicitly inert no-case baseline mode under an allowlisted private
   environment (never an ordinary build/session fallback); all four case
   baselines are prepared before the first trigger, so no copy happens after
   the proof starts, and the build-tree app is never launched,
4. serves one literal `127.0.0.1` catalog plus the exact app archive,
5. launches the installed old app once per case with zero arguments, the
   allowlisted private environment, and the three case variables,
6. observes the installed path, executable/helper inode and digest, process
   start identity, executable vnode identity, liveness, complete HTTP GET
   deliveries, sanitized product markers, the durable activation record, and the
   PID-owned layer-0 window externally, and
7. stops the fixture and any process it launched after the verdict.

After the trigger it never copies, swaps, restores, rolls back, or launches the
new build itself. It does not perform readiness; it only observes whether the
product did.

## Recognized compiled fixture contract

Preflight and both observer commands refuse any launch unless
`contract.py` recognizes the compiled fixture confinement contract in
`crates/alloto-desktop` and the built executable contains the compiled fixture
marker strings. No HOME-only isolation claim is made: the private HOME/XDG/
TMPDIR values are defense in depth, not the confinement proof.

The recognized source contract is:

* the nondefault Cargo feature `inplace-update-test` exists and enables the
  compiled `update-test` synthetic session,
* `main.rs` refuses a launch naming any `ALLOTO_UPDATE_TEST_*` case variable
  unless `update_test_route_available()` passes, routes a zero-argument case
  launch through `run_update_trial_from_env()` before the ordinary UI, and
  keeps the helper/relaunch flags (`ALLOTO_UPDATE_READY_FD`,
  `ALLOTO_UPDATE_FAILED`),
* `ui/ordinary.rs` returns the synthetic, in-memory
  `OrdinaryCore::test_endpoint_disabled()` session under
  `#[cfg(feature = "update-test")]`, with the production session compiled only
  when both `update-test` and `test-endpoint` are absent; `ui/credentials.rs`
  binds `SessionOnlyCredentials` for the same feature, so no preference file,
  Keychain item, credential store, or real inventory/network route is reachable
  from the fixture session,
* `updater/mod.rs` selects only `hosted::backend_from_env()` for
  `backend_for_build` under `update-test` (the production backend is compiled
  only under `#[cfg(not(feature = "update-test"))]`), and requires the
  positively marked native Intel fixture route plus the canonical owner-only
  case-root executable,
* `updater/inplace.rs` preserves `RUNNER_TEMP`, all three case variables,
  `ALLOTO_UPDATE_TEST_TXN` and the nondefault fixture-only
  `ALLOTO_UPDATE_TEST_RENDEZVOUS` in `UPDATE_TEST_ENV` for **both** the helper
  and the product relaunch/restored-old children, so every product launch stays
  in the fixture route; it defines the durable record schema/path below, the
  30 s readiness timeout, the sanitized `ALLOTO_INPLACE_*` marks, the checked
  file/directory flush contract, and the startup recovery path.

The old and new **app** binaries must carry the feature-only `ALLOTO_UPDATE_TEST_*`
marks (including the typed artifact-integrity event) and window-readiness marks.
The corresponding **helper** binaries are checked separately for the
`ALLOTO_INPLACE_{COMMITTED,ROLLED_BACK,RECOVERY_REQUIRED,ERROR,READY_TIMEOUT}`
marks, not for app-only marks. The record schema is not a compiled-byte guard:
the helper only compares it against `TXN_SCHEMA`, so the literal need not
remain one contiguous string in the helper binary; it is bound from source and
from the real `state.json` record instead. The checks are repeated on the
installed pair before launch.

### Explicitly inert confined baseline mode

The baseline launch is the fixture build with **none** of the three case
variables set. In that compiled fixture mode `main.rs` takes neither the case
trigger nor the guard refusal; the session is the synthetic in-memory session
and no updater backend attaches, so no ordinary preference, Keychain item,
credential store, real inventory, or production network route is reachable.
This is the explicitly inert confined baseline mode permitted for this proof;
it is not an ordinary production build launched with a different HOME. The
observer proves the baseline window, original PID/start, executable vnode
identity bound to the hashed installed old file, and PID-owned window before
stopping it, and fails closed on any fixture case/failure marker in that log.

### Allowlisted launch environment

The app is never given an inherited environment. `launch_environment` builds
the exact allowlisted set for a case launch: private `HOME`/`CFFIXED_USER_HOME`,
`TMPDIR`/`TMP`/`TEMP`, `XDG_*`; fixed `PATH`, `LANG`/`LC_ALL`, `USER`/`LOGNAME`/
`SHELL`; `CFPREFERENCES_AVOID_DAEMON=1`; the five positive hosted runner
markers; canonical `RUNNER_TEMP`; and the three case variables including the
literal loopback port. The baseline environment is the same allowlist without
the runner/loopback/case variables. `os.environ` is never copied, ambient case
variables in the harness process are refused, and the code asserts the exact key
set before every launch.

## Two isolated builds and the real packager

`build.py` snapshots the exact pushed commit twice with `git archive` under one
owned `0700` root below `RUNNER_TEMP`. Only the disposable snapshot copies get
the distinct versions (`0.1.0` and `0.1.1`) in `Cargo.toml`, the `Cargo.lock`
entries of workspace members whose version inherits `[workspace.package]`
(the independent `alloto-updater` workspace keeps its own version), and both
Packager.toml top-level versions (`packaging/macos` and `packaging/windows`,
because the existing validator reads both configs). It then
calls the existing guarded `scripts/release/package-macos.sh` with
`--packager-flag=<flag>` (the `--packager-flag=` form is required for values
that begin with `--`) and the real `cargo-packager 0.11.8` executable.

The Intel packager output is unsigned. In each disposable attempt, `build.py`
ad-hoc signs the nested helper first, then the outer app, and rebuilds the
trial archive using tar's named-output form, as for sealed release packages.
This avoids stdout's zero padding after the gzip member. The manifest and
fixture signer use these exact sealed bytes; the unused DMG and release
packaging are unchanged.

For each side it verifies:

* exactly one native `x86_64` Mach-O slice (`lipo`) for both `alloto-desktop`
  and `alloto-update-helper`,
* `CFBundleShortVersionString`, `CFBundleIdentifier`, and
  `LSMinimumSystemVersion = 12.0`,
* the embedded macOS 12.0 build command via
  `scripts/check-macos-minimum.sh`,
* the archive is nonempty, at or below the configured 128 MiB trial ceiling,
  contains only `Alloto.app`, and contains the same executable and update
  helper digests as the packaged app.

The checked-out tree, product source, Cargo manifests, packaging scripts, and
committed matrix are never edited. Both snapshots, both packager attempts, and
the logs stay under the disposable proof root; nothing is installed into
`/Applications` and nothing is uploaded.

## Test-only trust and the exact fixture

The signer is built with `cargo build --locked --release --manifest-path
crates/alloto-updater/Cargo.toml --bin alloto-update-sign` and
`CARGO_TARGET_DIR` pointing at a private `0700` proof-root target, so the
updater's own workspace/lockfile is used and the shared build target is not.

`fixture.py` uses the repository's existing `alloto-update-sign` helper with the
published inert `[0x5a; 32]` seed from the updater test support. It writes the
seed only as an owner-only file below the fixture directory. The published
inert public key is pinned by SHA-256 (base64 form) and every signature is
independently verified with Apple CryptoKit before the proof starts. The
workflow invokes `fixture.py` directly with its flat options; there is no
`fixture.py sign` subcommand.

The signed catalog points at the exact new `Alloto_<version>_x64.app.tar.gz`
bytes, their exact size, SHA-256, and raw detached Ed25519 signature over those
bytes. The fixture server answers only:

* `/desktop/latest.json` with the signed envelope, and
* the exact archive path named by that envelope.

For `tampered`, the catalog and signature stay exact but the server flips one
byte of the served archive body. The product must refuse it before any install
or handoff.

**Complete GET bodies only.** The server records received requests separately
from delivered bodies. Only a `GET` whose complete body was written and flushed
without a client disconnect increments `complete_get`; `HEAD`, a disconnected
body, or a 404 never counts. The observer requires complete GET delivery of the
catalog and of the exact (tampered or untampered) archive body.

Signing failure, an unavailable helper, a changed published key, a signature
that does not verify, or archive bytes that differ from the build manifest all
stop the run before any baseline or trigger. No production key, Keychain item,
Apple environment, or user data is involved.

## Durable record, markers, and process identity

Verdicts come from external process/bundle facts plus the product's actual
sanitized output and durable record, never from a workflow success line:

* the installed executable and helper are identified by hashed file
  `(device, inode, size, mtime, SHA-256)`; the installed bundle directory inode
  and `Info.plist` digest are part of the unchanged-bundle witness,
* every running application process is identified by its actual OS executable
  vnode mapping (`/usr/sbin/lsof -nP -a -p PID -d txt`, device + inode + path)
  bound to one hashed installed file identity, never by the installed pathname
  alone,
* the original PID/start is captured from Darwin
  `proc_pidinfo(PROC_PIDTBSDINFO)` (`pbi_start_tvsec`/`pbi_start_tvusec`)
  immediately after launch and tracked independent of pathname; a process
  relabeled by pathname after an atomic swap cannot be confused with the
  original or a relaunch,
* `proc_pidpath`, `ps` PID discovery, and the tracked `PID`-owned layer-0
  window (`scripts/release/macos-window-id.swift`) complete the binding;
* product markers are read from the trigger log (the old app's stderr/stdout,
  inherited by the helper, candidate, and restored-old relaunch), and the
  durable record is read from
  `<case_root>/updater/activation/<txn>/state.json` with schema
  `alloto-desktop-in-place-trial/v1`.

### Product ABI bound by the observer

Path: `<case_root>/updater/activation/<txn>/state.json` where `<txn>` is the
product's `pid-nanos` transaction directory (a copied `alloto-update-helper`
must exist in that directory and hash to the record's `helper_sha256`).

Record fields (exact set, unknown/missing fields fail closed): `schema`,
`txn`, `phase`, `version`, `architecture`, `bundle_token`, `installed_app`,
`candidate_app`, `payload_sha256`, `payload_size`, `helper_sha256`,
`helper_pid`, `helper_start_sec`, `helper_start_usec`,
`old_pid`, `old_start_sec`, `old_start_usec`,
`child_pid`, `child_start_sec`, `child_start_usec`, `failure`.

`architecture` is the exact offered native architecture. `bundle_token` is the
existing pre-swap `PinnedSwap` identity evidence recorded before the exchange:
`parent_vnode:candidate_vnode:old_bundle_vnode:old_executable_vnode:old_sha256:
new_bundle_vnode:new_executable_vnode:new_sha256` (lowercase hex fields, 14
colon-separated parts). The observer binds its old/new digests to the build
manifest and, in the startup-recovery case, binds the pinned parent/candidate
vnodes and both bundle/executable vnode+digest identities to the externally
observed slots.

Observed phases: `prepared`, `armed`, `swapping`, `swapped`, `spawned`,
`child-stopped`, `rolling-back`, `rolled-back`, `committed`,
`recovery-required`, `swap-failed`. Observed failure values: `spawn-failed`,
`window-timeout`, `child-exited`, `invalid-ack`. The record's
`old_pid/old_start_sec/old_start_usec` must equal the launched original
PID/start; `version`, `installed_app`, `candidate_app`, `payload_sha256`, and
`payload_size` must match the offered transaction exactly.
The copied helper digest must also match the gated installed old helper. For
both positive helper cases the observer checks the unchanged exact helper
PID/start after reading the terminal phase and corresponding helper mark. The
helper must already have exited before app-only teardown starts. Signals used
during failure cleanup cannot contribute evidence to a passing verdict.

### Durability and startup recovery contract

* `updater/inplace.rs` uses checked flushes: regular files use Darwin
  `fcntl(F_FULLFSYNC)` with an `fsync` fallback only on `ENOTSUP`; real sync
  failures are returned. Directories use checked `fsync` on the pinned
  directory descriptor. Extracted files are flushed after their final mode and
  directories bottom-up; the transaction-directory and candidate-root parent
  entries are persisted before the exchange; both pinned parent directories
  are flushed after the swap and after any reversal.
* Before the swap the record persists `architecture` and the pre-swap
  `PinnedSwap` `bundle_token`. A flush error before the exchange stops without
  swapping. After the exchange, a post-swap flush or record failure leaves both
  bundles and the evidence in place, records `recovery-required`, and never
  claims durable success.
* An ordinary new startup (no helper handoff descriptors) opens the existing
  per-install OFD lock independently, without creating or replacing the lock.
  Only under that exclusive lock and with a unique eligible transaction
  (`swapping` only when the observed slots positively match the recorded
  swapped pinned identities, `swapped`, or `spawned` with no failure/rollback
  intent) does it verify the exact derived paths, both pinned identities,
  loaded Mach-O vnode/architecture/version, and reuse the reviewed
  prepared-candidate trust checks. Active helpers (busy lock), stale versions,
  corrupt/multiple/unverifiable state, and nonterminal rollback/recovery phases
  produce no mutation.
* The startup may finish only at the first ordinary window readiness point
  (the same second-frame callback used for READY). It emits the exact new
  process/txn bound `ALLOTO_INPLACE_STARTUP_FRAME txn=... pid=... start_sec=...
  start_usec=...` event before commit initiation and refuses to commit without
  that once-only event. It rechecks the journal and pinned identities, flushes
  both pinned parent directories, then writes the durable terminal `committed`
  record for the same transaction naming its own PID/start as
  `child_pid/child_start_sec/child_start_usec`, revalidates the exact persisted
  record under the held lock, and only then emits the post-flush success
  receipt `ALLOTO_INPLACE_STARTUP_COMMITTED txn=... pid=... start_sec=...
  start_usec=...`. It never exchanges, guesses or signals PIDs, promotes stale
  state, or removes either bundle or the journal. Journal/flush failures never
  block the ordinary window and never emit the success receipt.
* A visible terminal `committed` or `rolled-back` record without a matching
  certification is tentative: the writer's rename can expose the record before
  the parent directory flush succeeded. Before relying on a terminal record, a reader
  (`prepare_startup_recovery`/`scan_recovery_records`, `recovery_required_at`,
  and activation's recovery gate) acquires the existing independent
  nonblocking per-install OFD lock, verifies the exact transaction/path and
  pinned bundle token orientation for that phase, performs a checked re-flush
  of the exact state record file and its parent directory, and revalidates the
  same vnode/record and bundle identity. Only then does it persist an exact
  `terminal-certified.json` copy. Later readers re-flush and compare both
  records under lock without demanding that a historical transaction still
  own the installed slot. Busy lock, flush failure, or any
  identity mismatch leaves both bundles and all evidence intact and keeps the
  ordinary window usable (startup returns no recovery action and the session
  treats the state as recovery-pending); it never removes or exchanges a
  bundle. This certifies durability now, not that the original writer's flush
  succeeded.
* Helper-supervised children remain the only post-spawn record writers: they
  never run startup recovery, keep the two-frame READY behavior, and on a
  broken handoff close only this process's inherited OFD lock reference (never
  explicitly unlock the shared OFD) while reserving the inherited control
  descriptor so a later open cannot reuse it.

Sanitized markers parsed from the trigger log (the product currently emits
these exact strings; there is no `ALLOTO_INPLACE_ARMED` printed mark — `armed`
and the other intermediate phases live only in `state.json`):

| marker | meaning |
| --- | --- |
| `ALLOTO_UPDATE_TEST_CHECK available version=<v>` | catalog accepted, offered version |
| `ALLOTO_UPDATE_TEST_STAGED version=<v>` | artifact verified and staged |
| `ALLOTO_UPDATE_TEST_RESTART_ARMED version=<v>` | old app armed the helper |
| `ALLOTO_UPDATE_WINDOW_READY` | new child signalled its first window |
| `ALLOTO_INPLACE_COMMITTED` | helper committed the swap and child ready |
| `ALLOTO_UPDATE_TEST_NO_READY` | no-ready child started and paints no window |
| `ALLOTO_INPLACE_ROLLED_BACK` | helper restored old and relaunched it |
| `ALLOTO_INPLACE_READY_TIMEOUT txn=<txn> child_pid=<pid> elapsed_ms=<ms>` | test-feature-only helper mark at `ReadyOutcome::Timeout`: bounded monotonic elapsed milliseconds from the same `Instant` that formed the 30 s readiness deadline, tied to the exact transaction/child |
| `ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=download` | product rejected the altered artifact |
| `ALLOTO_UPDATE_TEST_REFUSED stage=download reason=Conflict` | matching tampered refusal |
| `ALLOTO_INPLACE_STARTUP_FRAME txn=<txn> pid=<pid> start_sec=<sec> start_usec=<usec>` | ordinary startup recovery's once-only exact new-process/txn second-frame event, emitted before commit initiation |
| `ALLOTO_INPLACE_STARTUP_COMMITTED txn=<txn> pid=<pid> start_sec=<sec> start_usec=<usec>` | post-flush success receipt emitted only after checked persistence and revalidation of the exact committed record |
| `ALLOTO_INPLACE_RECOVERY_REQUIRED reason=...` / `ALLOTO_INPLACE_ERROR reason=...` / `ALLOTO_UPDATE_WINDOW_READY_FAILED` | failure markers; fail closed in every case |

No synthetic events or marks are written by the harness.

## Cases

### `ready`

Complete success requires all of:

* the durable record is the single transaction, phase `committed`, failure
  `null`, `old_pid/start` equal to the original launched old process, and
  `child_pid/start` equal to the new live windowed process,
* markers: check available, staged, restart armed (all naming the new
  version), `ALLOTO_UPDATE_WINDOW_READY`, `ALLOTO_INPLACE_COMMITTED`, with no
  refusal/integrity/no-ready/rollback/recovery/error marker,
* external: the installed bundle at the same path has the new version and new
  executable digest; the original old process is gone; every live bound
  application process is the new installed identity; a distinct new process
  bound to the hashed installed new executable is live and owns one window; the
  state holds stable for 1 s.

### `no-ready`

Complete success requires all of:

* the candidate's running path and mapped executable vnode/digest match the
  currently installed new executable. Successful zero-window probes are
  distinct from multiple windows or failed probes. The candidate must be
  externally observed live with no window and then exactly exited; the first
  dead observation is not counted as time alive,
* the durable record is the single transaction, terminal phase `rolled-back`,
  `failure == "window-timeout"` (strict; `child-exited` fails closed with a
  reason because a candidate exiting after ~2 s does not prove the 30 s helper
  timeout), `old_pid/start` equal to the original old process, and
  `child_pid/start` equal to the externally observed candidate; observed phase
  history includes `spawned`. Exactly one test-feature helper
  `ALLOTO_INPLACE_READY_TIMEOUT txn=<txn> child_pid=<pid> elapsed_ms=<ms>` mark
  must bind that same transaction and candidate PID with `elapsed_ms >= 30000`;
  the helper emits it at `ReadyOutcome::Timeout` from the same monotonic
  `Instant` that set `READY_TIMEOUT` (bounded to `u64` milliseconds). Sampled
  observer liveness is not accepted as timeout proof,
* markers: check available, staged, restart armed (naming the new version),
  `ALLOTO_UPDATE_TEST_NO_READY`, and `ALLOTO_INPLACE_ROLLED_BACK`; no
  window-ready/committed/refused/integrity/recovery/error marker,
* external sequence after candidate exit: the original old bundle inode and
  digest are restored at the same path within a **separate 30 s restore bound**;
  then a **distinct** relaunched old process
  (new PID/start, distinct from original and candidate) bound to the restored
  hashed old file is live and windowed within a **separate 5 s relaunch bound**.
  Exit, restoration, and window observations have independent monotonic
  timestamps, and the bounds account conservatively for sampling uncertainty.
  The original old process and the candidate are gone; the final state holds
  stable for 1 s.

### `tampered`

Complete success requires all of:

* complete GET delivery of the catalog and of the altered artifact body (a
  HEAD, disconnect, or partial body never counts),
* the product log contains the actual
  `ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=download reason=artifact-integrity`
  event. A generic download `Conflict` can accompany it but is not evidence
  of integrity rejection on its own. No staging,
  restart-armed, window-ready, no-ready, committed, rolled-back, recovery, or
  error marker appears,
* no durable activation record, transaction residue, or other fixture process
  is observed (no handoff),
* the installed bundle's app directory inode, executable device/inode/size/
  mtime/SHA-256, helper inode/SHA-256, `Info.plist` digest, and version remain
  unchanged in every sample and at the final check,
* the exact same original PID/start (captured independently of pathname)
  remains alive, bound to the hashed installed old executable, and owns its
  window at the final check; no other application process, executable image, or
  handoff ever appears; the state holds stable for 1 s after the integrity
  rejection marker and complete GETs are observed.

### `startup-recovery`

Complete success requires all of:

* the old app trigger performs the real verified check, download, restart and
  helper swap. Only for this fourth case, the trigger environment carries the
  nondefault fixture-only `ALLOTO_UPDATE_TEST_RENDEZVOUS` private directory.
  The helper pauses at a bounded (30 s) rendezvous only after the verified
  actual `RENAME_SWAP` and the durable `swapped` record, before any child
  spawn, writes its private `swapped` marker naming the transaction, and polls
  for a `SIGKILL` command,
* while the rendezvous holds, the observer externally corroborates the pinned
  slots and exact owned helper: the durable record is the single transaction
  in phase `swapped` with no failure/child; the installed parent and candidate
  root vnodes equal the recorded token; the installed slot is the exact new
  bundle token and the candidate slot is the exact old bundle token; the
  helper PID/start equals the record identity, is owned by the current user,
  maps the copied `txn/alloto-update-helper` vnode with the recorded digest,
* the old app starts the fixture-only supervisor from its pinned helper copy.
  The supervisor spawns the exact product helper with the original arguments,
  control and lock descriptors, then closes its copies before `GO`. The
  helper waits on the exact old app with the same production exit gate before
  exchanging. The observer requires the old app's clean exit and matching
  `NOTE_EXIT` mark; only the verified helper and its separate direct parent
  can remain live at the rendezvous,
* after verifying the slots and processes, the observer requests the command.
  The supervisor publishes the private `SIGKILL` command and times its own
  direct `waitpid` from publication. `reap.json` must prove the exact helper's
  `WIFSIGNALED` and `WTERMSIG == SIGKILL`
  within the evidence's own bounded deadline before the supervisor exits,
  leaving the durable `swapped` record and both pinned bundles unchanged.
  Helper disappearance, a non-parent event, or a plain exit code such as 137
  is never accepted as wait status; the observer also corroborates the exact
  supervisor identity, the helper's `ppid`, and the exact command file
  vnode/digest bound in the evidence,
* the observer then launches the installed new app with zero arguments on the
  standard path with no handoff descriptors. The fixture rendezvous directory
  is used only for the second-frame acknowledgment in this launch. The launch
  must not auto-trigger any trial/check/download (no new HTTP request and no
  fixture trigger/refusal/readiness/error mark in its log),
* success requires the verified installed image bound to the hashed new
  executable, the exact launched PID's owned window, the exact new
  process/txn bound once-only second-frame event, its acknowledgment while the
  exact `swapped` record still holds before commit initiation, the
  durable committed terminal record, and the post-flush success receipt after
  checked persistence, all in monotonic event order: phase `committed`,
  failure `null`, unchanged helper/old identities, architecture and
  `bundle_token`, and `child_pid/start` equal to the exact launched startup
  PID/start. A visible unconfirmed terminal (missing or early receipt) or an
  early commit (terminal observed before the second-frame gate) fails even
  with an eventual window or late receipt. Both pinned bundles and the
  transaction journal (state record and copied helper) must remain; the helper
  stays dead. The state holds stable for 1 s.

This fourth case uses no disk-full or power-loss injection; the only fault is
the fixture-only helper self-SIGKILL at the exact post-swap durable boundary.

## Trigger and runner

Only a push to the exact same-repository branch
`desktop-product/mac-inplace-intel-proof` triggers this workflow. There is no
`workflow_dispatch`, tag, pull request, schedule, or `workflow_run` trigger, and
it does not need `main`.

Every run starts with a case-sensitive guard for the exact workflow name/ref,
repository, branch, GitHub-hosted `macos-15-intel` runner (`RUNNER_ARCH=X64`,
native `x86_64`, no Rosetta/Apple-silicon posture), macOS 12+, a real GUI
session (`launchctl print gui/<uid>` and the console owner), the Swift
toolchain, and no ambient `ALLOTO_UPDATE_TEST_*` variables. Then it checks out
the pushed commit, verifies `HEAD`, a clean tree, and `origin/<branch>`.

The job has `contents: read` only. It uses no environment, secret, write token,
paid runner, self-hosted runner, artifact upload, release, tag, deployment,
Developer ID signing, notarization, or Apple environment approval.

All writes are below one atomically created `0700` proof root under
`RUNNER_TEMP`; per-case roots are `0700` and owned by the runner user. The root
is removed after successful teardown (or when no baseline or case ran); after
an incomplete observation it is left to disposal of the hosted runner. Evidence
is printed to the job log and step summary only.

## Current hosted blocker

The known product ABI from immutable trial commit `a4b16d6` does not have the
verifier-specific artifact-integrity event, the durable exact helper identity,
the recorded pinned-swap/architecture evidence, or the startup recovery path
required above; preflight fails closed until those product changes are present.
The no-ready child in that old snapshot also exits after about 2 s and cannot
prove `window-timeout`. The updated product path and all four cases still need
hosted Intel runtime evidence; no observer-generated marks or cleanup substitute
for it.

This branch is not pushed, dispatched, or merged by the authoring session.

## Files

| file | role |
| --- | --- |
| `.github/workflows/desktop-mac-inplace-intel-proof.yml` | push-only trial orchestration, guards, case loop, summary, cleanup |
| `contract.py` | recognized compiled fixture confinement contract, product marker/record constants, compiled marker check |
| `preflight.py` | fail-closed runner/source/interface gate before any proof action |
| `build.py` | two isolated real-packager builds and payload/helper verification |
| `fixture.py` | test signing, independent signature verification, exact loopback server, complete-GET accounting |
| `observe.py` | inert confined baseline proof, one-launch case trigger, external PID/start/image/window observation, durable record/marker binding, verdict and summary |
| `ed25519_verify.swift` | independent CryptoKit Ed25519 verifier for the exact bytes |
| `tests/test_fixture_contract.py` | offline contract tests for the four-case registration, pinned-swap token evidence, startup-recovery event ordering/receipt acceptance and false-pass rejection, and direct-parent SIGKILL wait-status evidence |
