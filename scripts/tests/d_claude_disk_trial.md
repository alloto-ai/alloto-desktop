# D Claude-3p real-disk transaction round trip — dormant

`d_claude_disk_trial.py` is a dormant follow-up to the established D Claude-3p
synthetic boundary proof. It is not the D write suite, not a candidate runner
and not a native writer. It accepts no candidate, no arbitrary command and no
caller-supplied path, and it is a hosted trial only. Its sole optional input is
the explicit diagnostic-only boolean described below. It touches no
real Claude profile, no real credential, no CLI and no restart.

`d_claude_disk_trial_manifest.json` is the fixed approved manifest. It pins the
reviewed compiled workload's source SHA-256, the fixed synthetic seed/applied
bytes, the two writable roots, the protected synthetic paths, the live read
control, the sealed artifact path, the network contract, and the exact #50 and
#40 pins it composes. The harness pins the manifest's own SHA-256. A CLI
argument cannot replace any of them.

## What runs, in order, in one hosted job

1. The established `d_claude_isolation.py --prove-boundary` proof runs first,
   in the same process and job, completely unchanged. Its positive and negative
   filesystem/network controls, protected snapshot, direct-interpreter identity
   check and permission/ACL checks still apply. The disk trial does not start
   if that proof is not `status: passed`.
2. The reviewed #40 pinned Rust toolchain module is loaded only after its source
   SHA-256 and every pin it carries (version, host, rustc/cargo commits, channel
   and archive hashes, component set) match this manifest. The official channel
   manifest and distribution archive are downloaded, hash-checked, extracted and
   installed with the archive's official installer into a private temp prefix;
   the installed component tree is verified against the archive's manifests, and
   the actual `rustc -vV`/`cargo -V` release, commit and host are checked before
   use. There is no mutable toolchain action, no rustup remote and no ambient
   toolchain fallback.
3. The fixed workload is built with that verified cargo from the locked graph
   (`--locked`) into a **new empty** `CARGO_HOME` and target directory, with the
   private nondefault `d-disk-trial` test feature. Exactly one sealed Cargo
   `profile.test` lib artifact is selected. Its bytes are copied into the
   synthetic scratch, frozen to owner-private `0500`, fsynced, hashed, and the
   sealed copy is re-read and re-hashed immediately before launch. The sealed
   path is what runs.
4. The one fixed compiled libtest workload runs under a separately scoped
    `sandbox-exec` profile. Unlike the permissive #50 profile, this profile has a
    **read allowlist**: the harness-created `scratch/` subtree (including the
    sealed executable), its ancestors as metadata only, and exactly three
    runtime file paths: `/usr/lib/dyld`, `/usr/lib/libSystem.B.dylib`, and
    `/usr/lib/libiconv.2.dylib`. No system directory or cache tree is allowed.
    The synthetic host home and sensitive synthetic home directories remain
    explicitly read-denied. The live `read-control/canary` is a sibling of
    `scratch/`, has no special deny, and relies on the default read denial.
    The unsandboxed harness opens it just before launch and verifies its exact
    bytes, owner, mode and single-link identity. Writes are allowed only in the
    manifest-pinned synthetic `Claude-3p/configLibrary` and backup roots.
    The compiled write process has **no network allowance at all**: no
    loopback exception, no external allowance. The harness independently
    proves its synthetic loopback listener is live before launch, then the
    workload must observe an explicit sandbox `EACCES`/`EPERM` for that live
    target and for the fixed non-service external control before it writes. A
    timeout, a connection refusal or a success is rejected, so a dead target
    cannot stand in for confinement. #50's own before/after positive loopback
    controls remain unchanged. No real host user path is named by the profile
    or the workload.
5. The workload derives its root only from the harness-created working
   directory. It refuses unless that directory is the fixed private synthetic
   tree, and it verifies the fixed environment strings match those derived
    paths rather than using them as path sources. Before any create attempt or
    connection the workload must observe an allowed scratch read and an actual
    `EACCES`/`EPERM` from a read-only `open` of the live control. An allowed
    open, missing file, or local validation failure is not a denial. It then
    probes the live loopback target and the external control and requires an
    explicit sandbox errno from both **before either file-creation probe runs**;
    timeout, refusal and success are rejected. If the runtime cannot load or
    this gate fails, the workload never reaches its create or write step; there
    is no broader fallback.

## What the workload proves

It composes only the already reviewed #47/#53 pure primitives
(`plan_edit`/`restore_inference_models` and the `apply`/`restore` transaction
sequencing) through one test-only `TransactionStore` over real files. Positive
write fixtures carry one explicit, valid, eligible `behaves_as` because an
annotated catalog is the only write instruction; an unannotated successful
catalog never writes the list and may only restore a proven app-owned field.
It performs:

1. a durable staging of a field-only, owner-private (`0600`) undo receipt
   (file and parent directory fsynced) before any replacement, then a
   byte-preserving replacement of only `inferenceModels`;
2. a failed staged backup (the next receipt path is obstructed) that must not
   replace the document or remove the earlier receipt;
3. an equivalent-catalog no-op that must not stage, write or allocate an id;
4. a stale compare-and-swap (a simulated concurrent commit moves the undo
    token) that must be rejected without moving a document byte and keep its
    staged receipt. To count, setup and its required syncs must succeed, and the
    reread target must have changed only the undo commit token from `1` to `4`,
    with live receipt `1` and sequence `4`. A restore through the rejected
    receipt is refused by the existing
   `StaleField` mismatch path because the document no longer equals the receipt's
   written field. The evidence does **not** claim the separate live-pointer
   check, which this path does not reach;
5. a reopen from disk and a restore of the exact original bytes, preserving the
   opaque placeholder, every unrelated member, key order/whitespace and the
   owner-private `0600` permissions;
6. an unannotated catalog with no live receipt: an unchanged no-op with no
   stage, write, id allocation or restart signal;
7. unannotated -> annotated: the positive fixture carries an explicit, valid,
   eligible `behaves_as`, so the same eligible rows re-apply as an annotated
   object and a plain string, staging exactly one field-only receipt;
8. annotated -> unannotated: the exact current bytes, binding, live committed
   receipt and complete ancestry prove the field was app-owned, so one restore
   compare-and-swap returns the exact prior user bytes without staging another
   receipt, preserving every unowned member.

Every replacement propagates its file and parent-directory sync failures: a
failure before the rename is a rejection, and a failed parent sync after the
rename is reported as uncertain instead of being called durable. The trusted
Python harness then independently re-reads and verifies the restored profile
bytes/hash/mode, the exact configLibrary and backup entries, the receipts (strict
field-only key set, exact field bytes, no profile-only bytes, `0600`), the undo
state, the transaction sequence, the unchanged live read control, the sealed
artifact and the unchanged protected snapshot. The workload's own report is
byte-free and path-free.

## What this does not prove

The fixture owns exclusive access to its synthetic profile. That
**fixture-owned exclusivity is not a native compare-and-swap** against a live
Claude Desktop process. This trial proves no file locking, no cross-process
arbitration, no filesystem-notification race, no real profile identity and no
real credential handling. It does not prove inode, ACL or extended-attribute
preservation beyond the checked bytes and mode, and the file fsync plus parent
directory fsync is not a crash-consistency proof.

The strict read allowlist is itself unproven until the authorized hosted run
observes the denial; the workload fails closed before writing if it is not
observed. The confined workload is a Rust libtest binary, and the build step is
outside the confinement. The #50/#55 hosted isolation `status: passed` is
evidence for the synthetic boundary only; it is **not** treated as Rust proof.
This trial does not authorise a D write suite, a live/default writer, a native
fallback, a restart path, or any real config, credential, network, CLI or
user-home work.

## Hosted wiring

`.github/workflows/d-claude-disk-trial.yml` is dispatch-only, main-only,
`macos-15`, `contents: read`, with no `sudo`, account provisioning, candidate
fetch or external service. Its only input is the optional `probe_startup`
boolean, default `false`, which selects the diagnostic-only list mode instead
of the ordinary disk round trip. Its first step is the same
case-sensitive shell trust guard, then the pinned
`actions/checkout` checkout of the exact `github.sha`, then a
`git rev-parse HEAD` and clean-tree check before any repository code runs. It
runs the synthetic contract tests, then one step that performs the #50 boundary
proof, the #40 verified installation, the new-target build, the seal and the
confined round trip. It uses no mutable toolchain action.

The workflow is staged for review and is **not dispatched by this branch**, and
the disk test is **not run on a developer Mac**. The script refuses outside the
exact GitHub-hosted main context.

## Diagnostic-only startup probe

`--probe-startup` is an explicit diagnostic-only mode, not a second write path.
It reuses the exact same hosted gate, boundary proof, reviewed #40 toolchain,
locked build, seal and stage sequence. It additionally requires
`ALLOTO_D_CLAUDE_DISK_PROBE=1`; the existing isolation and disk opt-ins still
apply unchanged. The workflow exposes this only through its single optional
`probe_startup` boolean input, which defaults to `false`; when false the
existing disk round-trip step runs exactly as before. The probe step and the
disk step are mutually exclusive, and the probe never chains into the disk
round trip. A probe run reports its own distinct check name, so a green probe
can never satisfy a branch-protection rule for the ordinary real-disk round
trip.

The probe runs the exact reviewed sealed binary with only the fixed libtest
selection `--list --exact claude_desktop::transition::disk_trial::d_disk_round_trip`.
`--list` does not execute the test body, the child environment omits both the
disk opt-in and the live loopback port, and the sandbox profile reuses the same
read allowlist while denying every file write and all network with no write
allowance at all. It performs an independent full private-tree snapshot before
launch (including the fixture roots, read control and sealed artifact) and
rechecks the same snapshot plus the sealed identity, live read control and
empty fixture roots afterwards. Traversal errors fail closed; the probe does
not silently skip a directory. The child receives closed stdin, and its
stdout/stderr are drained through pipes under a fixed time and byte cap with
process cleanup; no file target or unbounded communicate call is used. Output
is capped and redacted: only `termination`
(`signal:N`/`exit:N`/`timeout`/`launch-error`), `test_listed` yes/no,
`snapshot_match` yes/no and the postcondition outcome are reported. Setup
failures likewise report only fixed sanitized phase/termination codes.
Raw stdout, stderr, libc values, host paths and logs are never echoed. A
non-clean exit, a missing or extra listed test, a changed snapshot or a failed
postcondition fails closed with that bounded diagnostic and never writes a
fixture.

This probe proves only whether the sealed libtest harness can start, load and
list its one fixed test under the strict sandbox. It does not prove the test
body, the transaction writes, a live Claude process, a native writer or any D
write-suite capability.

## Local verification only

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d_claude_disk_trial.py' -v
python3 -B scripts/tests/d_claude_disk_trial.py --check-manifest
cargo test --offline --locked -p alloto-core --lib claude_desktop::
cargo test --offline --locked -p alloto-core --lib --features d-disk-trial \
  claude_desktop::transition::disk_trial -- --skip d_disk_round_trip
actionlint .github/workflows/d-claude-disk-trial.yml
```

These commands never run the sandbox, never install the hosted toolchain,
never build the sealed hosted artifact and never create a real profile. The
default feature set does not compile the disk entry point. The feature-enabled
command compiles it but excludes its execution; only the pure fixture-byte,
read-gate and stale-race checks run.

**This does not authorise D write-suite execution.** No write suite, candidate,
native writer or real Claude desktop profile is reachable from this harness.

### Local re-review record (#56, base `fa6cd7b`)

- `test_d_claude_disk_trial.py`: 47 passed; `test_d_claude_isolation.py`: 53 passed;
  `test_d1_toolchain_preflight.py`: 25 passed (existing Python tar extraction
  deprecation warning).
- The two Rust commands above: 41 and 3 passed respectively; the real-disk entry
  point was not run. Manifest check, `rustfmt --check` on the changed Rust file,
  and `actionlint 1.7.12` on the dormant workflow succeeded.
- No sandbox or hosted run: the exact runtime allowlist's compatibility with the
  hosted image and the live OS open denial remain unverified.

### Fixture compatibility follow-up (base #56 `2195fff` + local #59 `cac4999`)

- Positive write fixtures now carry one explicit, valid, eligible `behaves_as`;
  the annotated object/plain-string fixture bytes, the stale field, the final
  receipt set (`1, 3, 6`) and the final commit/sequence (`7`) are re-pinned.
- Steps 6-8 add the unannotated no-op (no write or restart), unannotated ->
  annotated re-apply, and proven annotated -> unannotated prior-user-bytes
  restore. No engine, production writer, workflow, sandbox, permission, fixed
  root or runtime guard changed.
- Local checks: 47 disk contract tests, 53 unchanged isolation tests, 56
  default `claude_desktop::` Rust tests, the three non-disk `disk_trial` tests
  with `--skip d_disk_round_trip`, `cargo fmt --check`, feature clippy and
  `--check-manifest` passed. The real-disk workload itself, the sandbox,
  toolchain install and hosted run were not executed.
