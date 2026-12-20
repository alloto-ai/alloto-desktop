# D Claude-3p real-disk transaction round trip — dormant

`d_claude_disk_trial.py` is a dormant follow-up to the established D Claude-3p
synthetic boundary proof. It is not the D write suite, not a candidate runner
and not a native writer. It accepts no candidate, no arbitrary command and no
caller-supplied path, and it is a hosted input-free trial only. It touches no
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
   **read allowlist**: only the harness-created scratch, the fixed trusted
   system runtime paths (`/System`, `/usr/lib`, the dyld cache, `/dev/null`,
   `/dev/urandom`, temp ancestors as metadata only) and the sealed executable
   are readable. A separate live synthetic read control, the synthetic host
   home and the fixed sensitive synthetic home directories are explicitly
   read-denied. Writes are allowed only in the manifest-pinned synthetic
   `Claude-3p/configLibrary` and backup roots. External network is denied; only
   the harness's live loopback control is allowed. No real host user path is
   named by the profile or the workload.
5. The workload derives its root only from the harness-created working
   directory. It refuses unless that directory is the fixed private synthetic
   tree, and it verifies the fixed environment strings match those derived
   paths rather than using them as path sources. Before its first write it
   performs a non-writing confinement observation: reading its own scratch must
   be allowed, and reading the separate live read control must fail with an
   explicit `EACCES`/`EPERM`. A timeout, refusal or allowed read is not
   accepted. There is no fallback to the permissive profile; if the observation
   does not prove the strict confinement, the workload stops before writing.

## What the workload proves

It composes only the already reviewed #47/#53 pure primitives
(`plan_edit`/`restore_inference_models` and the `apply`/`restore` transaction
sequencing) through one test-only `TransactionStore` over real files. It
performs:

1. a durable staging of a field-only, owner-private (`0600`) undo receipt
   (file and parent directory fsynced) before any replacement, then a
   byte-preserving replacement of only `inferenceModels`;
2. a failed staged backup (the next receipt path is obstructed) that must not
   replace the document or remove the earlier receipt;
3. an equivalent-catalog no-op that must not stage, write or allocate an id;
4. a stale compare-and-swap (a simulated concurrent commit moves the undo
   token) that must be rejected without moving a document byte and keep its
   staged receipt. A restore through that receipt is refused by the existing
   `StaleField` mismatch path because the document no longer equals the receipt's
   written field. The evidence does **not** claim the separate live-pointer
   check, which this path does not reach;
5. a reopen from disk and a restore of the exact original bytes, preserving the
   opaque placeholder, every unrelated member, key order/whitespace and the
   owner-private `0600` permissions.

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

`.github/workflows/d-claude-disk-trial.yml` is dispatch-only, no inputs, no
secrets, main-only, `macos-15`, `contents: read`, with no `sudo`, account
provisioning, candidate fetch or external service. Its first step is the same
case-sensitive shell trust guard, then the pinned
`actions/checkout` checkout of the exact `github.sha`, then a
`git rev-parse HEAD` and clean-tree check before any repository code runs. It
runs the synthetic contract tests, then one step that performs the #50 boundary
proof, the #40 verified installation, the new-target build, the seal and the
confined round trip. It uses no mutable toolchain action.

The workflow is staged for review and is **not dispatched by this branch**, and
the disk test is **not run on a developer Mac**. The script refuses outside the
exact GitHub-hosted main context.

## Local verification only

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d_claude_disk_trial.py' -v
python3 -B scripts/tests/d_claude_disk_trial.py --check-manifest
cargo test --locked -p alloto-core --lib
cargo test --locked -p alloto-core --lib --features d-disk-trial \
  claude_desktop::transition::disk_trial
```

These commands never run the sandbox, never install or execute the toolchain,
never build the hosted workload and never create a real profile. Ordinary
`cargo test` does not compile the disk entry point because it is behind the
private nondefault `d-disk-trial` test feature. With the feature, the disk test
prints `status: skipped-local` unless the exact harness-created working
directory is present, so it changes no file. The deterministic fixture-byte
test does run: it pins the fixed seed/applied bytes and the existing `StaleField`
mismatch classification to the reviewed pure editor.

**This does not authorise D write-suite execution.** No write suite, candidate,
native writer or real Claude desktop profile is reachable from this harness.
