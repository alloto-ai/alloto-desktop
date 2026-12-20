# D Claude-3p real-disk transaction round trip — dormant

`d_claude_disk_trial.py` is a dormant follow-up to the established D Claude-3p
synthetic boundary proof. It is not the D write suite, not a candidate runner
and not a native writer. It accepts no candidate, no arbitrary command and no
caller-supplied path, and it is a hosted input-free trial only. It touches no
real Claude profile, no real credential, no CLI and no restart.

`d_claude_disk_trial_manifest.json` is the fixed approved manifest. It pins the
reviewed compiled workload's source SHA-256, the fixed synthetic seed and
applied bytes, the two writable roots, the protected synthetic paths, the
network contract, and the exact isolation manifest/fixture pins it composes.
The harness pins the manifest's own SHA-256, and the manifest, workload source
and fixture bytes are read from beside the script. A CLI argument cannot
replace any of them.

## What runs, in order, in one hosted job

1. The established `d_claude_isolation.py --prove-boundary` proof runs first in
   the same process and job. Its positive and negative filesystem and network
   controls, its protected snapshot, its direct-interpreter identity check and
   its permission/ACL checks are unchanged. The disk trial does not start if
   that proof is not `status: passed`.
2. The one fixed compiled libtest workload runs under the same reviewed
   `sandbox-exec` profile built by the established harness. It may write only
   the manifest-pinned synthetic `Claude-3p/configLibrary` and backup roots and
   may read only inside its private `/private/var/tmp/alloto-d-claude-*` tree.
   The synthetic host home and the fixed home read-deny directories stay
   read-denied, `HOME`/`CLAUDE_CONFIG_DIR` are the fixed synthetic values, and
   an external TEST-NET connection must fail with an explicit `EACCES`/`EPERM`.
   The only permitted network operation is the harness's own live loopback
   control; the harness accepts that connection after the run.
3. Before any transaction, the workload re-checks the positive/negative
   boundary itself: the synthetic profile read is allowed, the loopback control
   is allowed, and the host-canary read, home write, home create, other-scratch
   write and external TEST-NET connection are denied with an explicit errno.
   Timeout, refusal or missing output is never accepted as denial.

## What the workload proves

It composes only the already reviewed #47/#53 pure primitives
(`plan_edit`/`restore_inference_models` and the `apply`/`restore` transaction
sequencing) through one test-only `TransactionStore` implementation over real
files. It performs:

1. a durable staging of a field-only, owner-private (`0600`) undo receipt,
   then a byte-preserving replacement of only `inferenceModels`;
2. a failed write (the backup root is made read-only) that must not change the
   document, stage a receipt or remove the earlier receipt;
3. an equivalent-catalog no-op that must not stage, write or allocate an id;
4. a stale compare-and-swap (a simulated concurrent commit moves the undo
   token) that must be rejected without moving a document byte, keep its
   staged receipt, and refuse to restore through a receipt that was never live;
5. a reopen from disk and a restore of the exact original bytes, preserving the
   opaque placeholder, every unrelated member, key order/whitespace and the
   owner-private `0600` permissions.

The trusted Python harness then independently re-reads and verifies the final
profile bytes and hash, its mode, the exact configLibrary and backup directory
entries, both receipts (strict field-only key set, exact field bytes, no
profile-only bytes, `0600`), the undo state, the transaction sequence and the
unchanged protected snapshot. The workload's own report is byte-free and
path-free.

## What this does not prove

The fixture owns exclusive access to its synthetic profile. That
**fixture-owned exclusivity is not a native compare-and-swap** against a live
Claude Desktop process. This trial proves no file locking, no cross-process
arbitration, no filesystem-notification race, no real profile identity and no
real credential handling. It also proves no inode, ACL or extended-attribute
preservation beyond the checked bytes and `0600` mode. The receipt file is
fsynced before the replacement and the directory fsync is best-effort, so this
is not a crash-consistency proof.

The #50/#55 hosted isolation `status: passed` is evidence for the synthetic
boundary only. It is **not** treated as Rust proof.
This trial does not authorise a D write suite, a live/default writer, a native
fallback, a restart path, or any real config, credential, network, CLI or
user-home work. Enabling any of those remains separate and requires its own
review and proof.

## Hosted wiring

`.github/workflows/d-claude-disk-trial.yml` is dispatch-only, no inputs, no
secrets, main-only, `macos-15`, `contents: read`, with no `sudo`, account
provisioning, candidate fetch or external service. Its first step is the same
case-sensitive shell trust guard, then the pinned
`actions/checkout` checkout of the exact `github.sha`, then a
`git rev-parse HEAD` and clean-tree check before any repository code runs.

Before the trial, the workflow compiles the fixed workload with the repository's
pinned Rust channel read from `rust-toolchain.toml` and
`cargo test --locked -p alloto-core --lib --no-run --message-format=json`. That
build step is outside the confinement: it uses the ordinary locked dependency
graph (including the registry download) exactly like the repository's other CI.
Only the resulting fixed libtest executable is run under the enforcing profile.
The confined workload itself performs no external network access and is denied
it by policy. The harness accepts exactly one sealed `profile.test` artifact
for the reviewed package, source and manifest, in either the `debug/deps` or the
current Cargo `debug/build/alloto-core-<hash>/out` layout, and refuses anything
else.

The workflow is staged for review and is **not dispatched by this branch**.
Do not run a native proof on a developer Mac; the script refuses outside the
exact GitHub-hosted main context.

## Local verification only

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d_claude_disk_trial.py' -v
python3 -B scripts/tests/d_claude_disk_trial.py --check-manifest
cargo test --locked -p alloto-core --lib claude_desktop::transition::disk_trial
```

These commands never run the sandbox or the disk workload, never create a real
profile and never compile or execute candidate code. The compiled workload's
disk test prints `status: skipped-local` unless the exact synthetic
environment is supplied, so a local `cargo test` changes no file. The
deterministic fixture-byte test does run: it pins the fixed seed/applied bytes
to the reviewed pure editor.

**This does not authorise D write-suite execution.** No write suite, candidate,
native writer or real Claude desktop profile is reachable from this harness.
