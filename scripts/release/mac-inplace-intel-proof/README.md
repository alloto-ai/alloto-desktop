# macOS Intel in-place update proof (trial, verify first)

This directory is an independent, push-only acceptance harness for one
user-selected macOS Intel in-place update. It is **not** a release workflow, it
is **not** referenced by `ci.yml`, and it must not land on `main` before the
hosted run is reported and the user decides.

The harness was written against the reviewed prep stage
`6fc43ce2124fdc02fa2828f7fc0dd41d944a6ad489041eb59279567c5dbeabac` and fails
closed there because the product-owned installed-app case interface does not
exist yet. See [Current hosted blocker](#current-hosted-blocker).

## What is proven, when the interface exists

The installed **app**, not the harness, performs the update. The harness only:

1. builds an isolated old and new side with the real repository packager,
2. signs the exact new app archive with the established inert test key and
   independently verifies the signatures,
3. copies the verified old app into an isolated `Applications/Alloto.app`
   before any trigger and proves that old baseline once; all three case
   baselines are prepared before the first trigger, so no copy happens after
   the proof starts, and the build-tree app is never launched,
4. serves one literal `127.0.0.1` catalog plus the exact app archive,
5. launches the installed old app with zero arguments and the case variables,
6. observes the installed path, executable digest, bundle version, process
   liveness, and the PID-owned layer-0 window externally, and
7. stops the fixture and any process it launched after the verdict.

After the trigger it never copies, swaps, restores, rolls back, or launches the
new build itself. It does not perform readiness; it only observes whether the
product did.

## Proposed product interface (owner confirms)

The harness names these once in `.github/workflows/desktop-mac-inplace-intel-proof.yml`:

| item | proposed value | purpose |
| --- | --- | --- |
| nondefault Cargo feature | `inplace-update-test` | compiles the coverage case seam into the installed app; never a default feature |
| packager flag | `--inplace-test` | `scripts/release/package-macos.sh` builds that feature and still emits the ordinary `Alloto_<version>_x64.app.tar.gz` |
| case root | `ALLOTO_UPDATE_TEST_ROOT` | existing owned `0700` case directory strictly below canonical `RUNNER_TEMP`; all fixture staging/state stays below it |
| fixture port | `ALLOTO_UPDATE_TEST_PORT` | nonzero literal `127.0.0.1` port chosen by the harness |
| case | `ALLOTO_UPDATE_TEST_CASE` | `ready`, `no-ready`, or `tampered` |

The fixture must remain inert when the three case variables are absent, so the
baseline ordinary launch still paints its window without any update action.
When they are present, the installed app must handle check, download, exact
size/SHA-256/Ed25519 verification, in-place install at its own installed path,
and relaunch. The
fixture must treat the launched bundle path (the isolated
`Applications/Alloto.app`) as the install target; the harness never assumes a
real `/Applications` installation and never mutates a build-tree app. It must
keep the same installed path and must not use a production key, route,
credential, Keychain item, or real client config in this mode.

If the owner chooses different names, update the workflow `env` values, the
`CASE_*` constants in `observe.py`, and this table together. The preflight and
build scripts already take the feature and packager flag from the workflow. The
case variable names are the product-facing contract and must not drift silently.

## Two isolated builds and the real packager

`build.py` snapshots the exact pushed commit twice with `git archive` under one
owned `0700` root below `RUNNER_TEMP`. Only the disposable snapshot copies get
the distinct versions (`0.1.0` and `0.1.1`) in `Cargo.toml`, local `Cargo.lock`
packages, and `packaging/macos/Packager.toml`. It then calls the existing
guarded `scripts/release/package-macos.sh` with the fixture flag and the real
`cargo-packager 0.11.8` executable.

For each side it verifies:

* exactly one native `x86_64` Mach-O slice (`lipo`),
* `CFBundleShortVersionString`, `CFBundleIdentifier`, and
  `LSMinimumSystemVersion = 12.0`,
* the embedded macOS 12.0 build command via
  `scripts/check-macos-minimum.sh`,
* the archive is nonempty, at or below the configured 128 MiB trial ceiling,
  contains only `Alloto.app`, and contains the same executable digest as the
  packaged app.

The checked-out tree, product source, Cargo manifests, packaging scripts, and
committed matrix are never edited. Both snapshots, both packager attempts, and
the logs stay under the disposable proof root; nothing is installed into
`/Applications` and nothing is uploaded.

## Test-only trust and the exact fixture

`fixture.py` uses the repository's existing `alloto-update-sign` helper with the
published inert `[0x5a; 32]` seed from the updater test support. It writes the
seed only as an owner-only file below the fixture directory. The published
inert public key is pinned by SHA-256 (base64 form) and every signature is
independently verified with Apple CryptoKit before the proof starts.

The signed catalog points at the exact new `Alloto_<version>_x64.app.tar.gz`
bytes, their exact size, SHA-256, and raw detached Ed25519 signature over those
bytes. The fixture server answers only:

* `/desktop/latest.json` with the signed envelope, and
* the exact archive path named by that envelope.

For `tampered`, the catalog and signature stay exact but the server flips one
byte of the served archive body. The product must refuse it before any install
or handoff.

Signing failure, an unavailable helper, a changed published key, a signature
that does not verify, or archive bytes that differ from the build manifest all
stop the run before any baseline or trigger. No production key, Keychain item,
Apple environment, or user data is involved.

## Cases and external corroboration

All verdicts come from external process and bundle facts, never from a workflow
success line or an app log:

* installed path resolved with `proc_pidpath`,
* `Info.plist` bundle version,
* executable SHA-256,
* `ps` liveness and start time,
* exactly one on-screen layer-0 window owned by that PID
  (`scripts/release/macos-window-id.swift`).

### `ready`

The new `0.1.1` identity must end up at the same installed path, live, with the
new executable digest and one PID-owned window, and the old `0.1.0` process must
be gone. The harness does not launch the new app.

### `no-ready`

The fixture's `no-ready` mode must make the newly installed instance fail
before it paints a window; the harness does not inject a fault into the build or
perform the readiness decision. The candidate new digest/version must be
observed installed, the new version must never paint a ready window, and the
old `0.1.0` version must be externally proven again at the same path, live and
windowed, within **30 s** of the candidate install plus **5 s** of relaunch
slack. The product's native helper,
not the harness, decides no-ready and recovers. The harness records the
candidate-install and recovery timestamps from external bundle and process
facts.

### `tampered`

The exact signed catalog is served with one altered byte in the archive body.
The installed old bundle must remain byte-identical, live, and windowed; no new
version, digest, or ready window may ever appear. The catalog request and at
least one artifact request are recorded so an unchanged result cannot be
mistaken for "the app never tried".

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
is removed at the end. Evidence is printed to the job log and step summary only.

## Current hosted blocker

At `6fc43ce` the required product capability is absent, so the workflow is
expected to fail at preflight before any build, baseline, signing, or trigger:

1. `MacUpdateBackend::restart` is deliberately refused, and the updater module
   documents that there is no installer, replacement, rollback helper, or
   restart. The app cannot perform an in-place install and relaunch.
2. The hosted `update-test` seam is gated to
   `target_arch = "aarch64"` and its marker check requires
   `RUNNER_ARCH=ARM64`. A `macos-15-intel` (`X64`) run would get no backend even
   if the feature compiled.
3. The hosted seam serves only the checked-in 40-byte sample artifact at a
   fixed `aarch64` path; it has no `ALLOTO_UPDATE_TEST_CASE`, no app archive,
   and no `ready|no-ready|tampered` behavior.
4. `scripts/release/package-macos.sh` has no fixture flag for the nondefault
   feature; its only feature path is `--test-endpoint`, which intentionally
   produces no updater archive.

The minimum product handoff is therefore: a nondefault installed-app case seam
that accepts the three variables and performs check/download/verification/
in-place install/relaunch on Intel, a hosted runner context that accepts `X64`,
and a packager entry flag that compiles it while emitting the ordinary update
archive. Once those exist, the workflow names and constants can be confirmed
and the genuine hosted run can be dispatched by pushing this trial branch. This
branch is not pushed, dispatched, or merged by the authoring session.

## Files

| file | role |
| --- | --- |
| `.github/workflows/desktop-mac-inplace-intel-proof.yml` | push-only trial orchestration, guards, case loop, summary, cleanup |
| `preflight.py` | fail-closed runner/source/interface gate before any proof action |
| `build.py` | two isolated real-packager builds and payload verification |
| `fixture.py` | test signing, independent signature verification, exact loopback server |
| `observe.py` | baseline preparation, zero-argument trigger, external identity/window/liveness observation, verdict and summary |
| `ed25519_verify.swift` | independent CryptoKit Ed25519 verifier for the exact bytes |
