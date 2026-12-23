# alloto-updater (D3 updater slice)

Deterministic, signed update-catalog verification, bounded read-only transport,
and artifact selection for Alloto Desktop. This is the D3 updater logic and
transport slice. It never installs or activates a release. The bounded macOS
product slice in `alloto-desktop/src/updater.rs` wires check, verified download,
and scoped staging into the ordinary session; product-owned install, restart,
rollback, and activation remain unimplemented and no restart action is offered.
Packaging and the release workflow are unchanged.

## What is implemented

- Bounded, signed envelope (`latest.json`) with exact-payload-bytes Ed25519
  verification before parsing.
- Strict object-only V1 schema (no positional arrays) and idempotent replay
  tracking over the last accepted `(generation, authenticated payload SHA-256)`:
  equal generation plus exact payload is accepted; older and same-generation
  different-payload catalogs are rejected.
- Stable ascending SemVer releases.
- Per-artifact target (`macos`/`windows`, `x86_64`/`aarch64`), lexicographic
  numeric OS component tuple (for example Windows `10.0.19045.4046`), immutable
  relative path, size, lowercase SHA-256, and detached Ed25519 signature
  validation.
- Selection of the highest compatible **strictly newer** release. Old systems
  stop at the newest release they can run; if nothing qualifies the client
  stays.
- Trusted URL construction only for `https://dl.alloto.ai/desktop/` and the
  configured GitHub Releases fallback. Primary transport/404 uses the same-plan
  mirror; if both hosts lack the artifact, report the selected release as
  artifact-unavailable (distinct from current/no-compatible) and stay.
  Mirror-only retry; no downgrade or substitution API.
- Download verification against the selected plan (size, SHA-256, signature).
  Signature/digest failure is terminal: keep the old version, never install and
  never substitute an older release.
- Bounded per-attempt byte progress for the actual selected-artifact download
  path (`ArtifactProgressObserver`). It observes only body bytes actually read,
  never more than the signed size, starts again at zero for a mirror retry, and
  is silent for the catalog and every check-only path. A completed byte count is
  not a verification claim: `verified` is called only after the same independent
  exact-size, SHA-256, and detached-signature checks succeed. Existing download
  entry points keep their signatures; the `_with_progress` variants are additive.
- Bounded, inert HTTPS transport for the catalog and the selected artifact. It
  is HTTPS-only with default ports and no userinfo; it enforces connect and
  read/write operation timeouts; it caps the bytes actually read (768 KiB for
  the catalog and the selected artifact's exact size for an artifact) without
  trusting `Content-Length`; and it follows explicit redirect allowlists while
  rebuilding every hop with fresh no-auth headers. The primary stays on
  `dl.alloto.ai`; the GitHub fallback follows at most five redirects to
  `github.com`, `objects.githubusercontent.com`, or
  `release-assets.githubusercontent.com`.
- HTTP is a small injectable `HttpTransport` trait. The real `ReqwestTransport`
  uses the project's established `reqwest` client with automatic redirects and
  compression disabled and HTTPS-only enforcement. TLS trust is the operating
  system's decision through `rustls-platform-verifier` 0.7.1 on the same
  rustls 0.23.49/ring stack reqwest resolves: macOS Security framework and
  keychain trust settings, and the Windows certificate stores. There is no
  bundled Mozilla root snapshot, no homegrown chain validator, and no
  certificate/hostname bypass on the production path; the platform chain result
  is always followed by rustls's own leaf hostname verification. Proxy selection is a narrow
  resolver in `src/proxy.rs`: `HTTP_PROXY`/`HTTPS_PROXY`, then `ALL_PROXY`, then
  the native value for that scheme, with `NO_PROXY` always directing. In a
  CGI-like process `HTTP_PROXY` is ignored, including lowercase `http_proxy`
  on Windows because those names alias. On Unix, lowercase `http_proxy` still
  applies; `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, and native settings are
  unaffected. macOS reads the `SystemConfiguration` HTTP/HTTPS values
  plus the manual `ExceptionsList` and `ExcludeSimpleHostnames` through
  `system-configuration`; Windows reads the Internet Settings registry through
  `windows-registry` and splits the per-protocol `ProxyServer` form (for
  example `http=proxy:80;https=secure:443`) so HTTPS uses its own entry. A
  simple `host:port` value applies to both schemes.
- Native bypass rules keep platform semantics rather than reqwest's environment
  suffix matching: `*` bypasses all, `*.example.com` matches subdomains but not
  the apex, an exact `example.com` matches only that host and not its
  subdomains, `<local>` matches simple hostnames, and IPv4 prefixes such as
  `192.168.*` are supported. Windows `ProxyOverride` and macOS
  `ExceptionsList` feed this matcher; an environment `NO_PROXY` overrides it.
- An invalid or unsupported selected proxy (for example a malformed URL or a
  SOCKS scheme) is a terminal, redacted configuration error; the client is
  never built with a silent direct fallback. Proxy credentials are a
  separate username/password pair for that selected scheme, or userinfo in an
  explicit proxy URL. They are never mixed between HTTP/HTTPS and never sent to
  an origin. Each request and each redirect hop is rebuilt with only the inert
  `Accept`/`User-Agent` origin headers, so `Proxy-Authorization` travels only on
  the proxy `CONNECT`. Inert tests script every response and never open a
  socket; a separate loopback-only integration test runs the real client
  through a local `CONNECT` proxy to local TLS origins with a deny-all DNS
  resolver, including injected native-shaped system settings and separate
  credentials.
- This trial transport buffers whole bodies in memory under a separate
  `TRIAL_MAX_IN_MEMORY_BYTES` budget of **128 MiB**, independent of the 4 GiB
  signed-wire maximum. An artifact larger than the budget is rejected as a
  terminal error before any artifact request, with no mirror retry. Buffer
  reservation is fallible and bounded; there is no `read_to_end` or infallible
  capacity growth.
- A read-only `check_and_download_update` flow verifies the catalog, checks
  replay, calls an injectable acceptance callback **before** any artifact
  request, downloads only the selected plan, and returns verified artifact bytes
  without installing anything. A callback failure aborts the check; this crate
  does not fake a durable write.
- A second entry point, `check_and_download_update_persisted`, records the
  accepted identity in a durable [`CatalogStateStore`] instead of a callback.
- A persisted check-only entry point, `check_update_persisted`, uses the same
  catalog verification, replay check, platform/version compatibility, and
  durable acceptance, then reports a `CheckStatus` without requesting an
  artifact. `UpToDate` means the verified catalog has no release newer than the
  installed version; `NoCompatibleRelease` means newer releases exist but none
  has a compatible artifact for this host; `Available` carries the selected
  plan. A write failure is reported, never treated as success, but it does not
  promise the previous record is unchanged: if the directory sync fails after
  the atomic replace, the just-written record can already be visible with
  uncertain durability. The download path calls it before fetching anything.
  The store keeps the highest accepted generation plus the authenticated
  payload SHA-256 (the manifest identity), serializes writers with an exclusive
  advisory file lock, and replaces the record atomically (owner-only on Unix).
  An older generation is rejected and never lowers the record, including after
  the application itself is rolled back; the exact same generation with the same
  identity is an idempotent retry that **re-writes the record** so a lost or
  ambiguously durable earlier write is re-established rather than trusted; the
  same generation with different bytes is a conflict; a corrupt record fails
  closed and is never overwritten. Stale or conflicted manifests are rejected
  **before** any artifact request. On Unix the store resolves each path
  component without following symlinks, then locks, reads, replaces, and
  flushes relative to one held directory handle per record operation. On
  Windows it resolves from the local fixed volume's device root with
  `OBJ_DONT_REPARSE`, refuses reparse points and non-local paths, pins local
  NTFS with persistent ACLs, uses owner-only protected DACLs for
  created/private storage, and implements the atomic
  temp-write/flush/handle-relative rename, post-rename directory flush, and
  parent-entry flush for new private directories. Unsupported directory-flush
  statuses are errors, never success. Public Windows documentation does not
  establish non-elevated directory-entry durability, so durable Windows-host
  writes fail closed with `Unsupported` until a hosted native proof is
  recorded. The persisted check flows preflight this write capability before
  any catalog request, so an unsupported Windows host exits with
  `Unsupported` before any fetch, staging, or handoff. A bare name uses the
  working directory at the start of the operation. Other hosts without this
  backend return an unsupported I/O error
  rather than claim durable acceptance. The callback API remains available for
  callers with an independently proven durable store.
- A guarded handoff type, `VerifiedUpdate`, is the only input the install-trial
  seam accepts. It can only be built after exact size, SHA-256, and detached
  Ed25519 verification with the trusted key, and retains the exact pinned key
  identity that authenticated its bytes so later roles can reject unpinned or
  mixed-key handoffs.
- An install-trial seam (`InstallTrial`) stages those verified bytes into a
  dedicated, owner-only trial root on Unix hosts. Each handle locks and operates on the
  same directory identity for its lifetime; resolving a relative path at open
  or create cannot retarget I/O after a working-directory change. A second
  handle fails with `TrialError::Locked` until the first drops. macOS
  staging retains the active version and its payload until a verified startup,
  promotes it only after re-verifying the staged bytes on disk, and can clear a
  failed startup so the same verified update is retried; a retained previous
  version can then be discarded after its cleared reference is flushed. Stage
  and promotion both require a strictly newer version; a restored equal or
  older pending macOS version can still be cleared. Reads, writes and
  nonrecursive removal are descriptor-relative and do not follow links.
  A failed state write always returns an error, leaves memory unchanged, and
  requires reopening; interrupted cleanup may leave an orphan. Windows targets
  can only be staged for an explicit handoff: on Unix hosts the verified bytes
  are written into the scoped root, but startup confirmation and rollback
  remain unproven and fail with `PlatformTransactionsUnproven`. On Windows
  hosts the same scoped state/staging seams use retained NT directory handles
  opened from the local fixed volume's device root without following reparse
  points, pin local NTFS, and use owner-only protected DACLs for created/private
  storage, but durable writes fail closed with `Unsupported` until non-elevated
  directory-entry durability has a hosted native proof. Nothing in this seam
  executes an installer, elevates privileges,
  launches a process, writes to a real application bundle, or activates a
  release. Rolling back or discarding an install never clears the catalog
  acceptance record.
- A Windows installed-EXE binding draft (`WindowsUpdateBinding`) verifies a
  separately signed, domain-separated descriptor with the trusted update key
  and binds the selected Windows plan, exact verified NSIS installer bytes,
  target, version, architecture, one exact pinned key identity, and the
  expected new target-version installed-EXE SHA-256 (never the current EXE).
  The verified binding offers a post-install exact-byte or open-handle check
  that refuses the old executable; proving the pre-install current path/version
  is a separate helper-stage obligation. An optional `installerCapability`
  field in the signed payload is the only authenticated way to declare a future
  installer capability; absent or `manualOnlyNsis` keeps the current signed
  NSIS installer manual-only, and unknown values are refused. A missing
  descriptor or non-Windows target is explicitly unavailable; mismatches, mixed
  keys, and wrong-domain/wrong-key signatures are refused. The V1 catalog
  schema is unchanged and never accepts an unsigned `installedExeSha256` field.
- A dormant, app-owned Windows NSIS install/restart lifecycle model
  (`windows_lifecycle`) fixes the exact guarded sequence without executing
  anything. The current signed NSIS installer stays manual-only: it may restore
  a different destination from `HKCU\Software\Alloto\Alloto` and terminate
  running processes by image name, and an executable scan alone cannot prove
  safety. Automatic handoff is fail-closed before helper readiness or old-app
  exit unless the signed binding declares the future
  `pinnedTargetBusyRefusalNoNameKill` capability; there is no caller-supplied
  override. The model pins the per-user install location
  (`%LOCALAPPDATA%\Alloto`), the bound HKCU package install directory read from
  the same saved-location value and registry view the stock NSIS installer
  uses, installed executable, architecture, and version; requires the accepted
  catalog generation, one pinned key, the bound installer, and the exact old
  process identity; and pins a private handoff outside the install directory
  with the differently named `alloto-update-helper.exe`. Ambiguous or
  mismatched registry state gives manual official reinstall guidance that
  preserves settings and the saved Key. The app exits cleanly only after the
  exact launched and retained helper process handle/identity reports ready over
  the private channel for this transaction, while holding serialization,
  seeing no competing process, and owning the exact bound old-app process
  handle and identity; another instance of the same signed helper cannot claim
  readiness. Only then may the installer run with absolute `CreateProcessW` and
  fixed `/S /NS` (no shell, `runas`, or general command interface). Verified
  installer and post-install executable handles stay pinned against
  replacement; installer exit code 0 and the signed NEW target-version digest
  read from the exact same path are both required before starting the new
  ordinary process. Disabled builds, 404, and tamper never prepare or launch
  the lifecycle; unsupported installers and partial install or unknown
  identity return clear manual official reinstall guidance with no automatic
  rollback or unrelated mutation claim. `windows_lifecycle_availability`
  reports the real build state and is explicitly unavailable here: production
  trust is absent, Windows directory-entry durability is unproven, and the
  helper is not packaged. The native Windows primitives (owned/verified process
  handles, one-per-session mutex, pinned no-replace file handles, read-only
  HKCU package install directory observation, absolute `CreateProcessW`)
  cross-compile for Windows but are not wired to the application; native
  private staging, helper launch/readiness transport, app wiring, and the
  hosted native install/relaunch proof remain the next gap.
- Update trust is available only from the crate's build-time production public
  key constant. This trial ships none, so `trusted_update_key` reports updates
  as unavailable. There is no runtime override from an environment variable,
  file, argument, catalog field, or response.

The catalog itself is fetched from `https://dl.alloto.ai/desktop/latest.json`.
Wire contract: [`WIRE_FORMAT.md`](WIRE_FORMAT.md). Inert examples:
[`fixtures/`](fixtures/).

## Local signing and key generation tool

`src/bin/alloto-update-sign.rs` is a small, local, **non-activating**
packaging-owner CLI. It generates a new Ed25519 keypair, signs exact catalog
payload bytes, and signs exact artifact bytes. It never uses the network,
uploads anything, creates a release or tag, or reads a production secret.

```sh
# Create an owner-only directory first (the tool refuses group/other access).
install -d -m 700 "$HOME/.config/alloto"

# Generate a new seed. The public key (standard padded base64 of the raw
# 32-byte key) is printed to stdout; the seed is written only to the path.
cargo run --offline --bin alloto-update-sign -- keygen \
  --private-key-out "$HOME/.config/alloto/release.key"

# Sign the exact JSON payload bytes into an envelope.
cargo run --offline --bin alloto-update-sign -- sign-catalog \
  --key "$HOME/.config/alloto/release.key" \
  --payload build/sample-payload.json \
  --out build/latest.json

# Sign an installer's exact bytes with a raw detached signature.
cargo run --offline --bin alloto-update-sign -- sign-artifact \
  --key "$HOME/.config/alloto/release.key" \
  --artifact build/Alloto-0.3.0.dmg \
  --out build/Alloto-0.3.0.dmg.sig
```

`keygen`:

- is supported only on macOS. On any other platform every key command fails
  closed before reading or creating a key file;
- requires an explicit absolute `--private-key-out`; the destination directory
  must already exist and be owner-only (no group/other bits);
- resolves the path from `/` with `openat` and `O_NOFOLLOW`. Every ancestor must
  be owned by the effective user or root, must not be writable by group or
  others, and must have no allow ACL entries. Private paths with `.`/`..`,
  repeated or trailing slashes, symlinked components, or too many components
  are refused. Because macOS `/tmp` and `/var` are symlinks, put the key under
  a real home-directory path;
- creates the file through the verified parent-directory descriptor with
  `O_CREAT | O_EXCL` (no overwrite), sets mode `0600` before writing, and checks
  the opened file itself for owner, mode, and allow ACL entries;
- refuses an existing path or symlink;
- writes one line: standard padded base64 of the 32-byte Ed25519 seed;
- prints only the public key. It never echoes the seed, the private path, or an
  offending byte. If the private file is saved but stdout delivery fails, the
  error says the private file was saved and the public key was not delivered.

Deny-only ACL entries (such as the standard `group:everyone deny delete` on a
home directory) are accepted; any allow ACL entry is refused. Every opened
directory in the private path and the opened key file must be on a mount that
enforces ownership. If the mount's ownership policy cannot be verified, the
operation fails closed. Invalid UTF-8 arguments are rejected without echoing
their bytes.

`sign-catalog` signs
`"alloto-desktop-update-catalog/v1" || 0x00 || <exact payload bytes>` and emits
an envelope with standard padded base64 for the payload and 64-byte signature.
`sign-artifact` signs the exact artifact bytes with no context prefix. Both
commands open the key through the same verified descriptor and never echo the
private path or seed. They validate their output bounds, write standard padded
base64, and refuse to overwrite or follow a symlink. Signature and key files are
one line each; the trailing newline is not part of the wire value.

The local signer budgets are deliberately fixed: 128 bytes for the key text,
512 KiB for the catalog payload, and 512 MiB for an artifact. The wire format
allows 4 GiB artifacts, but Ed25519 signing needs the whole message in memory.
Every read is bounded on the opened handle with `limit + 1`, not trusted
metadata alone. Catalog and artifact inputs are opened nonblocking and must be
regular files. The bytes read and the final length on that same handle must
both match its initially verified length.

The seed is not examplephrase-encrypted. Keep it in an owner-only directory and
back it up offline. On non-macOS there is no claimed key-file support; commands
fail closed. No test or CI path generates a production key or reads a real
secret.

## Opt-in real-DMG staging trial (macOS ARM64, disposable guest)

`src/proxy_tests/signing_trial.rs` also contains one ignored unit test that
drives an approved real DMG through the same signed loopback path and the
install-trial staging seam. It exists to hand an install-ready DMG to the
separate installer/recovery slice (I); it never invokes an installer, mounts a
DMG, launches a process, or writes host application data.

It is deliberately hard to start by accident:

- it is `#[ignore]`, so an ordinary `cargo test` reports it as ignored;
- it returns immediately unless `ALLOTO_MACOS_SIGNED_TRIAL` is set;
- an opted-in run panics unless it is either a disposable Tart guest
  (`TART_CI=1`) or a positively marked GitHub-hosted macOS ARM64 runner
  (`GITHUB_ACTIONS=true`, `RUNNER_ENVIRONMENT=github-hosted`,
  `RUNNER_OS=macOS`, `RUNNER_ARCH=ARM64`, and
  `GITHUB_REPOSITORY=alloto-ai/alloto-desktop`). Contradictory Tart/hosted
  markers are refused, so a developer shell cannot opt in by setting one
  variable. Hosted means a fresh disposable runner, not a self-hosted machine.

Inputs (all paths absolute):

| variable | meaning |
| --- | --- |
| `ALLOTO_MACOS_SIGNED_TRIAL` | explicit opt-in marker; any non-empty value |
| `TART_CI` | `1` when running in the disposable Tart guest |
| `GITHUB_ACTIONS`, `RUNNER_ENVIRONMENT`, `RUNNER_OS`, `RUNNER_ARCH`, `GITHUB_REPOSITORY` | the positive GitHub-hosted alternative; all must agree and `TART_CI` must be absent |
| `ALLOTO_SIGNED_TRIAL_DMG` | the approved, historical #63 ARM64 DMG to stage |
| `ALLOTO_SIGNED_TRIAL_SOURCE_SHA256` | optional 64-hex digest; when set it must match the pinned #63 test-DMG digest |
| `ALLOTO_SIGNED_TRIAL_WORKSPACE` | an approved scratch parent; the test never modifies it and creates a fresh `0700` child |
| `ALLOTO_SIGNED_TRIAL_EXPECTED_VERSION` | must be `0.1.1`, the version carried by the known #63 fixture |
| `ALLOTO_SIGNED_TRIAL_INSTALLED_VERSION` | optional, defaults to `0.1.0`; must be older |

Run it explicitly inside the guest (the loopback origins need local TCP, so do
not reuse the overlay harness sandbox that denies loopback). On a positively
marked GitHub-hosted macOS ARM64 runner, run the same command without `TART_CI`;
the hosted markers above are the opt-in proof:

```sh
cd crates/alloto-updater
ALLOTO_MACOS_SIGNED_TRIAL=1 TART_CI=1 \
ALLOTO_SIGNED_TRIAL_DMG=/path/to/approved-arm64.dmg \
ALLOTO_SIGNED_TRIAL_SOURCE_SHA256=535991b14ef4cc9d6517ab0350dff7abea7008b1727a05e46b92d043517776c7 \
ALLOTO_SIGNED_TRIAL_WORKSPACE=/path/to/approved-scratch-parent \
ALLOTO_SIGNED_TRIAL_EXPECTED_VERSION=0.1.1 \
cargo test --locked --lib -- --ignored --nocapture --exact \
  proxy_tests::signing_trial::signed_real_dmg_trial_stages_a_verified_update_for_the_installer
```

Ordering is explicit and observable:

1. `check_update_persisted` verifies the signed catalog and records the accepted
   manifest, but fetches no artifact and creates no staging root;
2. `check_and_download_update_persisted` then requests the artifact, verifies
   its exact size, SHA-256, and detached Ed25519 signature, and returns bytes;
3. only `VerifiedUpdate::from_outcome` may turn those bytes into the guarded
   handoff;
4. only `InstallTrial::stage` writes them, and the staged file is re-read to
   prove it is byte-for-byte the input. A synthetic failed startup is rolled
   back and the catalog record is re-read to prove its generation stays at 2;
5. the same verified update is staged again, the staged file and its directory
   are flushed, the install handle and loopback world are released, and only
   then is the ready report published.

The actual workspace is a fresh `0700` child of
`ALLOTO_SIGNED_TRIAL_WORKSPACE`; the approved parent is never chmodded or
otherwise changed. The ready JSON is printed as one line prefixed with
`ALLOTO_SIGNED_TRIAL_JSON:` and is published once, owner-only, to
`<actual-workspace>/signed-trial.json` by an exclusive hard link from a flushed
temporary file. A prior report makes the run fail instead of being overwritten.
It carries the staging handoff fields the installer helper needs:

```json
{
  "schema": "alloto-macos-signed-trial/v1",
  "status": "ready",
  "version": "0.1.1",
  "expected_version": "0.1.1",
  "generation": 2,
  "staged_dmg": "/absolute/actual-workspace/staged-trial/payloads/0.1.1/Alloto-…-aarch64.dmg",
  "staged_sha256": "…64 lowercase hex…",
  "source_sha256": "535991b14ef4cc9d6517ab0350dff7abea7008b1727a05e46b92d043517776c7",
  "staged_size": 6418783,
  "workspace": "/absolute/actual-workspace",
  "workspace_parent": "/absolute/approved-scratch-parent",
  "source_sha256_pinned": true,
  "source_sha256_known": true,
  "production_key_absent": true,
  "user_data_written": false,
  "trial_exit_required": 0
}
```

A caller-supplied source digest is never accepted as a substitute identity: the
input DMG must hash to the pinned historical #63 test-DMG digest, and the
expected version must be its stable `0.1.1`. Failure, a skip, or any nonzero
result writes no ready report and prints no `status: ready` line. A consumer
must require a zero trial-process exit before using the report. The test does
not claim the installer's `installed-path`/PID result; I owns replacement,
restart from the installed path, old-data readability, and recovery. Production
updates remain disabled: the test asserts the build-time production key is
absent and uses only an in-process ephemeral loopback key.

## Opt-in workflow-facts archive staging trial

`src/proxy_tests/signing_trial.rs` also contains an ignored test that stages the
`.app.tar.gz` the trusted GitHub-hosted workflow selected from its reviewed
regular older/newer build pair. It is deliberately separate from the pinned #85
archive trial, so neither fixture can silently stand in for the other. It is
`#[ignore]`, returns immediately unless `ALLOTO_MACOS_SIGNED_ARCHIVE_FACTS_TRIAL`
is set, and uses the same Tart-or-positive-GitHub-hosted proof as the other real
trials. Its catalog target and artifact path use this test process's native
Mach-O slice: `aarch64` on `macos-15`/Tart and `x86_64` on `macos-15-intel`
(`RUNNER_ARCH=X64`). A runner marker that disagrees with the native process is
refused, and no universal or cross-built archive is accepted as that slice.

| variable | meaning |
| --- | --- |
| `ALLOTO_MACOS_SIGNED_ARCHIVE_FACTS_TRIAL` | explicit opt-in marker; any non-empty value |
| `TART_CI` or the five hosted markers | the approved disposable host proof, unchanged |
| `ALLOTO_SIGNED_ARCHIVE_FACTS_PATH` | the reviewed archive, an absolute regular file |
| `ALLOTO_SIGNED_ARCHIVE_FACTS_SHA256` | its 64-hex digest from the trusted workflow |
| `ALLOTO_SIGNED_ARCHIVE_FACTS_SIZE` | its decimal byte size (at most the 128 MiB trial budget) |
| `ALLOTO_SIGNED_ARCHIVE_FACTS_WORKSPACE` | an approved scratch parent; a fresh `0700` child receives all writes |
| `ALLOTO_SIGNED_ARCHIVE_FACTS_VERSION` | the archive version; stable SemVer, newer than the installed version |
| `ALLOTO_SIGNED_ARCHIVE_FACTS_INSTALLED_VERSION` | the old version; stable SemVer and strictly older |

```sh
cargo test --locked --manifest-path crates/alloto-updater/Cargo.toml --lib -- \
  --ignored --nocapture --exact \
  proxy_tests::signing_trial::signed_archive_facts_trial_stages_the_workflow_facts_for_the_installer
```

The test proves the same check/download/`VerifiedUpdate`/`InstallTrial::stage`
ordering as the #85 archive trial, re-reads the staged bytes, and publishes one
ready receipt to `<actual-workspace>/signed-archive-facts-trial.json` with kind
`alloto-macos-signed-archive-staging/v1` and source
`signed-loopback-archive-facts`. The receipt records the staged path, size,
SHA-256, version, and explicitly marks the catalog pending-state rollback as
synthetic; it claims no native startup, install, or recovery. A zero test exit
plus that fresh receipt is the precondition for the native driver, which owns
the install/restart/recovery evidence. No production key, signing trust, or
provenance layer is added; the loopback key is transient and in-process.

## Deliberately not implemented

These remain unclaimed and must be done by the packaging/integration slices:

- streaming a verified body to disk and retry scheduling; the trial transport
  holds at most the selected plan's size cap plus one byte in memory and
  rejects artifacts above its 128 MiB budget before requesting them;
- installer invocation, silent install, privilege elevation, relaunch, and any
  automatic update check. The install-trial seam only proves the filesystem
  transaction shape for staged bytes; it never runs an installer;
- app/UI integration, settings, progress rendering, user prompts, and release
  activation; the crate exposes bounded artifact progress observations, but it
  does not draw them or run a scheduler;
- app wiring of the durable catalog state (the store exists, but main.rs and the
  UI do not call it yet);
- production key custody and secret storage; the constant in `src/trust.rs` is
  empty until packaging provisions it, and the local CLI above only writes a
  seed at the owner's explicit path and never publishes;
- packaging, R2/GitHub upload, release workflow, and CI wiring of the local
  signing tool (the user-run CLI above is non-activating);
- root-workspace/CI integration.

Known limitations of this trial slice:

- V1 has no expiry, "not after", or wall-clock freshness field, and the client
  makes no expiry promise. Staleness is decided only by the accepted generation
  and manifest identity.
- A downloaded body is held in memory (at most the chosen cap plus one byte)
  under a separate 128 MiB trial budget. Artifacts above that budget are
  rejected before any request. Disk streaming and resumable transfer are not
  implemented, so the 128 MiB limit must still be checked against real built
  packages by the separate package-acceptance task.
- Timeouts are per connect/read/write operation; there is no separate aggregate
  deadline for a whole redirect chain or slow-drip body.
- Use private, local storage with working OS directory flush and advisory
  locks. These APIs do not authenticate arbitrary edits by another writer to
  that private storage. Paths returned in staging outcomes are diagnostic, not
  handles to verified files. There is no automatic pruning or real application
  activation, and no Windows startup/rollback transaction or live installer
  helper handoff. Windows hosts implement handle-relative no-reparse I/O, NTFS
  pinning, and owner-only DACLs, but durable Windows-host writes fail closed
  with `Unsupported` until the hosted native directory-durability proof is
  recorded, and Windows targets remain explicit handoff-only. The current
  signed NSIS installer remains manual-only even in the dormant model because
  it may restore a different HKCU destination and terminate processes by image
  name; no automatic Windows install is offered. The dormant
  `windows_lifecycle` model and cross-compiled native primitives are not wired
  to the app and are explicitly unavailable; no helper binary, private native
  staging, or live install/relaunch is claimed.
- The durable state store expects one application writer per data directory. A
  crashed writer's lock is released by the operating system when its handle
  closes; the lock file itself may remain as an empty file. Cross-process
  serialization is advisory and scoped to the same state file path; the install
  trial additionally refuses a second handle in the same process.
- The real `ReqwestTransport` proxy and TLS behavior is covered by two layers.
  Inert/loopback tests use a local `CONNECT` proxy and an ephemeral test CA for
  the environment proxy path, a simulated native system proxy (including a full
  catalog-and-artifact download), `NO_PROXY` from both environment and the
  platform-shaped value, proxy authentication on `CONNECT` only, separate
  HTTP/HTTPS credential pairs, environment precedence, CGI scoping, an invalid
  proxy's redacted error, native bypass exact/wildcard semantics, and a
  redirect to a distinct allowlisted TLS origin. A test-only deny-all DNS
  resolver makes a proxy regression fail closed instead of reaching any public
  hostname. Production TLS validation is never disabled; the test CA is an
  additional trust anchor for that loopback seam only.
- The native harness runs only when the workflow explicitly opts in and the
  process is a GitHub-hosted runner (`GITHUB_ACTIONS=true`,
  `RUNNER_ENVIRONMENT=github-hosted`); normal local tests skip it before any
  snapshot or command. When the seven D0 calls opt in, it snapshots and
  temporarily changes the active macOS HTTPS proxy/bypass list through
  `sudo -n networksetup`, or the Windows CurrentUser Internet Settings values.
  It also installs the ephemeral fixture CA only into a temporary macOS
  keychain/admin trust entry (`sudo -n security add-trusted-cert -d`) or the
  Windows LocalMachine Root store (`certutil -f -addstore Root`; exact presence
  is checked through the Crypt32 store API, and serial removal is gated by a
  read-only `certutil -store Root <serial>` view that must contain exactly one
  certificate with the fixture thumbprint before
  `certutil -delstore Root <serial>` runs). The macOS proxy snapshot and
  rollback are typed `SystemConfiguration` preferences applied through
  `sudo -n scutil --prefs`; `networksetup` applies the actual test proxy and
  exceptions. Windows snapshots the untouched registry value type and raw
  bytes. The same child then proves the fixture is rejected by TLS verification
  while untrusted, accepted for a signed catalog-and-artifact download over
  `CONNECT`, accepted directly when the native bypass matches (with no
  `CONNECT`), and rejected for a platform-trusted chain with the wrong
  hostname. macOS also proves a direct positive `/probe` immediately after the
  temporary Admin trust entry is installed and treats removal as best-effort on
  the disposable hosted VM; Windows verifies removal and then rejects the
  fixture again in a fresh process. A bounded removal timeout is only a
  warning: proxy restoration stays independent and the fresh post-delete
  rejection still decides the result. Every touched value, including absent
  values and registry types plus the prior keychain search list, is restored and
  checked; the harness refuses to overwrite authenticated proxy settings it
  cannot restore. PAC/WPAD, saved credentials, and credential stores are unused.
- Native discovery is intentionally narrow. macOS reads the HTTP/HTTPS
  enable/host/port, the manual `ExceptionsList`, and `ExcludeSimpleHostnames`
  from the `SystemConfiguration` proxy dictionary. Windows reads `ProxyEnable`,
  `ProxyServer` (including the per-protocol form for HTTP/HTTPS), and
  `ProxyOverride`; other per-protocol entries are ignored. Platform bypass
  entries use exact-host, `*.` subdomain-only, `<local>`, and IPv4-prefix
  semantics; entry forms outside that scope are not modeled. PAC/WPAD
  auto-configuration, SOCKS, integrated authentication, and any separately
  stored OS proxy credential are not read.
- Proxy Basic credentials are honored only as an explicitly supplied
  per-scheme username/password pair (for example a future app
  configuration or the test seam) or as userinfo in an explicit proxy URL (for
  example `HTTPS_PROXY=http://user:example@proxy:port`). The
  pinned macOS `SystemConfiguration` schema exposes no proxy username/password
  fields, and the Windows Internet Settings registry exposes none either; a
  credential stored only in Keychain, Credential Manager, or another OS secret
  store is not available to this transport. No separate credential prompt,
  keychain lookup, or secret-store enumeration is performed. Those native
  credential sources remain unverified.
- No scheduler, no automatic check, no installer, no privilege elevation, and
  no release activation. Calling `check_and_download_update` is an explicit
  caller action.
- The acceptance callback is the caller's durable storage boundary. This crate
  never writes a catalog identity or artifact to disk.

## Reuse for future HTTP calls

The proxy, system TLS trust, timeout, and inert-header policy is owned by
`ReqwestTransport`. A future call such as the UI contract's `GET /v1/models`
must reuse this transport (or the same `rustls-platform-verifier` + ring client
construction) rather than create an independent `reqwest::Client`, so it
inherits the same macOS Keychain/Windows certificate-store trust, macOS/Windows
and environment proxy handling, `NO_PROXY`, HTTPS-only enforcement, and
per-request headers. That endpoint is not implemented by this slice; D1 owns
its request and response contract, and any request-specific credential is its
caller's responsibility.

## Workspace integration

This crate keeps its own workspace and `crates/alloto-updater/Cargo.lock`.
The root workspace lists it under `exclude` and `alloto-desktop` depends on it
by path, so ordinary desktop builds resolve the same reviewed sources while the
updater acceptance workflows keep running this crate's own `--locked` manifest.
The root `Cargo.lock` records only the path dependency's actual library edges;
it does not replace this crate's pinned lock.

The bounded macOS product slice lives in `alloto-desktop/src/updater.rs`. It
attaches an `UpdateBackend` only for the exact installed `Alloto.app` whose
bundle version matches the running product, on the real macOS version and
native hardware architecture. It:

1. calls `check_update_persisted_with_acceptance` with the real host and an
   updater-owned private state root, and retains the exact immutable selected
   `UpdatePlan` together with the acceptance identity recorded for that same
   catalog (a check never requests an artifact);
2. on the explicit download action, re-reads the durable accepted identity,
   refuses a stale or superseded offer, fetches only the exact plan with bounded
   progress, verifies size, SHA-256, and the detached signature, then holds the
   store's cross-process lock across the final identity check and the guarded
   staging commit;
3. reports a safe scoped staged state only. The restart action is refused and no
   UI restart control, launch-time check, or automatic-update write is offered
   until a product-owned handoff exists.

With no build-time production key the ordinary launch attaches no backend, so
the formal build performs no update network request, state write, or staging.
The nondefault `update-test` feature is a separate hosted acceptance seam with
the inert library fixture public key and a literal `127.0.0.1` transport; it
never enables production trust or source.

Still unimplemented here: installer invocation, replacement, restart, rollback
helper, release activation, and scheduling.

Do not load a public key or download URL from the catalog itself.

## API sketch

Rust-like pseudocode for the Unix storage backend: `install` is an app-side
placeholder, not a crate API. The crate supplies the verifier, the inert
transport, the durable state store, and the install-trial seam.

```rust
use alloto_updater::{
    Arch, CatalogStateStore, CheckOutcome, HandoffOutcome, InstallTrial, Os, OsVersion,
    ReleaseSources, ReqwestTransport, StageOutcome, Target, TransportConfig, UpdateKey,
    VerifiedUpdate, check_and_download_update_persisted, trusted_update_key,
};

let key = match trusted_update_key() {
    alloto_updater::UpdateAvailability::Available(key) => key,
    // No production key in this build: show updates as unavailable.
    alloto_updater::UpdateAvailability::Unavailable(_) => return Ok(Unavailable),
};
let config = TransportConfig::default();
let transport = ReqwestTransport::new(&config)?;
let sources = ReleaseSources::new("alloto-labs", "alloto-desktop")?;
let target = Target::new(Os::Macos, Arch::Aarch64, OsVersion::new(12, 0, 0, 0));
let store = CatalogStateStore::new(app_data_dir.join("update-state.json"));

let outcome = check_and_download_update_persisted(
    &transport,
    &config,
    &key,
    &sources,
    target,
    installed_version,
    &store,
)?;

let update = match VerifiedUpdate::from_outcome(outcome, &key)? {
    HandoffOutcome::Verified(update) => update,
    // Every other result is a distinct, non-installable outcome.
    HandoffOutcome::UpToDate => return Ok(UpToDate),
    HandoffOutcome::NoCompatibleRelease => return Ok(NoCompatibleRelease),
    HandoffOutcome::ArtifactUnavailable { plan } => {
        return Ok(ArtifactMissing { version: plan.version().clone() });
    }
};

// Trial seam only: no installer runs here. `trial_root` is a dedicated,
// owner-only directory, never a real application bundle.
let mut trial = InstallTrial::open(&trial_root)?;
match trial.stage(&update)? {
    StageOutcome::Staged(_) => {
        // App-side: install/launch, then on success `confirm_startup()`, or on
        // failure `rollback_failed_startup()` and retry the same update.
    }
    StageOutcome::HandoffOnly(_) => {
        // Windows: hand the verified path to the caller; no transaction is
        // claimed until it is proven.
    }
}
```

The catalog is loaded, verified, and replay-checked against the durable record
before any artifact request, and the accepted identity is written before the
artifact request. A current install, a newer-but-incompatible release, and a
compatible release whose artifact is missing from both hosts (404 from both)
are three distinct results; none reports the other. An offline or failed
download is an error, not one of those results. The mirror uses the same plan;
it is never reselected. Fallback eligibility is limited to a transport
availability failure, `404`, `408`, `429`, or a `5xx` from the primary. A `404`
from the mirror after a non-404 primary failure reports the primary failure,
because one host's 404 cannot prove the artifact is missing from both. Any
unexpected status, rejected redirect, oversized body, size/hash/signature
mismatch, or catalog trust failure is terminal and never rerouted.

## Tests

Run inside this crate:

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --all --check
```

Coverage includes:

- valid catalogs for macOS/Windows and both architectures;
- exact-payload tampering, wrong key, tampered signature, wrong schema,
  positional arrays, unknown/duplicate fields, malformed JSON, oversized
  envelope;
- generation 0; equal-generation exact payload accepted; equal-generation
  different payload and lower generation rejected;
- unstable/duplicate/descending versions, release/artifact bounds;
- duplicate targets, paths, and fallback file names;
- minimum-OS floor and exact-floor compatibility for all four targets, plus
  ordinary Windows revisions such as 10.0.19045.4046;
- unsafe/traversal/absolute/Unicode/over-length paths;
- size, SHA-256, and signature format rejection;
- highest-newer selection, stay-on-none, old-OS stop, arch/OS skips, no
  downgrade;
- primary and GitHub fallback URL derivation and mirror-only retry;
- artifact size/digest/signature rejection, including a same-length tamper and
  an artifact signed by the wrong key;
- bounded artifact progress: actual primary and mirror reads are reported, a
  mirror retry restarts at zero, an oversized body stays bounded, check-only and
  current paths stay silent, tampered bytes never report verification, the
  existing `.app.tar.gz` catalog shape still works, and the persisted download
  path reports the same events;
- inert transport tests over scripted responses: catalog and artifact byte caps
  on actual bytes, an oversize probe that consumes at most one byte past the
  cap, the terminal 128 MiB in-memory budget rejecting before any artifact
  request and without a mirror attempt, primary-origin and GitHub host
  allowlists, five allowed redirects, a rejected sixth redirect, rejected
  scheme/userinfo/port/lookalike hosts, fresh no-auth headers on every hop,
  transport/404/`408`/`429`/`5xx` fallback, non-availability status and
  oversized-body terminal errors, both-host `404` reported as an
  artifact-unavailable result distinct from current and no-compatible-release,
  a mirror `404` after a primary outage reported as the primary failure, terminal
  digest/signature/catalog-trust failures with no mirror attempt,
  acceptance-before-artifact ordering, persistence failure aborting before
  download, and minimum-OS selection staying on the newest compatible release;
- a checked-in inert fixture verified end to end, with an ignored regeneration
  test;
- the local signing CLI: macOS-only fail-closed behavior, padded key and
  signature shapes, owner-only mode, macOS allow-ACL rejection, no seed/path or
  offending-byte echo, no overwrite/symlink/relative/`..`/writable-ancestor
  destinations, bounded key and payload reads, stdout write and flush reporting,
  and a generated-key envelope plus artifact signature that the verifier
  accepts from inert fixture bytes; the CLI also reproduces the checked-in
  inert fixture signatures from the inert test seed;
- a signed loopback trial (macOS): an ephemeral test key is minted in process
  and the standard Ed25519 library signs the inert artifact and catalog in the
  packaging tool's envelope format, two loopback TLS origins serve the fixed
  `dl.alloto.ai` and GitHub fallback paths, and the production transport runs
  through the test-only fixture root and a loopback DNS map. It proves the
  manual check records the accepted manifest without requesting an artifact,
  the record survives a reopened store, only the confirmed download fetches and
  delivers the artifact to `VerifiedUpdate`, an exact replay is idempotent, and
  current, stale, conflicting, missing, tampered, and offline results stay
  distinct without lowering the accepted manifest or requesting a downgrade;
- a signed loopback staging test: the manual check creates no staging root; the
  confirmed download still stages nothing; `InstallTrial::stage` writes the
  exact verified bytes and records the pending version; a synthetic failed
  startup leaves the catalog generation at 2; and the same verified update can
  be staged again. The build-time production key remains absent throughout;
- the opt-in real-DMG staging trial (ignored, `ALLOTO_MACOS_SIGNED_TRIAL` and
  either `TART_CI=1` or the positive GitHub-hosted markers, macOS ARM64): it
  consumes only the pinned historical #63 DMG,
  proves the same check/download/`VerifiedUpdate`/stage ordering with the real
  bytes, re-verifies and flushes the staged file, keeps the catalog record
  through rollback, and publishes the ready handoff JSON once by exclusive link
  for the separate installer/recovery slice. It creates its actual workspace as
  a fresh private child of the approved scratch parent, never chmods that
  parent, never mounts or executes the DMG, and writes no host application or
  user data;
- the opt-in real-archive staging trial (ignored,
  `ALLOTO_MACOS_SIGNED_ARCHIVE_TRIAL` and either `TART_CI=1` or the positive
  GitHub-hosted markers, macOS ARM64): it consumes
  only the pinned `.app.tar.gz` produced in isolated scratch from the approved
  new #64/#72 bundle with the trusted `tar -czf - Alloto.app` recipe, proves the
  same check/download/`VerifiedUpdate`/stage ordering, re-verifies the staged
  archive bytes, keeps the exact catalog acceptance record through an explicit
  synthetic pending-state rollback (not a native app startup or restoration),
  and publishes a separate ready handoff JSON once. The unrelated 0.1.0
  archive is refused by the file-name, size, digest, and version pins; no
  published artifact or production trust is claimed;
- the opt-in workflow-facts archive staging trial (ignored,
  `ALLOTO_MACOS_SIGNED_ARCHIVE_FACTS_TRIAL`, the same Tart or positive
  GitHub-hosted proof, native arm64 or x86_64): it accepts the digest, size, and version
  facts the trusted hosted workflow computed from its reviewed regular build
  pair, proves the same signed-loopback check/download/stage ordering, publishes
  one fresh receipt carrying the staged path, size, and SHA-256, and keeps the
  synthetic pending-state rollback separate from native install/recovery
  evidence;
- durable catalog state: first-run `None`, owner-only atomic record, exact
  same-generation retry re-writing the record (proved with a read-only directory
  so a skipped write would fail the test), older generation rejected and never
  lowering the record (including after an app rollback), same-generation
  conflict, corrupt/oversized/unknown-field/trailing-byte state failing closed
  without being overwritten, missing parent and read-only directory failures
  preserving the previous record, symlinked state and lock files failing closed
  without touching their targets, a bare state file name normalizing its parent
  to the working directory, concurrent writers serialized without regression,
  and a held lock blocking then releasing another writer;
- the persisted check flow: stale and same-generation conflicts rejected before
  any artifact request, the manifest identity recorded before the artifact
  request, exact same-manifest retry accepted and re-written, an accepted
  manifest surviving an artifact failure and being retried, and a state write
  failure aborting before any artifact request;
- the persisted check-only path: current, no-compatible-release, and available
  results record the accepted identity without any artifact request, a state
  write failure aborts before one, and stale/conflicting manifests are still
  rejected without changing the record;
- guarded handoff and install trial: every non-installable check outcome keeps
  its own handoff variant, and unverified or wrong-key bytes cannot become a
  handoff; macOS staging retains the active version and payload until a
  verified startup, promotes only after re-verifying the staged bytes, refuses a
  tampered pending payload, clears a failed startup back to the retained version
  and allows the exact retry, survives reopening, treats an exact restage as
  idempotent and re-establishes a deleted state file, refuses a different
  pending install, refuses promotion of a restored equal or older pending
  version but permits cleanup, and refuses a second handle until the first
  drops. Checks cover absolute identity after a working-directory change,
  no-follow storage, and a directory-sync error after rename that leaves the
  previous payload intact. Windows targets are handoff-only on supported
  hosts;
- Windows installed-EXE binding: an inert signed descriptor accepts the exact
  Windows plan/installer bytes/target/version/arch and expected new
  target-version installed-EXE digest; missing descriptors and non-Windows
  targets are unavailable; mixed verifier keys, wrong-domain/wrong-key
  signatures, installer digest/size, version, architecture, path, tampered
  payloads, malformed/unknown/duplicate/positional fields, non-EXE paths, and
  unstable versions are refused; the post-install check accepts exact new
  target bytes through bytes or an open handle and refuses the differentiated
  old current bytes; a V1 artifact with an added `installedExeSha256` field is
  rejected, proving the catalog schema is unchanged; the bound update still
  stages as an explicit Windows handoff only on Unix hosts;
- Windows host state/staging (Windows-only tests): durable state recording,
  private root creation, and trial staging fail closed with `Unsupported`
  before side effects until non-elevated directory-entry durability has a
  hosted native proof; the persisted check and progress variants refuse an
  unsupported Windows store before any catalog request, staging, or handoff;
  symlinked-parent refusal remains; scoped path spelling and
  unsupported-flush-status unit tests compile and run on Windows hosts;
- dormant Windows NSIS lifecycle model (pure/mock tests on every host): the
  build reports explicit unavailability; disabled, 404, and tampered entries
  never prepare or launch; the current signed NSIS installer and an explicit
  `manualOnlyNsis` binding stay manual-only, while only a signed
  `pinnedTargetBusyRefusalNoNameKill` capability can prepare an automatic
  lifecycle; pinned install location, bound HKCU package install directory,
  executable, architecture, and version are required, and missing, ambiguous,
  wrong-view, or mismatched registry state returns manual guidance preserving
  settings/Key; the private handoff stays outside the install directory with a
  differently named helper; the app exits cleanly only after the exact launched
  and retained helper process handle/identity reports ready over the private
  channel and transaction with held serialization, no competing process, and
  the exact bound old-app handle/identity, so another signed helper instance or
  a wrong old handle is refused; the helper requires pinned installer and
  new-EXE handles, waits only on the exact bound old-app handle, runs `/S /NS`
  only after that handle is signaled, requires exit code 0, and requires the
  signed NEW EXE digest from the exact same path before starting the ordinary
  process; partial install or unknown identity returns manual official
  reinstall guidance preserving settings/Key with no automatic-rollback or
  unrelated mutation claim; Windows-only native primitives compile under the
  Windows target and are never exercised against real processes, installers, or
  an account;
- trust availability: this trial reports updates unavailable with no production
  key, from a nullary build-time-only entry point.

The test key seeds live only in `tests/support/mod.rs`. They are inert and must
never be used for production releases.
