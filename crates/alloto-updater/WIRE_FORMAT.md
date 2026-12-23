# Alloto Desktop update wire format (v1)

Status: verification, selection, the bounded read-only transport, the durable
catalog acceptance state, and the guarded install-trial seam are implemented and
tested by `alloto-updater` in this worktree. Not yet wired into the app or
release pipeline, and this trial ships no production public key, so update
checking reports unavailable. The transport is trial/inactive: it never
schedules a check, installs, elevates privileges, or activates a release. Most
transport tests inject responses; a loopback-only integration test also runs
the real `ReqwestTransport` through a local `CONNECT` proxy to local TLS origins
so the environment proxy, a simulated native system proxy, `NO_PROXY`, and
proxy-authentication behavior are proven without contacting a production host.

This document is the contract for the packaging/release owner and the later
integration slice. The checked-in inert fixtures are the executable examples:

- `fixtures/sample-payload.json` — the exact signed payload bytes
- `fixtures/sample-envelope.json` — the served envelope
- `fixtures/sample-artifact.bin` — the exact signed artifact bytes
- `fixtures/test-public-key.txt` — the inert test public key

Regenerate them with:

```sh
cargo test --offline --test fixtures -- --ignored regenerate_inert_fixtures
```

V1 is **object-only**. Every named object below must be a JSON object; positional
arrays are rejected. Unknown and duplicate fields are rejected at every level.
The Ed25519 byte/signature format in this document is unchanged from the
initially verified v1 fixtures.

## 1. Envelope

The catalog is served at `https://dl.alloto.ai/desktop/latest.json` and is a
JSON object:

```json
{
  "schema": "alloto-desktop-update-envelope/v1",
  "payload": "<standard base64 of the exact payload bytes>",
  "signature": "<standard base64 of 64-byte Ed25519 signature>"
}
```

Rules:

- The raw response body is limited to **768 KiB** (`MAX_ENVELOPE_BYTES`).
- The envelope must be an object with exactly `schema`, `payload`, and
  `signature`; arrays, unknown fields, and duplicate fields are rejected.
- `schema` must be exactly `alloto-desktop-update-envelope/v1`.
- `payload` uses standard base64 with padding, no whitespace.
- The decoded payload is limited to **512 KiB** (`MAX_PAYLOAD_BYTES`).
- `signature` decodes to exactly **64 bytes**.

### Signed bytes

The signature is Ed25519 over:

```text
"alloto-desktop-update-catalog/v1" || 0x00 || <exact payload bytes>
```

The NUL-terminated context string is:

```text
alloto-desktop-update-catalog/v1\0
```

The client verifies those exact decoded payload bytes **before** parsing them.
The publisher must sign the same bytes it base64-encodes. Re-serializing the
payload after signing changes the bytes and invalidates the signature.

The client also records `SHA-256(exact authenticated payload bytes)`. This is
the payload identity used for idempotent replay tracking; it is not a hash of a
re-serialization of the parsed types.

## 2. Payload

```json
{
  "schema": "alloto-desktop-update-catalog/v1",
  "generation": 3,
  "releases": [
    {
      "version": "0.3.0",
      "artifacts": [
        {
          "os": "macos",
          "arch": "aarch64",
          "minimum_os": { "major": 12, "minor": 0, "patch": 0, "build": 0 },
          "path": "v0.3.0/macos/aarch64/Alloto-0.3.0.dmg",
          "size": 12345678,
          "sha256": "<64 lowercase hex characters>",
          "signature": "<standard base64 of 64-byte detached Ed25519 signature>"
        }
      ]
    }
  ]
}
```

Rules:

- The payload, each release, each artifact, and `minimum_os` must be **objects**.
  Positional arrays are rejected.
- `schema` must be exactly `alloto-desktop-update-catalog/v1`; unknown fields at
  every level are rejected. Duplicate fields are rejected.
- `generation` is a `u64` and must be **at least 1**. The publisher increments it
  on every catalog publication.
- `releases` has **1 to 64** entries, in **strictly ascending SemVer order**.
- Every `version` is a **stable** SemVer (`0.3.0`); prereleases and build
  metadata are rejected.
- Each release has **1 to 16** artifacts.
- An artifact's `(os, arch)` pair is unique within its release.
- `os` is `macos` or `windows`.
- `arch` is `x86_64` or `aarch64`.
- `minimum_os` is an object with exactly four **`u32`** numeric fields:
  `major`, `minor`, `patch`, `build`. No version strings are parsed at selection
  time. The client stores and compares the tuple
  `(major, minor, patch, build)` lexicographically; there is no decimal packing
  and no constructor limit on normal Windows revisions. `patch` is the third
  component (the Windows build number), and `build` is the optional fourth
  component (0 when absent). Examples:

  | OS version | Wire value |
  | --- | --- |
  | macOS 12.0 | `{ "major": 12, "minor": 0, "patch": 0, "build": 0 }` |
  | macOS 12.1 | `{ "major": 12, "minor": 1, "patch": 0, "build": 0 }` |
  | Windows 10.0.18362 | `{ "major": 10, "minor": 0, "patch": 18362, "build": 0 }` |
  | Windows 10.0.19045.4046 | `{ "major": 10, "minor": 0, "patch": 19045, "build": 4046 }` |

- An artifact's `minimum_os` must be at least the platform floor enforced by
  this app: macOS **12.0.0**, Windows **10.0.18362.0**. Declaring a lower value
  in a catalog is invalid, not a smaller install.
- `path` is a **relative, immutable** path. It contains only ASCII letters,
  digits, `/`, `.`, `_`, and `-`; no leading/trailing slash, no empty
  components, no `.`/`..`/hidden components, at most 256 bytes, and each
  component at most 128 bytes. It must start exactly with `v<release version>/`.
  It is never a URL.
- `path` is unique across the catalog. The final file name is unique within its
  release because GitHub release assets are flat and the fallback URL uses the
  bare file name.
- `size` is the exact artifact byte length, from **1 byte to 4 GiB**.
- `sha256` is exactly 64 **lowercase** hexadecimal characters over the exact
  artifact bytes.
- `signature` is a standard-base64 **64-byte raw Ed25519 detached signature**
  over the exact artifact bytes. There is no context prefix and no prehash.

### Immutability and publication

- Never overwrite the bytes at a published `path`. Publish a new version
  directory instead.
- Never reuse a version string.
- Do not change a published catalog under the same `generation`. Publish a new
  generation.
- Keep old version directories available at least as long as their releases
  remain in a catalog, so a failed primary download can be retried from the
  GitHub mirror.
- `latest.json` must be uploaded last at release time, with a short cache TTL
  (the D3 release workflow owns this).
- Windows artifacts normally end in `.exe`/`.msi`; macOS artifacts normally end
  in `.dmg`/`.app.tar.gz`. This crate validates safety and uniqueness, not the
  extension.

## 3. Download URLs and transport rules

The catalog contains **no absolute URLs**. The client derives both URLs from
trusted constants and the validated path:

- Primary:
  `https://dl.alloto.ai/desktop/<path>`
- GitHub fallback:
  `https://github.com/<owner>/<repo>/releases/download/v<version>/<file_name>`

`owner` and `repo` come from the app's trusted configuration. `owner` is 1–39
ASCII alphanumerics/hyphens (no leading/trailing or consecutive hyphen). `repo`
is 1–100 ASCII alphanumerics, `.`, `_`, or `-`, starting and ending
alphanumeric, with no `..`.

### Availability and retry

1. Try the primary URL.
2. On a transport availability failure (connection, TLS, or body-read failure),
   a `404`, `408`, `429`, or `5xx` from the primary, try the GitHub fallback for
   the **same selected artifact** (same version, path, size, SHA-256,
   signature). Any other status, a rejected redirect, or an oversized body is
   terminal and is never retried on the mirror.
3. If both hosts lack the artifact (404 from both), report the selected release
   as artifact-unavailable, distinct from "current" and "no compatible
   release", and stay on the installed version. A 404 from the mirror after the
   primary failed for another reason (for example it was unreachable) is not
   proof of a missing artifact: report the primary failure instead. Do not
   select an older release, another path, or a different artifact.
4. Pass every downloaded body to the same plan's artifact check before
   installation.
5. A size, SHA-256, or signature mismatch is a **terminal tamper/error**: close
   the attempt, keep the old version installed, and never substitute an older
   release or unsigned bytes. Verification happens after a successful download,
   so a tamper failure never triggers the mirror. Only fully verified signed
   bytes may be handed to an installer.

### HTTPS and redirects

`alloto_updater::ReqwestTransport` and the transport trampoline enforce:

- HTTPS only, with no HTTP downgrade, userinfo, or non-default port.
- Connect and read/write operation timeouts. The blocking client resets the
  operation timeout after each successful read; this slice does not add a
  separate aggregate transfer deadline.
- A maximum body size derived from `size` (768 KiB for the catalog); the cap is
  enforced on the bytes actually read, and a body larger than the cap is
  rejected without buffering it all. `Content-Length` is never used to size a
  buffer or trusted as an upper bound.
- Exactly an inert `Accept` and `User-Agent` origin header on every hop. No
  credentials, cookies, or `Authorization` are added to any download host, and
  none are forwarded on redirects. Each redirect request is rebuilt from the
  new URL; response headers are never reused.
- The real client uses a narrow resolver: `HTTP_PROXY`/`HTTPS_PROXY`, then
  `ALL_PROXY`, then the native value for that scheme. In a CGI-like process
  `HTTP_PROXY` is ignored, including its lowercase alias on Windows. On Unix,
  lowercase `http_proxy` still applies; `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`,
  and native settings are unaffected. macOS
  reads the `SystemConfiguration` HTTP/HTTPS values plus `ExceptionsList` and
  `ExcludeSimpleHostnames`; Windows reads the Internet Settings registry and
  splits a per-protocol `ProxyServer` value (for example
  `http=proxy:80;https=secure:443`) so HTTPS uses its own entry. `NO_PROXY`
  (environment or the native bypass list) always forces a direct connection.
- Native bypass rules keep platform semantics, not reqwest's environment suffix
  matching: `*` bypasses all, `*.example.com` matches subdomains but not the
  apex, an exact `example.com` matches only that host and not its subdomains,
  `<local>` matches simple hostnames, and IPv4 prefixes such as `192.168.*` are
  supported. An environment `NO_PROXY` overrides the native list.
- A selected proxy that cannot be parsed or uses an unsupported scheme (such as
  SOCKS) is a terminal, redacted configuration error; the client is never built
  with a silent direct fallback.
- A proxy `CONNECT` may carry `Proxy-Authorization` derived from an explicitly
  supplied per-scheme username/password pair or userinfo in an explicit proxy
  URL; that header belongs only to the proxy hop and is never sent to an origin
  or reused across redirects, and the HTTP/HTTPS pairs are never mixed. No
  keychain, credential store, PAC/WPAD script, SOCKS provider, or integrated
  authentication is read, and separately stored OS proxy credentials are not
  exposed.
- No arbitrary redirects. The primary request must stay on the exact
  `https://dl.alloto.ai` origin (a redirect off it is an error), with at most 5
  redirects.
- The GitHub fallback may follow only a bounded redirect chain (at most 5) to
  the **exact official GitHub release-asset hosts** currently used by GitHub:
  `github.com`, `objects.githubusercontent.com`, and
  `release-assets.githubusercontent.com`. Any other host, scheme, port, or
  userinfo is an error and must not be followed.
- Re-check the final host against the allowlist before reading the body; a
  redirect never authorizes a previously untrusted host. The same check runs
  before every request.

Trial memory budget: because this slice buffers whole bodies in memory, it has
a separate `TRIAL_MAX_IN_MEMORY_BYTES` budget of **128 MiB**, independent of the
4 GiB wire maximum. An artifact larger than that budget is a terminal error
before any artifact request, with no mirror retry. This is a temporary transport
limit, not a wire-format or signed-catalog change. Buffer reservation is
fallible and bounded; there is no `read_to_end` or infallible capacity growth.

Bounded progress is an observation of that same path, not a format or transport
change. `ArtifactProgressObserver` receives one attempt-start per primary/mirror
request, actual body-byte counts capped by the selected artifact's signed size,
and `verified` only after the independent exact-size, SHA-256, and signature
checks pass. The catalog fetch and all check-only paths report nothing. A mirror
retry starts a new attempt at zero, and the one-byte oversize probe is never
reported as progress. The existing download entry points are unchanged; the
`_with_progress` variants are additive.

The transport is a single-hop `HttpTransport` trait. `ReqwestTransport` disables
automatic redirects and compression and follows the platform/environment proxy
policy described above. Tests inject scripted responses; a separate
loopback-only integration test runs the real client through a local `CONNECT`
proxy to local TLS origins. Do not make live network requests from this slice
or its tests.

## 4. Trust inputs, idempotent replay, and selection

The app supplies:

- the trusted Ed25519 public key, loaded from app configuration/build and never
  from the catalog or network;
- the installed app version;
- the last accepted catalog identity `(generation, authenticated payload
  SHA-256)`, or `None` on first run;
- the host target: OS, architecture, and exact host OS version.

Replay/idempotency rules, checked before selection:

1. **Older generation**: reject (`Replay`).
2. **Equal generation with the exact same authenticated payload SHA-256**:
   accept idempotently and continue selection. Re-fetching the same catalog
   bytes is not a replay.
3. **Equal generation with a different authenticated payload SHA-256**: reject
   (`ReplayConflict`). The publisher must increment the generation for any
   payload change.
4. **Newer generation**: accept and continue.

Selection algorithm:

1. Consider releases strictly newer than the installed version, highest first.
2. Choose the first release with an artifact for the exact host `(os, arch)`
   whose `minimum_os <= host OS version`.
3. If none qualifies, return “stay”; never select an older release.

Consequences:

- macOS 12.0 hosts stop at the newest release whose macOS artifact requires at
  most 12.0, even if newer releases exist for newer macOS.
- Windows 10.0.18362 hosts do the same at the Windows floor; ordinary later
  Windows builds/revisions compare correctly.
- Missing architecture or OS artifacts are skipped, not substituted.
- The installed version is never downgraded.

Persistence: this crate provides a durable [`CatalogStateStore`] for the
accepted identity (`generation` plus authenticated payload SHA-256), and
`check_and_download_update_persisted` uses it:

1. load the recorded identity;
2. fetch, verify, and replay-check the catalog;
3. select an update (an older generation or a same-generation conflict is
   rejected here, before any artifact request);
4. record the accepted identity — an exact same-generation retry is idempotent
   but re-writes the record (re-asserting durability), while an older generation
   is refused and the record is never lowered;
5. only then request the selected artifact.

The state file is independent of the installed application version, so rolling
the application back does not erase it and cannot re-accept a stale manifest. It
is written under an exclusive advisory lock and replaced atomically. On Unix
the record uses descriptor-relative I/O with no symlink traversal, and flushes
the file and directory entry. On Windows it uses retained NT directory handles
opened from the local fixed volume's device root with `OBJ_DONT_REPARSE`: UNC,
redirected, stream, and reparse-point components are refused, local NTFS with
persistent ACLs is pinned, private roots and created directories/temporary
files carry an owner-only protected DACL, and existing private roots must
prove that DACL through the opened handle. The atomic sequence writes a
temporary file, flushes it, renames relative to the retained directory handle,
flushes the directory after the rename, and flushes the parent entry for a new
private directory; unsupported directory-flush statuses are errors, never
success. Public Windows documentation does not establish non-elevated
directory-entry durability, so durable Windows-host writes fail closed with
`Unsupported` until a hosted native proof is recorded. Corrupt state fails
closed. The callback-based `check_and_download_update` remains available for
callers that already own a durable store.

V1 defines **no expiry, "not after", or wall-clock freshness field**. Staleness
is decided only by the generation and authenticated payload identity; the client
makes no expiry promise. A failed transport can retry the same plan (primary,
then mirror). A cryptographic failure is terminal. If both hosts lack the
artifact (a 404 from each), report the selected release as
artifact-unavailable, distinct from current and no-compatible-release; stay on
the old version and do not weaken replay checks or substitute an older release.
A mirror 404 after a non-404 primary failure reports that primary failure.

Installing: `VerifiedUpdate` (exact size, SHA-256, and signature verified) is the
only input to the install-trial seam. That seam stages bytes into a dedicated,
owner-only root owned exclusively by one handle. On macOS it retains the active
version and its payload until a verified startup, re-verifies the staged bytes
before promotion, and can clear a failed startup so the same update is retried.
Stage and promotion require a strictly newer version; a restored non-newer
pending version can still be cleared. I/O is relative to held directory
handles without following links (Unix) or without following reparse points
(Windows). A failed state flush is never treated as success based on readable
files, and cleanup needs a confirmed clear before deletion. Windows targets are
explicit handoffs only: staging writes the verified bytes into the scoped root
on Unix hosts, while Windows-host durable staging fails closed with
`Unsupported` until the hosted native directory-durability proof is recorded;
startup confirmation and rollback remain unproven and fail with
`PlatformTransactionsUnproven`. The seam never executes
an installer or activates a release.

## 5. Rejection matrix

The client rejects the envelope/catalog or the download when any of these hold:

- envelope/payload too large, malformed JSON, positional arrays, unknown
  fields, duplicate fields, or wrong schema;
- payload or signature is not valid standard base64;
- signature is not 64 bytes or fails Ed25519 verification;
- generation is 0, older than the last accepted generation, or equal with a
  different authenticated payload SHA-256;
- release count, artifact count, ordering, or stability rules fail;
- duplicate target, duplicate path, or duplicate fallback file name;
- minimum OS is below the platform floor;
- artifact path is absolute, traversal-like, hidden, Unicode, over length, or
  not under `v<version>/`;
- size is 0/out of bounds, SHA-256 is not 64 lowercase hex, or the artifact
  signature is not 64 bytes;
- a downloaded body's size, SHA-256, or detached signature does not match the
  selected plan;
- GitHub fallback owner/repository is unsafe;
- a download URL is not HTTPS, has userinfo or a non-default port, or is not on
  the allowlist for its source;
- a redirect has no usable `Location`, leaves the allowed hosts, or exceeds the
  5-redirect bound;
- a response has an unexpected non-2xx status or a body larger than the cap on
  actual bytes;
- the selected artifact exceeds the trial 128 MiB in-memory budget (terminal
  before any artifact request, no mirror);
- a fallible in-memory buffer reservation fails (terminal, no mirror).

Catalog, selection, and artifact errors are structured variants in
`alloto_updater::Error`. Transport failures are `DownloadError`; the combined
read-only flow returns `CheckError` (`Download`, `Verify`, or `Persist`).

## 6. Key handling

- One trusted Ed25519 key currently verifies both the catalog envelope and
  artifacts. The catalog signature is domain-separated; artifact signatures are
  raw detached signatures.
- The public key is configured at build/install time, never fetched.
- The packaging owner generates and offline-backs up the production private key.
  The user-run `alloto-update-sign` helper in this crate provides `keygen`,
  `sign-catalog`, and `sign-artifact`; it is not wired into the app, CI, or the
  release workflow.
- Key operations are macOS-only. On any other platform the helper fails closed
  before reading or creating a key file.
- `keygen` resolves the explicit absolute path from `/` through opened directory
  descriptors with `O_NOFOLLOW`. Every ancestor must be owned by the effective
  user or root, must not be writable by group or others, and must have no allow
  ACL entries. The destination directory must be owner-only. `.`/`..`
  components, repeated or trailing slashes, symlinked components, and
  over-budget paths are refused. The key file is created with `O_EXCL`, mode
  `0600` before writing, and verified through the same open descriptor for
  owner, mode, and allow ACL entries. Filesystems that ignore ownership or
  whose ownership policy cannot be verified are refused on every opened
  directory in the private path and on the opened key file.
  Deny-only ACLs are accepted. Only the raw 32-byte public key in standard
  padded base64 is printed; private paths, seeds, and offending bytes are never
  echoed. If the file is saved but stdout delivery fails, the error says the
  private file was saved and the public key was not delivered.
- `sign-catalog` signs the exact payload bytes prefixed by
  `alloto-desktop-update-catalog/v1\0`; `sign-artifact` signs the exact artifact
  bytes with no prefix. Both open the key through the same verified descriptor,
  emit standard padded base64, and refuse to overwrite or follow a symlink.
- The local signer uses fixed read budgets on the opened handle with
  `limit + 1`: 128 bytes for the key text, 512 KiB for the payload, and 512 MiB
  for an artifact. The wire format allows 4 GiB artifacts; the local tool uses
  a smaller in-memory signing budget. Payload and artifact inputs are opened
  nonblocking, must be regular files, and are refused if the read or final
  size differs from the initial size on the same handle.
- `fixtures/test-public-key.txt` and the test seeds in `tests/support/mod.rs`
  are inert and must never sign a real release or be shipped as production
  configuration.

## 7. Windows installed-EXE binding descriptor (draft)

V1 signs the exact installer bytes for a target, version, and architecture. It
has no installed-executable field: old clients reject unknown fields, and an
unsigned field would let anyone choose which installed executable an installer
may replace. This draft therefore adds a separate, narrowly scoped descriptor
verified with the same trusted `UpdateKey` and Ed25519 primitives. The V1
catalog schema and every other platform are unchanged.

Envelope (object-only, unknown/duplicate fields rejected, at most 16384 bytes):

```json
{
  "schema": "alloto-desktop-windows-update-binding-envelope/v1",
  "payload": "<standard base64 of the exact payload bytes>",
  "signature": "<standard base64 of 64-byte Ed25519 signature>"
}
```

Signed bytes:

```text
"alloto-desktop-windows-update-binding/v1" || 0x00 || <exact payload bytes>
```

This context is disjoint from the catalog context and from raw artifact
signatures, so a signature from one role cannot be replayed as another.

Payload (object-only, unknown/duplicate fields rejected, at most 4096 bytes):

```json
{
  "schema": "alloto-desktop-windows-update-binding/v1",
  "version": "0.4.0",
  "os": "windows",
  "arch": "x86_64",
  "path": "v0.4.0/windows/x86_64/Alloto-windows-x86_64.exe",
  "size": 12345678,
  "sha256": "<64 lowercase hex of the exact installer bytes>",
  "installedExeSha256": "<64 lowercase hex of the expected NEW target-version EXE after NSIS>",
  "installerCapability": "manualOnlyNsis"
}
```

Rules:

- `version` is a stable SemVer; `os` must be `windows`; `arch` is `x86_64` or
  `aarch64`;
- `path` obeys the V1 artifact path rules (under `v<version>/`, ASCII, safe
  components, unique spelling) and its final component must end in `.exe`;
- `size` is 1 to 4 GiB; `sha256` and `installedExeSha256` are 64 lowercase hex;
- `installedExeSha256` is the SHA-256 of the **expected new target-version
  executable** that the NSIS installer must leave at the installed path. It is
  not the digest of the currently installed executable;
- `installerCapability` is optional. Absent or `manualOnlyNsis` keeps the
  current signed NSIS installer manual-only.
  `pinnedTargetBusyRefusalNoNameKill` is the only future automatic capability:
  it declares that the signed installer pins the actual HKCU target, refuses
  while Alloto is busy, and never terminates processes by image name. Unknown
  values are refused. Because this field lives in the signed payload, the
  capability is authenticated by the same pinned update key; it is not a
  caller-supplied lifecycle flag;
- the payload signature is verified over the exact decoded bytes before parsing,
  with the binding context above.

Binding an update succeeds only when the selected `UpdatePlan` is a Windows
target and its version, architecture, path, size, and installer SHA-256 equal
the descriptor, the exact `VerifiedUpdate` bytes also match the installer size
and SHA-256, and the descriptor, update, and caller name the same exact pinned
`UpdateKey` identity (the literal raw public-key bytes; a mixed key is
refused). The expected new installed-EXE digest is carried as verified metadata
and is never compared with the current executable at bind time. A missing
descriptor or a non-Windows target is `WindowsBindingUnavailable`
(`DescriptorMissing` / `UnsupportedTarget`), never an unbound install path; an
invalid, untrusted, mismatched, or mixed-key descriptor is an error. The
verified binding is a value only: it stages nothing and launches nothing.

The verified binding offers a post-install check over exact bytes or an
already-open handle; it compares them with `installedExeSha256` and refuses the
old current executable or any substituted/truncated bytes. The check reads no
path. Proving the exact current executable path and version **before** running
the installer is a separate helper-stage obligation that this descriptor does
not represent.

Handoff to the app-owned helper stage is modelled by the dormant
`windows_lifecycle` module and is not live in this slice:

- the current signed NSIS installer is manual-only. It may restore a different
  destination from `HKCU\Software\Alloto\Alloto` and terminate running processes
  by image name, so automatic handoff is fail-closed before helper readiness or
  old-app exit unless the signed binding declares
  `installerCapability: "pinnedTargetBusyRefusalNoNameKill"`. An executable
  scan alone cannot prove safety, and no caller-supplied flag can override
  this;
- the model pins the per-user install location (`%LOCALAPPDATA%\Alloto`), the
  bound HKCU package install directory read from the same saved-location value
  and registry view the stock NSIS installer uses, installed executable,
  architecture, and version, and requires the accepted catalog generation, one
  pinned key, the bound installer, and the exact old process identity.
  Missing, ambiguous, cross-view-disagreeing, or mismatched registry state
  returns manual official reinstall guidance that preserves settings and the
  saved Key;
- the private handoff stays outside the installer-owned directory and uses the
  differently named `alloto-update-helper.exe`; the app hands structured
  identity/evidence, never a shell command string; no shell, elevation, UAC
  prompt, `runas`, `cmd`, or PowerShell wrapper;
- the app exits cleanly only after the exact launched and retained helper
  process handle/identity reports ready over the private channel for this
  transaction, while holding the serialization/competing-process check and
  owning the exact bound old-application process handle and identity. Another
  instance of the same signed helper, a different transaction or channel, or a
  different old-process handle is refused;
- NSIS runs with absolute `CreateProcessW` and the fixed non-elevating
  current-user `/S /NS` switches only after that owned handle is signaled;
- verified installer and post-install executable handles stay pinned against
  replacement; installer exit code 0 and the expected new target-version
  executable digest read from the exact same path are required before the new
  ordinary process starts;
- disabled builds, 404, and tamper never prepare or launch the lifecycle;
- unsupported installers and partial install or unknown identity return clear
  manual official reinstall guidance that preserves settings and the saved Key,
  claims no automatic rollback, and does not modify unrelated files.

`windows_lifecycle_availability` reports the real build state: production trust
is absent, Windows directory-entry durability is unproven
(`DIRECTORY_DURABILITY_PROVEN=false`), and no helper is packaged, so the
lifecycle is explicitly unavailable. Native Windows primitives cross-compile,
including read-only observation of the stock NSIS saved install location, but
private staging, helper launch/readiness transport, app wiring, and a hosted
native install/relaunch proof remain unimplemented.

Descriptor signing, distribution, and publication are not part of this slice;
missing production trust remains `trusted_update_key` unavailable.

## 8. Not implemented here

This slice deliberately leaves these unclaimed:

- streaming a verified body to disk and retry scheduling; the trial transport
  keeps at most the selected plan's size cap plus one byte in memory and rejects
  artifacts above its 128 MiB budget before requesting them;
- installer invocation, silent install, privilege elevation, app relaunch, the
  app-owned Windows helper stage, and any automatic update check. The
  install-trial seam stages verified bytes only; Windows startup verification
  and transactional rollback remain unproven, and nothing executes an installer;
- Windows binding descriptor generation, signing, distribution, or publication;
- app/UI integration, settings, progress rendering, user prompts, and release
  activation; the crate exposes bounded artifact progress observations, but it
  does not render them;
- app wiring of the durable catalog state and the install trial (the APIs exist
  but `main.rs` and the UI do not call them);
- production key provisioning; `PRODUCTION_UPDATE_PUBLIC_KEY` is empty and is
  the only accepted trust source (no runtime override);
- publish automation for the local signing helper, including release-workflow
  and CI wiring;
- packaging (`cargo-packager`), release workflow, R2/GitHub upload;
- CI wiring (the crate is a standalone trial workspace until D1 integration).
