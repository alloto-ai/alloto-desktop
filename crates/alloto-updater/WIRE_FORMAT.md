# Alloto Desktop update wire format (v1)

Status: implemented and tested by `alloto-updater` in this worktree. Not yet
wired into the app, CI, or release pipeline.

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
- JSON object fields are exactly `schema`, `payload`, `signature`; unknown
  fields are rejected.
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

- `schema` must be exactly `alloto-desktop-update-catalog/v1`; unknown fields at
  every level are rejected.
- `generation` is a `u64` and must be **at least 1**. The publisher increments it
  on every catalog publication.
- `releases` has **1 to 64** entries, in **strictly ascending SemVer order**.
- Every `version` is a **stable** SemVer (`0.3.0`); prereleases and build
  metadata are rejected.
- Each release has **1 to 16** artifacts.
- An artifact's `(os, arch)` pair is unique within its release.
- `os` is `macos` or `windows`.
- `arch` is `x86_64` or `aarch64`.
- `minimum_os` has exactly the four numeric fields shown. No version strings are
  parsed at selection time. The client packs them internally as:

  ```text
  major * 1_000_000_000_000 + minor * 1_000_000_000 + patch * 1_000 + build
  ```

  Allowed ranges: `major <= 999`, `minor <= 999`, `patch <= 999_999`,
  `build <= 999`. Examples:

  | OS version | Wire value |
  | --- | --- |
  | macOS 12.0 | `{ "major": 12, "minor": 0, "patch": 0, "build": 0 }` |
  | macOS 12.1 | `{ "major": 12, "minor": 1, "patch": 0, "build": 0 }` |
  | Windows 10.0.18362 | `{ "major": 10, "minor": 0, "patch": 18362, "build": 0 }` |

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

## 3. Download URLs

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

Retry policy:

1. Try the primary URL.
2. On failure, try the GitHub fallback for the **same selected artifact**.
3. Never select another version, another path, or an older release after a
   failure.
4. Pass every downloaded body to the same plan's artifact check before
   installation.

The transport must:

- enforce timeouts and a maximum body size derived from `size` (reject a body
  larger than `size` without buffering it all);
- use HTTPS;
- not send credentials or cookies;
- either disable redirects or re-validate that the final origin is still the
  trusted `dl.alloto.ai`/`github.com` origin.

The transport is **not** part of this crate yet.

## 4. Trust inputs and selection

The app supplies:

- the trusted Ed25519 public key, loaded from app configuration/build and never
  from the catalog or network;
- the installed app version;
- the highest catalog generation already accepted (`None` on first run);
- the host target: OS, architecture, and exact host OS version.

Selection algorithm:

1. Reject the catalog if its generation is not strictly greater than the last
   accepted generation (`Replay`), unless no generation has been accepted yet.
2. Consider releases strictly newer than the installed version, highest first.
3. Choose the first release with an artifact for the exact host `(os, arch)`
   whose `minimum_os <= host OS version`.
4. If none qualifies, return “stay”; never select an older release.

Consequences:

- macOS 12.0 hosts stop at the newest release whose macOS artifact requires at
  most 12.0, even if newer releases exist for newer macOS.
- Windows 10.0.18362 hosts do the same at the Windows floor.
- Missing architecture or OS artifacts are skipped, not substituted.
- The installed version is never downgraded.

Persistence note: persist the accepted generation only after the catalog has
been accepted and the update plan is durable. A failed download must be retried
with the same plan (primary then mirror), not by re-fetching and re-accepting
the same generation. If the process restarts after a failed download, staying
until the next published generation is safe and preferred over weakening the
replay rule.

## 5. Rejection matrix

The client rejects the envelope/catalog when any of these hold:

- envelope/payload too large, malformed JSON, unknown fields, wrong schema;
- payload or signature is not valid standard base64;
- signature is not 64 bytes or fails Ed25519 verification;
- generation is 0 or not newer than the persisted generation;
- release count, artifact count, ordering, or stability rules fail;
- duplicate target, duplicate path, or duplicate fallback file name;
- minimum OS is below the platform floor or a component is out of range;
- artifact path is absolute, traversal-like, hidden, Unicode, over length, or
  not under `v<version>/`;
- size is 0/out of bounds, SHA-256 is not 64 lowercase hex, or the artifact
  signature is not 64 bytes;
- a downloaded body's size, SHA-256, or detached signature does not match the
  selected plan;
- GitHub fallback owner/repository is unsafe.

All errors are structured variants in `alloto_updater::Error`.

## 6. Key handling

- One trusted Ed25519 key currently verifies both the catalog envelope and
  artifacts. The catalog signature is domain-separated; artifact signatures are
  raw detached signatures.
- The public key is configured at build/install time, never fetched.
- Generate and offline-back up the production private key outside this crate.
  Key generation, secret storage, and signing tooling belong to the packaging
  owner (D3), not this slice.
- `fixtures/test-public-key.txt` and the test seeds in `tests/support/mod.rs`
  are inert and must never sign a real release or be shipped as production
  configuration.

## 7. Not implemented here

This slice deliberately leaves these unclaimed:

- HTTP transport, redirects, timeouts, size caps, retry scheduling, disk writes;
- installer invocation, silent install, app relaunch, rollback-on-failure;
- app/UI integration, settings, progress, and user prompts;
- catalog/artifact signing tool and key generation script;
- packaging (`cargo-packager`), release workflow, R2/GitHub upload;
- persistence of `last_seen_generation` and the selected plan;
- CI wiring (the crate is a standalone trial workspace until D1 integration).
