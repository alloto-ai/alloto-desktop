# alloto-updater (D3 updater slice)

Deterministic, signed update-catalog verification and artifact selection for
Alloto Desktop. This is the minimum D3 updater logic slice; it is **not** yet
wired into the app, packaging, release workflow, or CI.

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
  mirror; if both hosts lack the artifact, stay. Mirror-only retry; no downgrade
  or substitution API.
- Download verification against the selected plan (size, SHA-256, signature).
  Signature/digest failure is terminal: keep the old version, never install and
  never substitute an older release.

The catalog itself is fetched from `https://dl.alloto.ai/desktop/latest.json`
(transport is not implemented here). Wire contract:
[`WIRE_FORMAT.md`](WIRE_FORMAT.md). Inert examples: [`fixtures/`](fixtures/).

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

The seed is not passphrase-encrypted. Keep it in an owner-only directory and
back it up offline. On non-macOS there is no claimed key-file support; commands
fail closed. No test or CI path generates a production key or reads a real
secret.

## Deliberately not implemented

These remain unclaimed and must be done by the packaging/integration slices:

- HTTP transport, redirect enforcement, timeouts, body caps, disk streaming,
  retry scheduling, credential stripping;
- installer invocation, silent install, relaunch, rollback;
- app/UI integration, settings, progress, user prompts;
- production key custody and secret storage; the local CLI above only writes a
  seed at the owner's explicit path and never publishes;
- packaging, R2/GitHub upload, release workflow, and CI wiring of the local
  signing tool (the user-run CLI above is non-activating);
- persistence of the accepted catalog identity and selected plan;
- root-workspace/CI integration.

## Trial workspace and integration after D1

This crate declares its own empty `[workspace]` in `Cargo.toml` so parallel
D1/D2 work does not need to touch the repository root `Cargo.toml`,
`Cargo.lock`, or `alloto-desktop/src/main.rs`.

To integrate after D1:

1. Delete the `[workspace]` table from `crates/alloto-updater/Cargo.toml`.
2. Add `"crates/alloto-updater"` to the root `[workspace] members`.
3. Move the dependencies to `[workspace.dependencies]` if the rest of the
   workspace adopts that convention, then regenerate and commit the root
   `Cargo.lock`.
4. Remove the crate-local `Cargo.lock`; the root lock becomes authoritative.
5. CI's existing `cargo fmt --all --check`, `cargo clippy --locked --workspace
   --all-targets`, and `cargo nextest run --locked --workspace` then cover this
   crate automatically.
6. Wire the app: load the public key from trusted configuration, persist
   `catalog.acceptance()` (generation plus authenticated payload SHA-256),
   perform bounded HTTPS downloads with the documented redirect/credential
   rules, call `verify_artifact`, hand only verified bytes to the installer, and
   relaunch.

Do not load a public key or download URL from the catalog itself.

## API sketch

Rust-like pseudocode: `persist_acceptance_durably`, `download_bounded`,
`install`, `DownloadError`, and `CheckOutcome` are app-side placeholders, not
crate APIs. `download_bounded` enforces the wire contract's transport rules:
`TransportUnavailable` means an availability failure, and `NotFound` means
HTTP 404 from a trusted endpoint. Size violations, rejected redirects, and
other trust failures are terminal errors, not availability failures.

```rust
use alloto_updater::{
    Arch, Os, OsVersion, ReleaseSources, Target, UpdateKey, UpdateTrust,
    select_update, verify_artifact, verify_catalog,
};

let key = UpdateKey::from_base64(trusted_public_key_base64)?;
let catalog = verify_catalog(&envelope_bytes, &key)?; // verifies before parsing

let trust = UpdateTrust::new(installed_version, persisted_last_accepted);
let target = Target::new(Os::Macos, Arch::Aarch64, OsVersion::new(12, 0, 0, 0));
let selection = select_update(&catalog, target, &trust)?;
// Keep the rollback floor even if there is no update or a later download fails.
persist_acceptance_durably(catalog.acceptance())?;

let Some(plan) = selection else {
    return Ok(CheckOutcome::NoUpdate);
};

let sources = ReleaseSources::new("alloto-labs", "alloto-desktop")?;
let [primary, github_mirror] = sources.download_targets(&plan);
let size = plan.artifact().size;
let bytes = match download_bounded(&primary, size) {
    Ok(bytes) => bytes,
    Err(primary_error @ (DownloadError::TransportUnavailable | DownloadError::NotFound)) => {
        match download_bounded(&github_mirror, size) {
            Err(DownloadError::NotFound) if matches!(primary_error, DownloadError::NotFound) => {
                return Ok(CheckOutcome::NoUpdate);
            }
            result => result?,
        }
    }
    Err(error) => return Err(error.into()),
};

verify_artifact(&plan, &bytes, &key)?;
install(bytes)?;
Ok(CheckOutcome::Installed)
```

No compatible update or a 404 from both hosts leaves the current installation
in place. The mirror uses the same plan; never reselect another version. Every
downloaded body is checked against that plan, regardless of its source. Any
size, hash, or signature mismatch stops the check without a retry or install.

## Tests

Run inside this crate:

```sh
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings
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
- a checked-in inert fixture verified end to end, with an ignored regeneration
  test;
- the local signing CLI: macOS-only fail-closed behavior, padded key and
  signature shapes, owner-only mode, macOS allow-ACL rejection, no seed/path or
  offending-byte echo, no overwrite/symlink/relative/`..`/writable-ancestor
  destinations, bounded key and payload reads, stdout write and flush reporting,
  and a generated-key envelope plus artifact signature that the verifier
  accepts from inert fixture bytes; the CLI also reproduces the checked-in
  inert fixture signatures from the inert test seed.

The test key seeds live only in `tests/support/mod.rs`. They are inert and must
never be used for production releases.
