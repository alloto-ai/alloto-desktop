# alloto-updater (D3 updater slice)

Deterministic, signed update-catalog verification and artifact selection for
Alloto Desktop. This is the minimum D3 updater logic slice; it is **not** yet
wired into the app, packaging, release workflow, or CI.

## What is implemented

- Bounded, signed envelope (`latest.json`) with exact-payload-bytes Ed25519
  verification before parsing.
- Strict schema, monotonic-generation/replay checks, stable ascending SemVer
  releases.
- Per-artifact target (`macos`/`windows`, `x86_64`/`aarch64`), numeric minimum
  OS, immutable relative path, size, lowercase SHA-256, and detached Ed25519
  signature validation.
- Selection of the highest compatible **strictly newer** release. Old systems
  stop at the newest release they can run; if nothing qualifies the client
  stays.
- Trusted URL construction only for `https://dl.alloto.ai/desktop/` and the
  configured GitHub Releases fallback. Mirror-only retry of the same selected
  artifact; no downgrade or substitution API.
- Download verification against the selected plan (size, SHA-256, signature).

The catalog itself is fetched from `https://dl.alloto.ai/desktop/latest.json`
(transport is not implemented here). Wire contract:
[`WIRE_FORMAT.md`](WIRE_FORMAT.md). Inert examples: [`fixtures/`](fixtures/).

## Deliberately not implemented

These remain unclaimed and must be done by the packaging/integration slices:

- HTTP transport, redirect policy, timeouts, body caps, disk streaming, retry
  scheduling;
- installer invocation, silent install, relaunch, rollback;
- app/UI integration, settings, progress, user prompts;
- catalog/artifact signing tool and production key generation;
- packaging, R2/GitHub upload, release workflow;
- persistence of the accepted generation and selected plan;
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
   `last_seen_generation`, perform bounded HTTPS downloads, call
   `verify_artifact`, hand only verified bytes to the installer, and relaunch.

Do not load a public key or download URL from the catalog itself.

## API sketch

```rust
use alloto_updater::{
    Arch, Os, OsVersion, ReleaseSources, Target, UpdateKey, UpdateTrust,
    select_update, verify_artifact, verify_catalog,
};

let key = UpdateKey::from_base64(trusted_public_key_base64)?;
let catalog = verify_catalog(&envelope_bytes, &key)?; // verifies before parsing

let trust = UpdateTrust::new(installed_version, persisted_generation);
let target = Target::new(Os::Macos, Arch::Aarch64, OsVersion::new(12, 0, 0, 0));
if let Some(plan) = select_update(&catalog, target, &trust)? {
    let sources = ReleaseSources::new("alloto-labs", "alloto-desktop")?;
    for download in sources.download_targets(&plan) {
        // bounded HTTPS GET of download.url
        let bytes = download_bounded(&download.url, plan.artifact().size)?;
        verify_artifact(&plan, &bytes, &key)?;
        // install(bytes) and persist what the WIRE_FORMAT.md requires
        break;
    }
}
```

`verify_artifact` accepts both the primary and the mirror body because it checks
the body against the plan, never against the URL that produced it.

## Tests

Run inside this crate:

```sh
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings
cargo fmt --all --check
```

Coverage includes:

- valid catalogs for macOS/Windows and both architectures;
- exact-payload tampering, wrong key, tampered signature, wrong schema, unknown
  fields, malformed JSON, oversized envelope;
- generation 0 and replay (equal and lower);
- unstable/duplicate/descending versions, release/artifact bounds;
- duplicate targets, paths, and fallback file names;
- minimum-OS floor and exact-floor compatibility for all four targets;
- unsafe/traversal/absolute/Unicode/over-length paths;
- size, SHA-256, and signature format rejection;
- highest-newer selection, stay-on-none, old-OS stop, arch/OS skips, no
  downgrade;
- primary and GitHub fallback URL derivation and mirror-only retry;
- artifact size/digest/signature rejection, including a same-length tamper and
  an artifact signed by the wrong key;
- a checked-in inert fixture verified end to end, with an ignored regeneration
  test.

The test key seeds live only in `tests/support/mod.rs`. They are inert and must
never be used for production releases.
