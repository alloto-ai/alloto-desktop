# alloto-credentials

Native storage for **one** value: the Alloto API key. The crate is a normal
member of the repository workspace after D1; it owns only the macOS Keychain
and Windows Credential Manager access, not the GPUI app, client configuration,
packaging, or network validation.

## What is implemented

- One fixed, Alloto-only identity:
  - macOS: the pinned user-domain default file **Keychain** (generic
    password), service `ai.alloto.desktop`, account `api-key`; local only,
    non-synchronized, no Data Protection entitlement assumption;
  - Windows: Credential Manager **generic credential**, target
    `ai.alloto.desktop/api-key`, user name `api-key`, persisted for the local
    machine.
- `CredentialStore::native()` pins the macOS file keychain once. All queries
  use that exact `SecKeychain` via `kSecMatchSearchList`, never the default
  search list. Resolution failure fails closed.
- A small synchronous API: `read`, `store`, `remove`, and `status` on
  `CredentialStore`.
- **First save works.** `store` creates the fixed item on the first call and
  replaces it on later calls. On macOS creation passes the pinned keychain via
  `kSecUseKeychain`. A duplicate returns the update path through the same
  explicit keychain. A successful write is confirmed with an attributes-only
  query against that same keychain; an unconfirmed write returns
  `CredentialError::WriteNotConfirmed` instead of a false success.
- Typed, secret-free outcomes: `ReadOutcome::{Found, Missing}`,
  `RemoveOutcome::{Removed, Missing}`, `CredentialStatus::{Present, Missing}`,
  and `CredentialError`.
- An in-memory `ApiKey` with a redacted `Debug`, no `Clone`, no `Serialize`,
  no `Display`, and zeroization on drop. `ReadOutcome`'s `Debug` is redacted
  too.
- macOS `status` is an attributes-only query against the same explicit
  keychain; it does not request or decrypt the secret. Windows reads and
  immediately scrubs/frees the fixed blob without parsing or exposing it.
- A per-instance mutex serializes backend calls.
- On targets without a native Alloto store, construction fails closed with
  `CredentialError::Unavailable`. The crate still compiles so workspace-wide
  checks can cover it. There is no file, environment-variable, argument, or
  in-memory fallback.

The native libraries are the maintained `security-framework` crate (Apple
Security.framework) and `windows-sys` (Credential Manager
`CredWriteW`/`CredReadW`/`CredDeleteW`).

### macOS location and ACL choice

The app is currently unsigned and targets macOS 12.0. The Data Protection
Keychain requires code-signing entitlements, so this backend deliberately uses
the user-domain default **file keychain** instead. `CredentialStore::native()`
resolves it once with `SecKeychain::default_for_domain(User)`; if that fails,
the store is not created. Every query uses that same `SecKeychain` and the
exact Alloto service/account.

The first-save item is created with an access object whose **decryption ACL
has no application list and does not require the passphrase**. This is the same
policy as `security add-generic-password -A`, built from Apple's
`create_access` in `SecurityTool/macOS/access_utils.c`. An unsigned app has no
stable code identity across builds; the default ACL is bound to the creating
binary, so it would ask for permission (or fail closed when prompts are
disabled) after every upgrade. The value is still encrypted by the Keychain
and is readable only in the logged-in user's session. The trade-off is explicit:
any application running as that user can read the item without a prompt. The
alternative — a build-specific ACL — would break the "read again after upgrade"
requirement for an unsigned app. There is no plaintext fallback.

macOS `SecItemAdd` and `SecKeychainAddGenericPassword` fall back to the current
default keychain only when the explicit keychain handle is no longer available.
The post-write presence check turns that into `WriteNotConfirmed` instead of a
silent write to another keychain.

## Deliberately absent

- No file, environment-variable, CLI-argument, or alternate-store fallback. A
  failed save is reported; it never writes plaintext.
- No network request and no server-side key validation.
- No reading or importing an official client's credentials.
- No keychain/store enumeration. Only the fixed service/account or target is
  queried.
- No user/client configuration writes, UI, packaging, or release changes.
- No native credential API call or prompt in the normal local test suite.

## API sketch

```rust
use alloto_credentials::{ApiKey, CredentialStore, ReadOutcome};

let store = CredentialStore::native()?;
let key = ApiKey::parse(user_input)?;
store.store(&key)?; // first save creates, later calls replace

match store.read()? {
    ReadOutcome::Found(key) => {
        // Pass `key.expose()` only to the one request that needs it.
    }
    ReadOutcome::Missing => { /* first run */ }
}

let _ = store.status()?;   // Present / Missing, without returning the key
let _ = store.remove()?;   // Removed / Missing
```

`ApiKey::parse` rejects empty/whitespace-only values, control characters, and
values over 2560 bytes (the Windows generic-credential blob limit). It does
**not** trim or rewrite a valid key.

## Blocking and GPUI integration

All methods are blocking and may wait for an OS unlock prompt. The D1/GPUI
adapter must:

1. Resolve `CredentialStore::native()?` once and keep it as one
   `Arc<CredentialStore>` for the process. Construction can fail closed on
   macOS if the user-domain default file keychain is unavailable.
2. Call it from a background task (`cx.background_executor()` or equivalent),
   never from a GPUI render/update closure, and deliver the typed result back
   to the foreground through a channel.
3. Not create competing long-lived stores. The per-instance mutex serializes
   calls, but it does not make a nested call from a prompt callback, `Drop`
   implementation, or another thread holding the gate safe. Do not re-enter a
   store call while one is in flight.
4. Treat `InteractionRequired` as "ask the user to unlock and retry later".
   `AccessDenied` is a refusal or a cancelled prompt. Never fall back to a
   file, environment variable, or another store.
5. Map the outcomes into the UI `RowState`/`ErrorCode` without adding the key
   or the stored bytes to reports. The UI's `ApiKey` and this crate's `ApiKey`
   are distinct on purpose; expose the secret only at the HTTP call site.

Suggested wiring:

```text
startup status task -> CredentialStatus
user enters key       -> ApiKey::parse -> store -> fetch_models
configure/undo        -> read or remove as configured
```

Do not read the key from CLI arguments, stdin, the environment, or a file in
this backend. The CLI may accept a key from its existing `--key-stdin` flow, but
the credential backend only receives an already-validated `ApiKey`.

## Workspace and checks

The crate is in the root workspace:

```sh
cargo test --locked -p alloto-credentials
cargo clippy --locked -p alloto-credentials --all-targets -- -D warnings
cargo fmt --all --check
```

The normal macOS/Windows desktop CI covers the inert unit tests through
`cargo nextest --workspace`. The dedicated `credentials-native` workflow covers
the native tests and the upgrade proof.

## Native tests (disposable environment only)

The native tests write the fixed Alloto identity. They refuse to run unless
`ALLOTO_NATIVE_CREDENTIAL_TEST=1` is set and either:

- `GITHUB_ACTIONS=true` with `RUNNER_ENVIRONMENT=github-hosted`, or
- `ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1` inside a disposable macOS VM.

The macOS test creates a temporary keychain with a test-only password, makes it
the user default, disables interaction, removes the item at the start, and
restores/deletes the temporary keychain on drop. It checks:

1. missing status/read/remove;
2. first create;
3. replace;
4. reopening the store;
5. a locked keychain returns a typed failure for read and replace, not a
   prompt or a plaintext fallback;
6. the failed replace still reads the previous value after unlock;
7. delete and missing-again.

The Windows test does the same lifecycle on the fixed Credential Manager target
(no locked/denial case; Credential Manager has no equivalent prompt).

The upgrade proof builds the current crate and a read-only fixture pinned from
commit `380a224` (the pre-first-create build):

```sh
ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1 \
bash scripts/tests/credentials-native-upgrade.sh
```

It creates the item with the current build, reads it with the pinned old build,
reads it again with the current build, and removes it. The output lists the
upgrade result separately:

```text
new_build_first_save=STORED MATCH
legacy_380a224_read=MATCH
new_build_reopen_read=MATCH
new_build_status=PRESENT
new_build_remove=REMOVED
result=passed
```

On GitHub-hosted macOS the script builds from source. In a Tart guest without a
Rust toolchain or network, build the three binaries on the matching host
architecture and pass them via `ALLOTO_CREDENTIAL_PROBE_BIN` and
`ALLOTO_CREDENTIAL_LEGACY_BIN`; the script then skips its `cargo build` calls.
No key is printed: the helper reads only synthetic input and compares it.

Do not run these tests on a developer machine, and do not trigger the workflow
from a local worktree.