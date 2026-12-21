# `alloto_credentials`

Native storage for **one** value: the Alloto API key. The crate owns only the
macOS Keychain access; persistent Windows storage is disabled by default
because a Credential Manager generic credential is per-user, not app-isolated.
It does not own the GPUI app, client configuration, packaging, or network
validation.

## What is implemented

- One fixed, Alloto-only identity:
  - macOS: the pinned user-domain default file **Keychain** (generic
    password), service `ai.alloto.desktop`, account `api-key`; local only,
    non-synchronized, no Data Protection entitlement assumption;
  - Windows: the fixed Credential Manager generic target
    `ai.alloto.desktop/api-key` remains defined for a future app-bound
    implementation, but persistent storage is disabled by default.
- `CredentialStore::native()` pins the macOS file keychain once and records its
  path. All queries use that exact `SecKeychain`, never the default search
  list. Resolution failure fails closed.
- A small synchronous API: `read`, `read_noninteractive`, `store`, `remove`,
  and `status` on `CredentialStore`.
- Two read paths. `read_noninteractive` is for automatic load at startup or
  another background path: it temporarily disables Keychain user interaction,
  returns a typed denial when the item is locked or this build is not
  authorized, and leaves the stored item unchanged. `read` may show the system
  authorization prompt and must follow an explicit user action such as "Load"
  or "Authorize". Neither path writes or falls back.
- **macOS first save works.** `store` creates the fixed item on the first call
  and replaces it on later calls. Creation passes the explicit pinned
  keychain reference and uses the **default Keychain access object**, which
  trusts the current application. There is no "allow any application" ACL.
- Typed, secret-free outcomes: `ReadOutcome::{Found, Missing}`,
  `RemoveOutcome::{Removed, Missing}`, `CredentialStatus::{Present, Missing}`,
  and `CredentialError`.
- An in-memory `ApiKey` with a redacted `Debug`, no `Clone`, no `Serialize`,
  no `Display`, and zeroization on drop. `ReadOutcome`'s `Debug` is redacted
  too.
- macOS `status` is an attributes-only query against the same explicit
  keychain; it does not request or decrypt the secret.
- One process-wide mutex serializes backend calls across every store instance,
  because the macOS interaction policy is process-global. It is held until the
  query has restored the previous policy.
- On Windows and on targets without a native Alloto store, construction fails
  closed with `CredentialError::Unavailable`. The crate still compiles so
  workspace-wide checks can cover it. There is no file, environment-variable,
  argument, or in-memory fallback.

## macOS location, ACL, and fallback handling

The app is currently unsigned and targets macOS 12.0. The Data Protection
Keychain requires code-signing entitlements, so this backend deliberately uses
the user-domain default **file keychain** instead. `CredentialStore::native()`
resolves it once with `SecKeychain::default_for_domain(User)` and records its
path. Every query uses that same `SecKeychain` and the exact Alloto
service/account.

The item is created with the default Keychain access object. The current build
can read and replace it, but a different build is denied or needs
reauthorization. This is intentional:

- the crate does **not** create an ACL that allows any application;
- it does **not** claim that a replaced or upgraded app can silently read the
  old item;
- after an update the user may need to authorize the item again or re-enter the
  key;
- a failed replace never triggers deletion of the previous item.

Before a save, the current user default must match the pinned keychain and
its file must still exist. The legacy Security framework caches the
user-domain default for a short interval (currently 30 seconds), so a change
made by another process may not be visible until then; while the cached view
still names the pinned keychain the save stays on that keychain and never
switches to the new default. On first save the legacy create call receives
only a non-secret placeholder. The key is written only to the exact returned
item, after its owning keychain and path are verified against the pin. A
duplicate
after a missing lookup is ambiguous and does not trigger a replace. An
unconfirmed save can leave a placeholder that is not a valid API key; the
backend never deletes an item to roll back a save, searches another keychain,
or writes the API key there. There is no plaintext fallback.

## Windows: disabled by default

A Windows Credential Manager generic credential is scoped to the logged-in
user, not to an application. Until Alloto has a packaged/signed app identity
with app-bound protection, `CredentialStore::native()` returns
`CredentialError::Unavailable` on Windows and does not read, write, or delete a
credential. The fixed-target backend code is kept for a future explicit opt-in
once an app identity exists; it is not reachable by default. Windows
persistence therefore remains **unpassed**; the app stays session-only, which
is a deliberate limitation rather than a fallback.

Blockers that must be closed before enabling persistent Windows storage:

- No packaged or signed Alloto application identity. The current installer
  target starts an unsigned executable, so there is no package identity,
  publisher identity, or stable app-bound principal to key protection to.
- A generic credential (`CRED_TYPE_GENERIC`) is per-user and readable by any
  process running as that user. It has no per-application ACL, so another app
  under the same account could read the API key.
- DPAPI `CryptProtectData` and environment variables are also scoped to the
  user, not to the Alloto app, and an environment variable or file would be a
  plaintext-equivalent fallback. Neither is acceptable.
- Windows Hello / certificate-backed protection still needs a verified Alloto
  identity and an end-to-end close/reopen, sign-out/sign-in, package-update,
  and cross-app-denial test on a hosted Windows guest.

Do not enable the fixed-target backend, relax its ACL, or add a file/env
fallback until those capabilities exist and have synthetic evidence.

## Deliberately absent

- No "allow any application" Keychain ACL.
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

let store = CredentialStore::native()?; // Windows: Unavailable by default
let key = ApiKey::parse(user_input)?;
store.store(&key)?; // macOS first save creates; later calls replace

// Startup / background: never prompts; a locked or unauthorized item is a
// typed error and the stored item is left untouched.
match store.read_noninteractive()? {
    ReadOutcome::Found(key) => {
        // Pass `key.expose()` only to the one request that needs it.
    }
    ReadOutcome::Missing => { /* first run, or no stored item */ }
}

// Explicit "Load"/"Authorize" action only: this may show the system prompt.
let _ = store.read()?;

let _ = store.status()?;   // Present / Missing, without returning the key
let _ = store.remove()?;   // Removed / Missing
```

`ApiKey::parse` rejects empty/whitespace-only values, control characters, and
values over 2560 bytes. It does **not** trim or rewrite a valid key.

## Blocking and GPUI integration

All methods are blocking. `read` and `store` may wait for an OS authorization
or unlock prompt; `read_noninteractive` and `status` never request interaction.
The desktop adapter must:

1. Resolve `CredentialStore::native()?` once and keep it as one
   `Arc<CredentialStore>` for the process. Construction can fail closed on
   macOS if the keychain is unavailable, and on Windows it always fails closed
   until an app identity exists.
2. Call it from a background task (`cx.background_executor()` or equivalent),
   never from a GPUI render/update closure, and deliver the typed result back
   to the foreground through a channel.
3. Use `read_noninteractive` for startup/automatic load. Use `read` or `store`
   only after the user explicitly chose Load, Authorize, Save, or Replace. A
   typed `InteractionRequired`/`AccessDenied` from the background read means
   the UI should offer that explicit action, not start a prompt on its own.
4. Keep one long-lived store, but note that the mutex is process-wide: a second
   store in the same process waits on the same gate instead of running
   concurrently. The gate is held until the macOS interaction policy is
   restored, so a background `read_noninteractive` cannot make an interactive
   read or save on another store fail closed. The gate does not make a nested
   call from a prompt callback, `Drop` implementation, or another thread holding
   the gate safe. Do not re-enter a store call while one is in flight.
5. Treat `InteractionRequired` as "ask the user to unlock and retry later".
   A background read cannot distinguish a locked keychain from an item that
   this build is not yet authorized to decrypt, so after an app update also
   offer the explicit Authorize or re-enter actions. Treat `AccessDenied` as a
   refusal or cancelled prompt; it can mean the user must reauthorize the item
   or re-enter the key. On Windows,
   `Unavailable` from `native()` means persistent storage is intentionally
   disabled. Never fall back to a file, environment variable, or another store.
6. Map outcomes into the UI without adding the key or the stored bytes to
   reports. The UI's `ApiKey` and this crate's `ApiKey` are distinct on purpose;
   expose the secret only at the HTTP call site.

## Workspace checks

The crate is in the root workspace:

```sh
cargo test --locked -p alloto-credentials
cargo clippy --locked -p alloto-credentials --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

The normal macOS/Windows desktop CI covers the inert unit tests through
`cargo nextest --workspace`. The dedicated `credentials-native` workflow covers
the native tests and the app-bound cross-build denial check.

## Native tests (disposable environment only)

The native tests write the fixed Alloto identity only in a disposable
environment. They refuse to run unless `ALLOTO_NATIVE_CREDENTIAL_TEST=1` is set
and either:

- `GITHUB_ACTIONS=true` with `RUNNER_ENVIRONMENT=github-hosted`, or
- `ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1` inside a disposable macOS VM.

The macOS test creates a temporary keychain with a test-only password, makes it
the user default, disables interaction, removes the item at the start, and
restores/deletes the temporary keychain on drop. It checks:

1. missing status/read/remove;
2. a changed default is not used for saving or deleting an existing item;
3. first create with the default app-bound access object;
4. replace;
5. reopening the store in the same build;
6. a noninteractive (startup/background) read of an authorized item succeeds,
   restores the previous interaction policy, and does not re-enable interaction
   that the caller had already disabled;
7. a locked keychain returns a typed failure for read, noninteractive read, and
   replace, not a prompt or a plaintext fallback;
8. the failed replace still reads the previous value after unlock;
9. delete and missing-again.

The cross-build check builds the current crate and a read-only fixture pinned
from commit `380a224`:

```sh
ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1 \
bash scripts/tests/credentials-native-cross-build.sh
```

It creates the item with the current build, expects the pinned old build to be
**denied**, reads the item again with the current build, and removes it:

```text
new_build_first_save=STORED MATCH
other_build_read=DENIED
new_build_reopen_read=MATCH
new_build_status=PRESENT
new_build_remove=REMOVED
cross_build_reauthorization_required=true
result=passed
```

If the pinned build can read the item, the test fails: that would mean the
item is not app-bound. The test does not claim a seamless upgrade.

The forward check covers the other direction. It builds a writer pinned from
`62b4cb2` and the current crate:

```sh
ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1 \
bash crates/alloto-credentials/tests/cross-build/forward-noninteractive.sh
```

The pinned old build creates the item. The current build's startup/background
path (`read_noninteractive`) must then fail closed without a prompt, and the old
item must still be present and readable by the old build:

```text
old_build_create=STORED MATCH
new_build_noninteractive_read=DENIED
old_item_preserved=true
old_build_read_after_denial=MATCH
forward_noninteractive_reauthorization_required=true
result=passed
```

Presence is checked with an attributes-only `security find-generic-password`
query without `-w`, so the old secret is never requested or printed. This is
evidence for a separately built pinned writer, not for an actual prior installed
release; the exact installed-build upgrade remains a manual/disposable-guest
step. The helper scripts get executable paths from
`cargo build --message-format=json` instead of guessing a target directory, so
they work when hosted CI sets `CARGO_TARGET_DIR`. Each pinned fixture is built
with its own `CARGO_TARGET_DIR` under its directory.

## Explicit reauthorization trial (disposable guest)

The cross-build checks stop at denial. The trial helper
`scripts/tests/credentials_native_reauth.py` exercises the real prompt and the
full lifecycle in one throwaway keychain:

```sh
ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1 \
ALLOTO_CREDENTIAL_PROBE_BIN=/path/keychain_probe \
ALLOTO_CREDENTIAL_PINNED_READER_BIN=pinned-380a224-reader \
python3 scripts/tests/credentials_native_reauth.py --evidence-dir /path/evidence
```

It writes with the current build, reopens it, expects the pinned old reader to
be denied without a prompt, then lets the old reader ask for real
reauthorization. The old fixture accepts `ALLOTO_ALLOW_INTERACTION=1` only for
this trial; the cross-build checks keep prompts disabled. Synthetic keystrokes
are posted first, but the password field is inside macOS secure input, so the
trial records whether they were dropped and then sets the same field and presses
the real `Allow` button through Accessibility. That is an explicit authorization
of the SecurityAgent prompt, not an ACL edit or an "allow any application"
shortcut. The trial then checks the old and current readers, removes the item,
and requires the old reader, the current status, and an attributes-only query to
report absence. Evidence is `trial.json` plus a window-only screenshot of the
prompt; the synthetic key and keychain password are never written there.

The prompt is observed only through its own `SecurityAgent` window. A full-screen
capture would request Screen Recording and is deliberately not used. This is a
disposable-guest trial, not a hosted-CI step. It does not prove the ordinary
window's GUI save path: on the current main branch, Save is gated on an explicit
Test request, and that Test uses the production model endpoint. No external or
production endpoint is allowed in this trial, so the ordinary-window save/test
capability is reported separately and remains blocked until an approved isolated
endpoint is available.

`scripts/tests/credentials_ordinary_window_probe.py` observes that ordinary
window separately. It launches the actual `alloto-desktop` binary with no
arguments, captures only its window, and records the OCR text. On main it opens
the Key screen with `Save key`, `Test key`, and `Load saved key`; with no draft,
Save and Test are disabled and no key is stored. The probe never clicks Test or
Save and never types a key. A native probe pass therefore does not stand in for
a main-app save/reopen trial; the latter still needs the approved endpoint and a
keychain item created by the actual app build.

The Windows test checks that `CredentialStore::native()` returns
`CredentialError::Unavailable` and does not touch Credential Manager.

Do not run these tests on a developer machine. For a disposable Tart guest
without a Rust toolchain or network, build the test binary and the three helper
binaries on the matching host architecture and pass the helpers via
`ALLOTO_CREDENTIAL_PROBE_BIN`, `ALLOTO_CREDENTIAL_PINNED_READER_BIN`, and
`ALLOTO_CREDENTIAL_PINNED_WRITER_BIN`; the scripts then skip their builds. No
key is printed: the helpers read only synthetic input and compare it.
