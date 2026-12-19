# Alloto Desktop D2 UI trial

This directory is a development-only harness for the five D2 screens. It is
outside the main Cargo workspace on purpose: GPUI's `test-support` feature is
not enabled by the production package yet, and the slice must not touch shared
`Cargo.toml` / `Cargo.lock` ownership while D1 and D3 are in flight.

## What is here

- `crates/alloto-desktop/src/ui/` — reusable GPUI view and pure state machine.
- `crates/alloto-desktop/examples/ui_preview.rs` — a real-window preview with
  fake data. It is not the production entry point.
- `crates/alloto-desktop/tests/ui_logic.rs` — pure state/copy tests that run in
  the normal workspace test job.
- This harness — GPUI headless tests using `TestAppContext`, enabled through
  GPUI's `test-support` feature.

Nothing in the slice persists an API key, opens the OS keychain, talks to the
network, writes a client configuration, launches a client, or captures a
screenshot.

## Preview (development only)

```sh
cargo run -p alloto-desktop --example ui_preview -- --screen clients --lang zh
cargo run -p alloto-desktop --example ui_preview -- --screen results \
  --scenario partial-failure
```

Screens: `key`, `clients`, `results`, `steps`, `settings`.
Scenarios: `full`, `empty`, `offline`, `invalid-key`, `no-models`,
`partial-failure`.
Languages: `system`, `en`, `zh`.

The preview is marked **UI trial · fake data** in the window and footer. Do not
treat it as the finished desktop app.

## Headless tests

```sh
cargo test --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml
```

These use GPUI's real test application platform and draw every screen in both
languages. They assert the key fetch happens once, the validated catalog is
reused for `configure`, warnings appear in the list and results, language
switching rerenders, and the network start state has Chinese guidance.

The harness generates its own `Cargo.lock` and `target/`; both are ignored.

## Production integration plan (after D1)

1. Add `pub mod ui;` to `crates/alloto-desktop/src/lib.rs` and point the
   example/tests at `alloto_desktop::ui` instead of a `#[path]` include.
2. Implement a `CoreApi` adapter over the frozen D1 `alloto_core::setup`
   surface. The mock's four calls mirror it:
   `status() -> Report`, `fetch_models(&ApiKey) -> Result<Catalog, Issue>`,
   `configure(&ApiKey, &Catalog, &[Target]) -> Report`,
   `undo(Selection) -> Report`.
3. Replace the in-memory key with the D1 credential module:
   macOS Keychain and Windows Credential Manager. Do not add a second key store
   in UI code. The UI already keeps the raw key only for the manual-step copy
   button and never logs it.
4. Add `gpui = { workspace = true, features = ["test-support"] }` as a
   dev-dependency when the shared Cargo files are free, then move the headless
   tests into the main workspace and let CI run them.
5. Wire `main.rs` to the real view and remove the module-level `dead_code`
   allowance once every screen is reachable from the production app.
6. Add the visual baseline/screenshot checks in the host CI workflow (D0 owns
   the probe workflow; do not edit it from this slice).

## Fidelity and limitations

- The public artifact link was not retrievable for this account (it resolved to
  "page not found"), so this is an implementation of the written flow, not a
  pixel-matched copy. Screenshot fidelity is unverified.
- The key field is a lightweight GPUI key handler, not a full text editor:
  typing, backspace, Enter, and paste (`Cmd/Ctrl+V`) work; selection, IME,
  undo, and caret movement are not implemented. Production should use a proper
  text input.
- System language detection reads `LC_ALL`, `LC_MESSAGES`, and `LANG`. A
  production build should pass the platform UI locale into
  `UiSession::new(core, system_language)` instead of relying on shell locale.
- WSL distributions are fake data in every preview scenario so the UI can be
  tested off Windows. Real detection and scopes belong to D1.
- Restart, Cherry Studio confirmation, update checks, and backup restore are
  UI-only state changes in this slice. They do not affect the host.
