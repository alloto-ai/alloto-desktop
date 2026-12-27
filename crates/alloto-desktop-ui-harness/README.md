# Alloto Desktop D2 UI trial

This directory is a development-only harness for the app window. It is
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
network, writes a client configuration, or launches a client.

## Preview (development only)

```sh
cargo run -p alloto-desktop --example ui_preview -- --screen clients --lang zh
cargo run -p alloto-desktop --example ui_preview -- --screen settings \
  --scenario partial-failure
```

Screens: `key`, `clients`, `steps`, `settings`.
Scenarios: `full`, `empty`, `offline`, `invalid-key`, `no-models`,
`partial-failure`, `request-failed`, `action-request-failed`.
Languages: `system`, `en`, `zh`.

Only the `--scenario` preview shows the `演示数据` / `Demo data` badge. The
ordinary `alloto-desktop` launch never uses this fixture: it shows the read-only
install inventory and the ordinary Key lifecycle; configuration writes and undo
follow the platform/build gate, while automatic sync and update checks remain
disabled.

## Pictures of every screen

```sh
cargo run --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml \
  --features screens --example screens -- /tmp/alloto-screens
```

This renders every screen in English and Simplified Chinese, both appearances
and two window sizes to PNG files without opening a window. Add
`--all-languages` after the output directory to cover every locale in
`i18n/locales.json`. An optional substring filters the filenames. For example,
`/tmp/alloto-screens settings-fr --all-languages` filters to French settings.

## Real macOS window

```sh
cargo run --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml \
  --features native-window --example native_window
```

This opens the real window for about two seconds and posts native key events to
itself: typing, Command-V, Command-comma, and Command-Q. The key store is
synthetic. The headless tests replace the platform, so they cannot notice a
missing menu bar or a clipboard shape that only real macOS produces.

## Headless tests

```sh
cargo test --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml
```

These use GPUI's real test application platform and draw every screen in both
languages. They assert the key fetch happens once, the validated catalog is
reused for `configure`, each result is shown in its own row, the empty machine
still names all twenty-six clients, language switching rerenders, and the fixed
offline scenario explains `--scenario full` instead of asking for a real
request.

They also check that the ordinary launch shows only what can work; that
scrolling to the end shows the last control of every page, down to the smallest
window; that nothing overflows sideways; that Shift+Tab reveals the newly
focused control; that a press on a control never moves the window; that pages
move into place unless reduced motion is on; and that all five manual-setup
switch tabs fit the smallest window and switch in place.

GitHub Actions runs this harness in the required `macos-15-intel` desktop job
(`macos_suites` in `.github/workflows/desktop-probe.yml`) on merge-queue
candidates.

The harness generates its own `Cargo.lock` and `target/`; both are ignored.

## Production integration plan (after D1)

1. Add `pub mod ui;` to `crates/alloto-desktop/src/lib.rs` and point the
   example/tests at `alloto_desktop::ui` instead of a `#[path]` include.
2. Implement a `CoreApi` adapter over the frozen D1 `alloto_core::setup`
   surface. The mock's four calls mirror it:
   `status() -> Report`, `fetch_models(&ApiKey) -> Result<KeyValidation, Issue>`,
   `configure(&ApiKey, &Catalog, &[Target]) -> Report`,
   `undo(Selection) -> Report`. Every core also states `capabilities()`; the
   ordinary launch answers `Capabilities::UNWIRED`, so nothing on screen claims
   a key check, a write, an undo, a sync time, or an update that did not happen.

   Adapter requirements spelled out for the D1 handoff:

   - `Report` must expose one row per client **and scope**; the UI treats
     `Target { client, scope }` as the row identity. `Report::stats()` dedupes
     that identity and is the only count the subtitle and snapshot use.
   - Map D1's per-row `can_undo` into `TargetOutcome::can_undo`; do not infer
     it from the rendered status.
   - Put a report-level failure in `Report::issue` once. Do not duplicate it
     into every scope row, and do not add rows for a request that failed whole.
   - `Catalog` is opaque data bound to the validated `ApiKey`. Revalidate when
     the key changes and never pair a catalog with a different key.
   - Manual copy requires the exact API base URL and online proof from the
     same validation request. Do not source either from a separate status call.
   - `undo --all` (`Selection::all_recorded_changes`) means every change in
     D1's ownership records, not only the rows currently rendered.
   - Set `capabilities()` to the actions the real services can actually do in
     the same change that wires them.

3. Replace the in-memory demo token with the D1 credential module and add the
   production key input. macOS Keychain and Windows Credential Manager; do not
   add a second key store in UI code. The preview deliberately has no editable
   key field, never reads the OS clipboard, and does not offer copied values.
   The ordinary launch disables Continue with an explanation until this lands.
4. Add `gpui = { workspace = true, features = ["test-support"] }` as a
   dev-dependency when the shared Cargo files are free, then move the headless
   tests into the main workspace (the `macos-15-intel` CI job already runs them).
5. Remove the module-level `dead_code` allowance once every screen is reachable
   from the production app.
6. Add the visual baseline/screenshot checks in the host CI workflow (D0 owns
   the probe workflow; do not edit it from this slice).

## Fidelity and limitations

- The public artifact link was not retrievable for this account (it resolved to
  "page not found"), so this is an implementation of the written flow, not a
  pixel-matched copy. Screenshot fidelity is unverified.
- The preview has no editable key field and never reads the OS clipboard. It
  uses the fixed `alloto-demo-token-invalid` value, but the manual
  steps screen disables copying and shows the demo-only explanation instead of
  a base URL or token. A core must return request-scoped endpoint evidence in
  `KeyValidation` before any value is copyable. Production key input is a
  deliberate integration TODO, not a preview feature. Preview copy and error
  strings speak in terms of the demo token and should be revised with the real
  credential UX.
- The empty-machine disclosure uses the normal list path, so expanding it shows
  all twenty-six uninstalled clients.
- System language detection reads `LC_ALL`, `LC_MESSAGES`, and `LANG`. A
  production build should pass the platform UI locale into
  `UiSession::new(core, system_language)` instead of relying on shell locale.
- WSL distributions are fake data in every preview scenario so the UI can be
  tested off Windows. The headless suite also drives a synthetic WSL-aware core:
  a running/current row and a stopped/last-known row keep the minimum-window
  layout, Replace/Undo route only the named client + distribution target, the
  refreshed status is reused, and WSL-only actions do not sync native Codex
  chats. Real detection and scopes belong to the core and the separate
  Windows `windows-2025` acceptance lane.
- Restart, Cherry Studio setup and undo, update checks, and backup restore are
  UI-only state changes in this slice. The client list says what to do next but
  does not launch an app. They do not affect the host.
