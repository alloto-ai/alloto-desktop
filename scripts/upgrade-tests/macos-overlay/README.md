# macOS ARM64 manual-overlay / recovery trial

Bounded, disposable-guest evidence for the manual DMG override path. It builds
two versioned packages from tracked `origin/main` ancestors, installs the old
one into an isolated Applications root, launches it with zero arguments, stops
it, replaces the same path with the new DMG, launches the new version, then
repeats with a controlled new-version first-launch failure and a manual restore
of the verified old bundle.

When both packages are approved persistence builds and the manifest carries a
preferences plan, the trial instead runs the ordinary-settings scenario: it
starts from an absent native preferences file, selects a different language and
the remember-key choice through the actual GUI, quits normally, reopens, captures
that old-GUI record as the recovery baseline, overlays the new version at the
same path, verifies the native record and exact UI text, selects the explicit
`English` segment as the second edit, and finally runs an independent recovery
leg seeded byte-for-byte from the old-GUI baseline before any new-version launch
there. The historical missing-state pair in the original matrix is kept as a
separate mode.

The preferences plan names the Settings labels and positions of builds from
before the redesigned window. Update `preferences-plan.json` before running the
persistence mode with a newer build; until then it stops at the first missing
label and proves nothing.

This is **not** a release, updater, or automatic-rollback harness. It does not
install into `/Applications`, use real credentials or client configs, or target
a production update source or gateway. Both sandbox profiles deny direct file
reads and writes at the protected account, system and admin Keychain paths, and
deny `com.apple.securityd`, `com.apple.trustd`, and `com.apple.trustd.agent`
Mach lookups. The rules constrain the launched subprocess, not independent
services in the disposable guest; they do not prove universal Keychain or
filesystem isolation. In persistence mode the product uses the guest account's
actual `~/Library/Application Support/Alloto/desktop/preferences`, resolved
through Darwin's account database (not `HOME`). The harness never prepopulates
the initial file.

## Inputs and version derivation

The pair follows the committed V matrix convention:

| side | commit | tracked version | injected DMG version |
| --- | --- | --- | --- |
| old | `9beb297` (#39 baseline, ancestor of #51) | `0.1.0` | `0.1.0` |
| new | `4bf2daa` (dispatch base, descendant of #51) | `0.1.0` | `0.1.1` |

`build_pair.py` snapshots each commit with `git archive`, injects only version
strings into the temporary copy (`Cargo.toml`, local `Cargo.lock` packages, and
both `Packager.toml` files), and calls the existing guarded
`scripts/release/package-macos.sh` read-only. It records the actual commit,
tracked/injected version, DMG bytes and SHA-256, app executable SHA-256, bundle
versions, architecture, and minimum OS witness. The committed packaging
scripts, matrix, and product source are not edited.

The old commit is the fixed V baseline whose ordinary window has no preference
provider. The new commit is the dispatch base and includes #51's regular
installed zero-argument startup. Both are ancestors of `origin/main`.

For the persistence mode, pass two different merged commits that both contain
the ordinary preference provider and a `--preferences-plan` describing the
approved file path, fields, and exact OCR labels (`preferences-plan.json` in
this directory is the plan for the known `System / English / 中文`,
`Remember API key on this device`, and explicit-English controls). The second
edit is the explicit `English` language segment, not the automatic-update
switch: the ordinary launch cannot persist that switch, and the trial must not
enable the updater. `build_pair.py` copies that plan into `manifest.json` and
records its SHA-256; the guest refuses a plan that names any path other than the
approved account-home path or that enables automatic updates. An unmerged branch
is not a valid final input: the build already refuses commits that are not
ancestors of the exact remote-tracking ref `refs/remotes/origin/main`.

## Build

The disposable Tart guest image observed during this trial has no Rust
toolchain and no DNS/package-registry network. Build on the host in an isolated
work root, then hand only the DMGs and manifest to the guest:

```sh
python3 scripts/upgrade-tests/macos-overlay/build_pair.py \
  --output "$EVIDENCE/build-output" \
  --work "$DISPOSABLE_TMP/overlay-build" \
  --cargo-packager-bin /path/to/cargo-packager-0.11.8/bin/cargo-packager \
  [--create-dmg /path/to/create-dmg] \
  [--old-commit <merged-old> --old-version <x.y.z>] \
  [--new-commit <merged-new> --new-version <x.y.z>] \
  [--preferences-plan scripts/upgrade-tests/macos-overlay/preferences-plan.json] \
  [--retain-archive]
```

`cargo-packager` must be exactly `0.11.8`; the existing packaging guard checks
it. The preflight `--version` probe runs under the same isolated HOME/TMPDIR as
the build, so the `create-dmg` wrapper cache is never written into the real user
home. If `raw.githubusercontent.com` is unreachable, pass `--create-dmg` with
the exact asset pinned by cargo-packager `0.11.8` (upstream commit
`28867ba3563ddef62f55dcf130677103b4296c42`, SHA-256
`d4be62531a0d4d4524d34fe0599b4ebdddd6f664931b4e0832536d1f0fd92b26`). The
script verifies that digest and records it in `manifest.json`; do not silently
replace the asset. The build does not install, mount, launch, sign, upload, or
publish anything. `--retain-archive` additionally copies the new side's actual
`Alloto_<version>_aarch64.app.tar.gz` next to `manifest.json` and records its
name, bytes, SHA-256, and executable digest; without the flag the output and
manifest are unchanged.

## Run inside the disposable Tart guest

Copy the two DMGs and `manifest.json` into a path included in the Tart source
snapshot (for example `target/macos-overlay-input/`), then run through the
`tart-macos-ci` client:

```sh
python3 ~/.agents/skills/tart-macos-ci/scripts/tart_ci.py run \
  --source "$WORKTREE" --no-git-metadata \
  --include target/macos-overlay-input --timeout 1200 \
  --output "$EVIDENCE/tart-trial" -- \
  /opt/homebrew/bin/python3 scripts/upgrade-tests/macos-overlay/guest_trial.py \
    --manifest target/macos-overlay-input/manifest.json
```

The guest script requires `TART_CI=1`, native macOS arm64, `sandbox-exec`, the
account home on the APFS Data volume (resolved with `df -P` and confirmed with
`diskutil`, not the sealed read-only root snapshot), a GUI session, and at least
20 GiB free. `TART_CI=1` alone is not
accepted: before it creates any evidence or work directory, the script proves
the disposable Tart runner clone with positive markers —
`kern.hv_vmm_present=1`, an Apple Virtualization `hw.model` (`VirtualMac*`), the
mounted `/Volumes/My Shared Files` volume, and that volume's runner
`inputs/task.json` job plus the extracted `.tart-ci-source.json` that bind this
run to the transferred source. It writes only below a new
`~/ci-work/alloto-overlay-trial-*` root and copies evidence to
`TART_CI_ARTIFACTS_DIR` before the disposable VM is removed, apart from the
documented guest-account preference writes. In persistence mode it hides the
disposable guest's Dock (`com.apple.dock autohide=true`, then restarts Dock) so
the ordinary window can grow past the visible-frame clamp and show the language
and About rows; that preference is guest UI only and the product never reads it.

## GUI observation and input in the disposable guest

The guest has Accessibility trust for the Tart runner (`AXIsProcessTrusted()`
returns true), but GPUI's application content is not exposed in the AX tree;
only the window, close/minimize buttons, title, and menu bar are. AppleScript
System Events automation is not usable: the first call raises an unattended
Automation TCC prompt for `tart-guest-agent` ("wants access to control System
Events") and waits forever. The trial therefore does not use System Events and
does not grant or edit TCC.

The proven method is:

- window-only screenshots with `screencapture -x -o -l<windowNumber>` (screen
  recording is already permitted in the disposable guest);
- one Accessibility resize below the menu bar before reading Settings, because
  the old ordinary window opens at `1080x733` and clips the language row's
  `Currently using` line and the About version at the bottom;
- Vision OCR through `macos-ocr-text.swift`, with a 3x upscale for the Chinese
  UI and for small labels;
- one bounded high-resolution crop retry (`macos-image-crop.swift`) when an
  exact sidebar/title label is not found, because a full-window pass can read
  `Settings` as `Settinas`; the retry still accepts only the plan's whole label
  under the documented normalization (leading/trailing whitespace trimmed and
  Unicode casefolded; nothing else), and rejects substring, internal-space, or
  glyph substitutes;
- a row is accepted on an exact whole-label full-window match **or** on an exact
  whole-label match in one bounded high-resolution crop. A loose full-window
  candidate is used only to locate that crop and is never accepted as evidence;
- synthetic clicks through `macos-input.swift` (CGEvents posted from the trusted
  helper) at OCR-derived points;
- normal quit through `NSRunningApplication.terminate` (observed exit status 0)
  and a positive window-absent lookup afterwards.

`gui_probe.py` is the isolated method probe. It installs the historical old
app, opens Settings, changes the language to Chinese, OCRs the Chinese page,
and quits normally. `gui-smoke-*` evidence in the report directory shows the
same helpers exercising the historical app; it is a diagnostic, not product
acceptance. The persistent settings scenario uses these helpers only when the
manifest carries the preferences plan.

## What the trial proves

### Historical missing-state pair (no preferences plan)

1. SHA-256 verification of the DMG, mounted executable, and installed executable
   against the manifest, with the recorded bundle short version and native arm64
   slice. Separately, `proc_pidpath` confirms the live PID's installed executable
   path, and the window check confirms ownership by that PID.
2. Zero-argument launch from the installed path only, under isolated
   `HOME`/`CFFIXED_USER_HOME`/XDG/TMPDIR roots and a sandbox with observed
   IPv4/IPv6 loopback denial. A live unsandboxed/sandboxed loopback control
   observed `EPERM` for both families before and after the run; the denial
   evidence is scoped to that control, not to an external network test.
3. The exact PID-owned frontmost window (and a window-only screenshot when the
   guest permits screen capture).
4. Old process stopped and its window gone before the new DMG replaces the same
   installed path.
5. New version runs from that same path with the new bundle version; isolated
   HOME/XDG state remains the missing-state baseline (the historical builds
   have no ordinary preference provider).
6. A controlled exit-23 failure injected into the installed new copy produces
   exit status 23 and a positively proven absent window (helper exit 3: exactly
   `no on-screen layer-0 window owned by pid <pid>`); restoring the verified
   old bundle to the same path yields a working old version with the same
   baseline state.

### Ordinary-settings persistence pair (preferences plan present)

7. The approved native path is absent before the first launch and remains
   absent after the first launch and after reading the ordinary window. Its
   parent is created only by the first real user change, with the actual account
   home from `getpwuid`, on that account's APFS Data volume behind the firmlink
   (not the sealed root snapshot); no test-only flag or environment redirect is
   used.
8. A plain screenshot+OCR+CGEvent flow selects a non-system language and then
   the remember-key choice through the real GUI. The actual
   `~/Library/Application Support/Alloto/desktop/preferences` file is parsed and
   checked (version, language, remember_key, the two switches, model/scope
   fields, mode 0600, owner, directory chain). Each edit must be a real
   persisted transition: the intended field changes to the exact expected value,
   the file digest changes, and only that field changes. Each transition has a
   uniquely labelled before/after window-only screenshot with different bytes.
   Language evidence must match the plan's exact language-specific markers; a
   glyph-range or substring match is not accepted.
9. The old version is quit normally (exit 0), reopened, and still shows the
   exactly selected language; the file is byte-identical. That old-GUI record is
   captured as the recovery baseline before any new DMG is installed. The new
   DMG then replaces the same installed path, runs with the new
   PID/version/About-row version, keeps the same language and file, and a second
   GUI edit selects the explicit `English` segment (chinese -> english). It
   changes only the language field, preserves every other field across another
   normal reopen, and never enables automatic updates.
10. The recovery leg uses its own install root and is seeded byte-for-byte from
    the captured old-GUI baseline before any new version is installed or
    launched there; the seeded digest must equal the baseline digest. Before
    seeding, the harness rechecks the local APFS Data volume and opens every
    parent without following symlinks, even if the preference file is absent.
    An existing file is replaced only if it matches the upgrade leg's record. A
    controlled exit-23 failure of the newly installed copy leaves that native
    file byte-identical; the new version is never successfully launched in this
    leg, and manually restoring the verified old bundle to the recovery install
    path yields a working old version that still reads the same language and
    values.

## Explicit non-claims

- Historical missing-state pair: no persisted ordinary settings, language,
  model choice, or Key retention. The persistence pair is the only mode that
  claims the language and remember-key boolean; it does not enable automatic
  updates or automatic model sync, and it never saves, reads, or validates any
  Key material. Existing passing evidence showed only the Settings surface; it
  does not demonstrate any Key use or Keychain retention.
- No automatic installer rollback; recovery here is a manual restore of the
  verified old bundle. The failed first launch is a controlled stub injection,
  not a product crash. The recovery leg is seeded only from the old version's
  own GUI-created record, before any new version launches in that leg; the seed
  and the final record must both match that baseline digest.
- No updater, signature, notarization, Gatekeeper/quarantine, Windows, or
  macOS x64 coverage.
- The trial observed an AppKit/cfprefsd update associated with the app's bundle ID:
  `~/Library/Preferences/ai.alloto.desktop.plist`
  (`NSAutoFillHeuristicControllerEnabled=false`). It is not a product setting,
  Key, client config, or host file. In the persistence mode the product's
  approved native preferences file and its `Alloto/desktop` directory are also
  expected, and are recorded separately. The harness also hides the disposable
  guest Dock through `com.apple.dock` and restarts Dock for geometry only; that
  is not product state. The guest's `login.keychain-db` metadata can also change
  while the image is idle: a 420-second no-product control changed the same size
  and timestamp, so the trial reports any such change as consistent with
  background guest churn with attribution undetermined, never as a product
  write. The subprocess profiles both allow direct writes to trial scratch and
  `/dev/null`; the historical profile also allows `/private/var/folders`. The
  native profile adds only `Alloto`, `Alloto/desktop`, the preferences file,
  its sibling lock, and the store's narrowly named atomic temporary files.
  Direct Keychain denials cover the account's `Library/Keychains`,
  `/Library/Keychains`, `/System/Library/Keychains`,
  `/private/var/root/Library/Keychains`, `/private/var/Keychains`,
  `/private/var/db/Keychains`, and `/private/var/db/SystemKey`, including the
  corresponding APFS Data paths for writable-volume locations. These rules do
  not sandbox `cfprefsd`, other independent platform services, or the harness's
  own GUI helpers. Observed guest subsystem changes (including AddressBook and
  CloudKit WALs, `keychain-2.db-wal`, and assorted `com.apple.*` preferences)
  are not proof of product access, or proof that no service-mediated access
  occurred. No host user data is supplied to the trial.

## Evidence

The guest writes `evidence.json`, `SUMMARY.md`, `manifest.json`, `logs/`, and
window-only `screenshots/` under `TART_CI_ARTIFACTS_DIR/macos-overlay-trial/`.
Persistence runs also record the parsed native file and directory chain. Each
Settings witness (language, About version, and before/after edits) references
its own window screenshot, upscaled OCR input, and OCR output JSON by path and
SHA-256. Every title-crop retry is retained in `isolation.title_crops` even
when the trial fails. It includes the source screenshot and hash, crop rectangle
and scale, and any crop image or OCR output that was produced, with hashes and
an error on failure. Row-crop witnesses record the same crop fields; the row
still needs an exact full-window match or an exact crop match, and the persisted
field is checked separately. The native inventories before the first launch
(`isolation.native_preferences_before`, including an absent-root witness) and
after the trial (`isolation.native_preferences_final`) walk the complete
`~/Library/Application Support/Alloto` tree without depth pruning or prefix
truncation, enforces that every entry is one of the approved persistence paths
(no symlinks), and fails closed if the tree exceeds its entry bound or contains
anything else. Keep
the build manifest next to it so DMG checksums, commit IDs, and installed
witnesses can be re-checked independently. The separate `gui-probe.py` method
probe writes `gui-probe/probe.json` and its screenshots under the same artifacts
root.

## Hosted ARM64 / x86_64 signed-archive row (manual)

`desktop-hosted-arm64-acceptance.yml` is the disposable GitHub-hosted
`macos-15` (ARM64) and `macos-15-intel` (x86_64) companion for the
signed-archive and independent manual-overlay lanes. Each matrix leg builds the
old pinned commit (`0a8c74b`) plus the pinned packager's actual new
`.app.tar.gz` and the reviewed new DMG (`build_pair.py --retain-archive`)
natively for that runner with the pinned `cargo-packager` `0.11.8`;
`build_pair.py` normalizes the runner, Mach-O slice and artifact suffix
(`arm64`/`aarch64`, `x86_64`/`x64`) and refuses a bundle whose single native
slice does not match. `archive_input.py` turns that manifest into the
archive-trial input facts with `archive_input.py --run-id
"$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT"`, and the workflow runs
`scripts/release/upgrade/macos_hosted_archive_trial.py`. Its success (apply) and
failure (exact exit-23 then old restore) lanes stay separate, and its
manual-overlay lane installs the reviewed new DMG at the same path.

The same job also runs the no-click retention witness: each lane's bootstrap
phase requires the account's `Library/Application Support/Alloto` tree to be
absent and seeds the pinned Chinese v1 preferences there (0700 product
directories, 0600 record). An occupied `Alloto` tree, even an empty or
byte-identical one, is inspected only and never adopted or cleaned. Seeding
journals each entry from its exclusive create; a partial seed removes only the
exact dev/inode it created; the final seed path is created exclusively, never
replaced. Before launching, bootstrap writes `retention-seed-checkpoint.json`
to its lane workspace. Apply/fail reuse the seed without rewriting it, and the
orchestrator recovers it on failure, only from that checkpoint when it binds
the workspace, account UID and home, root/desktop/file dev+inode, and exact
digest. A missing or invalid checkpoint authorizes no orchestrator cleanup.
Inherited `HOME` and the passwd home must be identical literal canonical paths,
so the launch, sandbox and home guard use the same account. The installed PID's
window is captured and read with the system Vision OCR helper, then the exact file
SHA-256 and dev/inode are checked again after the process stops. The record is
removed only at the end of that lane, and only when its ownership matches. A
missing screenshot or OCR result is reported as not proven; an English window is
a contradiction and fails. No click, key input, Accessibility prompt, TCC
change, or Settings automation is used.

A third, independent manual-overlay lane installs the reviewed new DMG over the
bootstrap's bundle at the same path. It re-verifies the new DMG size, SHA-256,
executable, and architecture, then repeats the old/new seeded window and exact
file witness. It is labelled `manual-overlay`/`independent` with
`archive_staging: false`, `developer_id: false`, and `signed_evidence: false`:
it consumes no Rust archive staging receipt and claims neither signed-archive
evidence nor Developer ID signing. The summary separates seeded-language OCR
from the unproven Settings UI, and claims no Settings edit or Key retention and
no live or production update. It also states that staging is the
#90 signed-loopback path with in-process transient test signing only, so it is
not a production key and not the Key test endpoint or a Key loopback.

`prebuilt_tools.py` is the inert build-side handoff for a future
`desktop-macos-signing` job. It prints the exact `cargo ... --no-run` selection
command, the three `swiftc` file/argument recipes (`macos-window-id.swift`,
`macos-window-foreground.swift`, `macos-ocr-text.swift`), and validates four
already-built executables into one private `alloto-macos-prebuilt-tools/v2`
document beside them. The manifest records only fixed relative file names
(`alloto-updater-lib-tests`, `window-id`, `window-foreground`, `ocr-text`), the
original build commit, and each helper's size, SHA-256 and mode. The sign job
must download the whole tools directory and pass the manifest from inside it;
relocation never regenerates trust from the downloaded bytes. Missing,
non-executable, symlinked, extra, script, fat/universal, wrong thin-Mach-O-arch,
cross-commit, or digest-mismatched tool entries are refused before any lane
writes. This path has no production key, signature, notarization, Gatekeeper,
install, upload, or release action of its own.

The workflow is dispatched from `main` with only `reviewed_sha`; it has no
`lane` choice and no Settings job. The former hosted Settings clicking row
(`hosted_settings.py` with `macos-hosted-input.swift`) is retired from
production acceptance: those files remain in the tree as unrun historical
tooling with local inert unit tests only, and no workflow runs them.
