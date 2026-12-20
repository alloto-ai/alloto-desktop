# macOS ARM64 manual-overlay / recovery trial

Bounded, disposable-guest evidence for the manual DMG override path. It builds
two versioned packages from tracked `origin/main` ancestors, installs the old
one into an isolated Applications root, launches it with zero arguments, stops
it, replaces the same path with the new DMG, launches the new version, then
repeats with a controlled new-version first-launch failure and a manual restore
of the verified old bundle.

This is **not** a release, updater, or automatic-rollback harness. It never
touches `/Applications`, a real client config, a real credential, or a real
keychain item, and it never contacts a production update source or gateway.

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

## Build

The disposable Tart guest image observed during this trial has no Rust
toolchain and no DNS/package-registry network. Build on the host in an isolated
work root, then hand only the DMGs and manifest to the guest:

```sh
python3 scripts/upgrade-tests/macos-overlay/build_pair.py \
  --output "$EVIDENCE/build-output" \
  --work "$DISPOSABLE_TMP/overlay-build" \
  --cargo-packager-bin /path/to/cargo-packager-0.11.8/bin/cargo-packager \
  [--create-dmg /path/to/create-dmg]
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
publish anything.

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

The guest script requires `TART_CI=1`, native macOS arm64, `sandbox-exec`, an
APFS root, a GUI session, and at least 20 GiB free. `TART_CI=1` alone is not
accepted: before it creates any evidence or work directory, the script proves
the disposable Tart runner clone with positive markers —
`kern.hv_vmm_present=1`, an Apple Virtualization `hw.model` (`VirtualMac*`), the
mounted `/Volumes/My Shared Files` volume, and that volume's runner
`inputs/task.json` job plus the extracted `.tart-ci-source.json` that bind this
run to the transferred source. It writes only below a new
`~/ci-work/alloto-overlay-trial-*` root and copies evidence to
`TART_CI_ARTIFACTS_DIR` before the disposable VM is removed.

## What the trial proves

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

## Explicit non-claims

- No persisted ordinary settings, language, model choice, or Key retention.
  Those need P/K/J before they can be accepted.
- No automatic installer rollback; recovery here is a manual restore of the
  verified old bundle.
- The failed first launch is a controlled stub injection, not a product crash.
- No updater, signature, notarization, Gatekeeper/quarantine, Windows, or
  macOS x64 coverage.
- The only real-home write attributable to the app in the disposable guest
  console account is AppKit/cfprefsd's
  `~/Library/Preferences/ai.alloto.desktop.plist`
  (`NSAutoFillHeuristicControllerEnabled=false`). It is not a product setting,
  Key, client config, or host file. Other guest subsystem writes existed during
  the run (for example AddressBook and CloudKit WALs, `keychain-2.db-wal`,
  SharedFileList, and assorted `com.apple.*` preferences); none is attributed to
  the product, and no Alloto-named real-home entry other than that plist
  appeared. The host and the user's own data are never touched; the guest
  system writes above are confined to the disposable guest account.

## Evidence

The guest writes `evidence.json`, `SUMMARY.md`, `manifest.json`, `logs/`, and
window-only `screenshots/` under `TART_CI_ARTIFACTS_DIR/macos-overlay-trial/`.
Keep the build manifest next to it so DMG checksums, commit IDs, and installed
witnesses can be re-checked independently.
