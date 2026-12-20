# Client verification (slice 2: manual matrix and intake)

This directory holds the manual, hosted-only observation harness for the
thirteen clients in `crates/alloto-core/src/clients.rs`. It is deliberately
outside the required CI gate:

- `.github/workflows/client-verification.yml` runs only on `workflow_dispatch`;
- it is not called by `ci.yml`, does not use `ci-gate`, and cannot block a pull
  request or the MergeSpan queue;
- it requests only `contents: read`, uses only GitHub-hosted runners, and reads
  no secret.

## What this slice observes

Collection is still **metadata/fixture only** (no isolation proof exists for
executing or installing a client). It does not execute any client binary,
including `--version`; it does not install any package or desktop app; it does
not launch a GUI; it does not open a config, auth file, keychain item, or
credential.

1. PATH command presence (boolean), by fixed command name.
2. Fixed canonical macOS `.app` presence, Windows app-glob presence, and
   VS Code-family extension-directory presence.
3. Windows uninstall-registry presence only: checked/match/count and fixed
   scope names (`HKLM`, `HKLM_WOW6432`, `HKCU`). Display names and raw keys are
   not reported.
4. `lstat` metadata for canonical config candidates: declared template,
   existence, file/directory kind, and file size. The expanded path is never
   returned or logged.
5. Repository-owned synthetic format samples (JSON, JSONC, TOML, optional
   YAML). Real client files are not parsed.
6. On Windows, one fixed `wsl.exe --list --quiet` may run. It counts usable
   list entries only. Failure or blank output (including whitespace/NULs) yields
   `unknown` with no count, not zero. `provisioned` is always `unknown`; no
   distribution names are reported, and WSL2 is never verified.
7. Exactly two known output files: `report.md` and `observations.json`.
8. A per-client, per-system, per-scope **manual checklist** with six items:
   `version`, `config_path`, `config_read`, `restart`,
   `session_visibility_after_switch_back`, and `gateway_request`. Windows CLI
   clients also get a `wsl` scope row. Every item is `pending_manual` with a
   fixed reason unless a human observation pack supplies evidence (below).
   `gateway_request` always stays pending here: a real `/v1/models` call or chat
   needs a valid key and is owned by D4/D7b.

Official install, client execution, version, runtime gateway, account-switch,
signed-thinking, keychain, and WSL2 checks remain **deferred** in the report.

## Manual observation pack (optional)

A human who has a real install can record results in a JSON pack committed to
the repository (for example under
`scripts/client-verification/observations/`), then pass its repo-relative path
to the manual dispatch. The verifier validates the pack before use and still
executes nothing itself.

```json
{
  "schema_version": 1,
  "observations": [
    {
      "client_id": "claude-code",
      "platform": "macos",
      "scope": "native",
      "checked_by": "manual",
      "evidence": ["claude-code-about-dialog.txt"],
      "version": "1.2.3",
      "version_source": "about_dialog",
      "path_declared": "~/.claude/settings.json",
      "path_matches_declared": true,
      "config_read": true,
      "restart_needed": false,
      "restart_mode": "none",
      "session_visible_after_switch_back": true
    }
  ]
}
```

Rules enforced by `verify.py` (each violation exits `2` with a fixed code):

- `schema_version` must be `1`; unknown top-level or per-entry keys are refused;
- `client_id` must exist; `platform` is `macos` or `windows`; `scope` is
  `native` or `wsl`; `wsl` is accepted only for a Windows CLI client;
- `checked_by` must be `manual`;
- every field is optional, but at least one evidence name is required as soon as
  any of `version`, `path_declared`, `config_read`, `restart_needed`, or
  `session_visible_after_switch_back` is present;
- evidence names are relative, bounded (`A-Za-z0-9._-/`, max 128 chars), and
  may not contain `..`, backslashes, or a leading slash;
- `version` is a bounded version-like token (no spaces, slashes, or newlines)
  and must be paired with `version_source` in
  `about_dialog|cli_output|package_manager`;
- `path_declared` must be one of that client's canonical candidates for the
  platform, and must be paired with a boolean `path_matches_declared`; the real
  absolute path is intentionally not stored here — it belongs to the outer
  report, outside this workflow;
- `restart_needed` must agree with `restart_mode`
  (`none|reload|quit_reopen|reopen`);
- entries for the other platform are ignored and counted, so one pack can be
  reused on both dispatches;
- outside fixture mode, the pack path must resolve inside the repository.

Without a pack, every manual item is pending. With a pack, only the supplied
items become `observed`; the aggregate is `partially_observed` and never
`observed` while `gateway_request` is pending. The report lists each pending
reason per client, system, and scope.

## Output and sanitization

The report and JSON use fixed status enums and canonical templates only. They
never include:

- raw expanded paths, HOME, user names, hostnames, or environment values;
- CLI/OS stdout or stderr, WSL distribution names, registry display names, or
  raw error text;
- config contents, credentials, or keychain data.

A manual pack contributes only a bounded version token, a manifest-declared
path template plus a match boolean, and booleans for read/restart/session, with
relative evidence names. It cannot carry an absolute path or a credential.

The workflow uploads exactly the two known files and only after the collection
step succeeded and both files passed an existence/non-empty check. There is no
directory-wide upload and no `always()` upload.

## Safety guard

`verify.py` refuses to run outside GitHub Actions unless both
`--fixture-root <dir>` and `--allow-local-fixture` are present. Local tests run
only against that synthetic root. The real `HOME` is not inspected by the local
test suite, and no real client config is read or written.

The only executable launch in the harness is the fixed, trusted Windows command
`wsl.exe --list --quiet`. No client binary, PowerShell version probe, `plutil`,
npm, or shell is used for client data.

## Dispatch strategy (staged)

GitHub only lists a `workflow_dispatch` workflow after the workflow file is
registered on the default branch. This branch does **not** push or merge
anything. The coordinator's shortest path is:

1. Review and merge this new-file-only branch into `main` (it does not touch
   `ci.yml`, `desktop-probe.yml`, D1, or D3 files).
2. Wait until the merge commit is on the default branch.
3. Dispatch one image at a time, for example:

```sh
gh workflow run client-verification.yml \
  --repo alloto-ai/alloto-desktop \
  --ref main \
  -f image=macos-15 \
  -f probe_wsl=false
```

```sh
gh workflow run client-verification.yml \
  --repo alloto-ai/alloto-desktop \
  --ref main \
  -f image=windows-2022 \
  -f probe_wsl=true
```

The other images are `macos-15-intel`, `xcode-27`,
`macos-26-intel`, `windows-2025`, and `windows-11-arm`. The workflow may also be
dispatched from a branch that contains the registered file, but `main` is the
simplest reproducible ref. The report artifact is named
`client-verification-<image>-<run id>` and contains only `report.md` and
`observations.json`.

To attach a validated human observation pack, dispatch the ref that contains it
and set `observations_path` to its repo-relative path:

```sh
gh workflow run client-verification.yml \
  --repo alloto-ai/alloto-desktop \
  --ref main \
  -f image=macos-15 \
  -f probe_wsl=false \
  -f observations_path=scripts/client-verification/observations/macos-native.json
```

Leave `observations_path` empty for the metadata-only checklist run. An invalid
pack fails the collection step with a fixed error code and uploads nothing.
The workflow check additionally asserts that `observations.json` contains
`slice: 2` and a non-empty manual matrix.

## Local static and synthetic checks

Run only these; they do not touch real client state:

```sh
python3 -m unittest discover -s scripts/client-verification/tests -v
actionlint .github/workflows/client-verification.yml
python3 -m py_compile scripts/client-verification/verify.py
```

The suite includes validation tests for the observation pack (missing evidence,
absolute evidence names, undeclared client paths, bad version tokens, restart
flag/mode mismatch, WSL scope rules, duplicates, and repo confinement). No test
writes an observation pack into the repository; fixture-mode tests use a
temporary root.

A synthetic collection can be produced from a temporary fixture root:

```sh
tmp=$(mktemp -d)
mkdir -p "$tmp/home/.claude" "$tmp/bin"
printf '{}\n' > "$tmp/home/.claude/settings.json"
printf '#!/bin/sh\nexit 99\n' > "$tmp/bin/claude"
chmod +x "$tmp/bin/claude"
python3 scripts/client-verification/verify.py \
  --out "$tmp/out" \
  --fixture-root "$tmp" \
  --allow-local-fixture \
  --platform macos \
  --no-probe-wsl
```

The fake `claude` script must not be executed; the test suite asserts that a
sentinel file it would create is absent.

## Deliberate gaps after slice 2

Slice 2 adds the checklist and a validated intake, not any real observation.
Still open:

- Real config **format** produced by each client after a non-login first run.
- Official CLI/desktop install, executable version, and runtime gateway checks.
  Version and path match require a human pack; this workflow never executes a
  client.
- Real `/v1/models` and request shapes (needs a valid key; owned by D4/D7b).
- Desktop GUI observations: Claude 桌面端 third-party mode and restart prompt,
  Cursor settings-page wording, Cherry Studio deep-link confirmation, WorkBuddy
  edition/model-picker reload.
- Cline/Roo Code automatic-write feasibility and exact extension state paths.
- Claude Desktop / Codex old-session visibility and continuation after switching
  away and back.
- Signed-thinking acceptance with a real official client (functional acceptance
  only; never forge or bypass a signature).
- Hosted keychain non-interactive read test (throwaway item, interaction
  disabled); not part of this slice.
- WSL2 provisioning and client installation inside a distribution. This slice
  only counts distributions and never claims WSL2 is verified.
- No observation pack is committed here. Results from a future manual run are
  written to the outer `reports/` directory by the coordinator; the existing
  `reports/Alloto-桌面端逐家核对-2026-12-19.md` is kept as the slice-1 record.

## Provenance

The Python verifier, manifest, samples, and workflow are original work for this
repository. No cc-switch or magpie source was copied into this directory, so no
new MIT notice is required here. The seven runner labels follow the existing D0
matrix.