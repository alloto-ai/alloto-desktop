# Client verification (slice 1)

This directory holds the manual, hosted-only observation harness for the
thirteen clients in `crates/alloto-core/src/clients.rs`. It is deliberately
outside the required CI gate:

- `.github/workflows/client-verification.yml` runs only on `workflow_dispatch`;
- it is not called by `ci.yml`, does not use `ci-gate`, and cannot block a pull
  request or the MergeSpan queue;
- it requests only `contents: read`, uses only GitHub-hosted runners, and reads
  no secret.

## What the first slice observes

Slice 1 is **metadata/fixture only until an active isolation proof exists**.
It does not execute any client binary, including `--version`; it does not
install any package or desktop app; it does not launch a GUI; it does not open
a config, auth file, keychain item, or credential.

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

Official install, client execution, version, runtime gateway, account-switch,
signed-thinking, keychain, and WSL2 checks are explicitly **deferred** in the
report.

## Output and sanitization

The report and JSON use fixed status enums and canonical templates only. They
never include:

- raw expanded paths, HOME, user names, hostnames, or environment values;
- CLI/OS stdout or stderr, WSL distribution names, registry display names, or
  raw error text;
- config contents, credentials, or keychain data.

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

## Local static and synthetic checks

Run only these; they do not touch real client state:

```sh
python3 -m unittest discover -s scripts/client-verification/tests -v
actionlint .github/workflows/client-verification.yml
python3 -m py_compile scripts/client-verification/verify.py
```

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

## Deliberate gaps for later slices

- Real config **format** produced by each client after a non-login first run.
- Official CLI/desktop install, executable version, and runtime gateway checks.
- Real `/v1/models` and request shapes (needs a valid key; not this task).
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

## Provenance

The Python verifier, manifest, samples, and workflow are original work for this
repository. No cc-switch or magpie source was copied into this directory, so no
new MIT notice is required here. The seven runner labels follow the existing D0
matrix.