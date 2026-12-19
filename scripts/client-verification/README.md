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

1. Whether a client command, macOS app bundle, Windows uninstall entry, or
   VS Code-family extension is present on the disposable runner.
2. The command/extension/app version, if it can be read without a login.
3. Whether each expected config path exists, using `lstat` only. Config contents
   are **never** opened.
4. Whether the repository's own synthetic format sample parses (JSON, JSONC,
   TOML, or optional YAML). These samples are not copies of real client files.
5. On Windows, which WSL distributions exist. No distribution is created,
   imported, started, or written to.
6. A Markdown report plus `observations.json`, uploaded as a workflow artifact
   and appended to the job summary.

It may install official CLI packages with npm into the disposable runner when
`install_cli` is true. The install uses a temporary npm prefix (not the
runner's system-wide npm tree), and version probes run with a throwaway
HOME/XDG/CODEX_HOME sandbox. It never installs or launches a desktop app, never
installs an editor extension, never logs in, never sends client API traffic,
and never writes client configuration.

## Safety guard

`verify.py` refuses to run outside GitHub Actions unless both
`--fixture-root <dir>` and `--allow-local-fixture` are present. Local tests run
only against that synthetic root. The real `HOME` is not inspected by the local
test suite, and no real client config is read or written.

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
  -f install_cli=true \
  -f probe_wsl=false
```

```sh
gh workflow run client-verification.yml \
  --repo alloto-ai/alloto-desktop \
  --ref main \
  -f image=windows-2022 \
  -f install_cli=true \
  -f probe_wsl=true
```

The other images are `macos-15-intel`, `xcode-27`,
`macos-26-intel`, `windows-2025`, and `windows-11-arm`. The workflow may also be
dispatched from a branch that contains the registered file, but `main` is the
simplest reproducible ref. The report artifact is named
`client-verification-<image>-<run id>`.

A pure read-only run without npm is also valid:

```sh
gh workflow run client-verification.yml \
  --repo alloto-ai/alloto-desktop \
  --ref main \
  -f image=windows-2022 \
  -f install_cli=false \
  -f probe_wsl=true
```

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
printf '#!/bin/sh\necho "9.9.9 (synthetic)"\n' > "$tmp/bin/claude"
chmod +x "$tmp/bin/claude"
python3 scripts/client-verification/verify.py \
  --out "$tmp/out" \
  --fixture-root "$tmp" \
  --allow-local-fixture \
  --platform macos \
  --no-install-cli \
  --no-probe-wsl
```

## Deliberate gaps for later slices

- Real config **format** produced by each client after a non-login first run.
- Real gateway `/v1/models` and request shapes (needs a valid key; not this
  task).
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
  only lists distributions.

## Provenance

The Python verifier, manifest, samples, and workflow are original work for this
repository. No cc-switch or magpie source was copied into this directory, so no
new MIT notice is required here. The seven runner labels follow the existing D0
matrix.