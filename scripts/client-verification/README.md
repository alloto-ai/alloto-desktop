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
   fixed reason unless a human observation pack supplies a manual report
   (below). A `reported` value is a human assertion, never a machine
   observation. `gateway_request` always stays pending here: a real
   `/v1/models` call or chat needs a valid key and is owned by D4/D7b.

Official install, client execution, version, runtime gateway, account-switch,
signed-thinking, keychain, and WSL2 checks remain **deferred** in the report.

## Manual observation pack (optional)

A human who has a real install can record results in a JSON pack committed to
the repository (for example under
`scripts/client-verification/observations/`), then pass its repo-relative path
to the manual dispatch. The verifier validates the pack before use and still
executes nothing itself.

Every reported value is a **manual report**. Evidence is a fixed, check-scoped
id, never a file name: the verifier never opens, reads, or uploads an
attachment. Keep evidence attachments and private versions out of the repository
and workflow. Confirm redaction with `redaction_attested`; that is a human claim,
and the schema cannot prove redaction happened or that a version is public.

```json
{
  "schema_version": 1,
  "observations": [
    {
      "client_id": "claude-code",
      "platform": "macos",
      "scope": "native",
      "checked_by": "manual",
      "redaction_attested": true,
      "version": "1.2.3",
      "version_source": "about_dialog",
      "version_evidence": "about-dialog",
      "path_declared": "~/.claude/settings.json",
      "path_matches_declared": true,
      "path_evidence": "path-listing",
      "config_read": true,
      "read_evidence": "config-effect",
      "restart_needed": false,
      "restart_mode": "none",
      "restart_evidence": "no-restart-observed",
      "session_visible_after_switch_back": true,
      "session_evidence": "session-list"
    }
  ]
}
```

The complete evidence vocabulary (there is no free-form value):

| item | allowed ids | note |
| --- | --- | --- |
| `version` | `about-dialog`, `cli-version`, `package-metadata` | must match `version_source` |
| `config_path` | `path-listing` | declared template only |
| `config_read` | `config-effect`, `config-log` | |
| `restart` | `restart-prompt`, `no-restart-observed` | must match `restart_needed` |
| `session_visibility_after_switch_back` | `session-list` | |

Rules enforced by `verify.py` (malformed JSON or any violation exits `2` with a
fixed code):

- `schema_version` must be `1`; unknown top-level or per-entry keys are refused;
- `client_id` must be a string and then must exist; a list, object, number, or
  boolean exits `2` as `observations_client_id_invalid`;
- `platform` is `macos` or `windows`; `scope` is `native` or `wsl`; `wsl` is
  accepted only for a Windows CLI client;
- `checked_by` must be `manual`;
- every reported field needs its own evidence id; evidence without a reported
  field is refused;
- `redaction_attested: true` is required as soon as any field is reported;
- `version` must be a manually entered, known public release in the numeric
  `MAJOR.MINOR.PATCH` shape (one to six ASCII digits per component, no leading
  zeros, prerelease suffixes, or `+` build metadata). If the actual version is
  private or uses an unsupported format, leave the version and its source and
  evidence fields out rather than rewriting it. A reported version must be
  paired with `version_source` in
  `about_dialog|cli_output|package_manager`; its evidence id must match that
  source (an About-dialog id can never back another check);
- `path_declared` must be one of that client's candidates for the scope, and
  must be paired with a boolean `path_matches_declared`: native macOS uses the
  `~/...` candidates, native Windows uses the `%...%` candidates, and a `wsl`
  row must use `windows.wsl_config_candidates` (Linux home, for example
  `~/.codex/config.toml`) and never a native `%USERPROFILE%` template. The real
  absolute path is intentionally not stored here — it belongs to the outer
  report, outside this workflow;
- `restart_needed` must agree with `restart_mode`
  (`none|reload|quit_reopen|reopen`) and with `restart_evidence`;
- entries for the other platform are ignored and counted, so one pack can be
  reused on both dispatches;
- outside fixture mode, the pack path must resolve inside the repository.

Without a pack, every manual item is pending. With a pack, only the supplied
items become `reported`; the aggregate is `partially_reported` and never
`reported` while `gateway_request` is pending. The report lists each pending
reason per client, system, and scope, and surfaces the fixed evidence id next
to each manual report.

## Output and sanitization

The report and JSON use fixed status enums and canonical templates only. They
never include:

- raw expanded paths, HOME, user names, hostnames, or environment values;
- CLI/OS stdout or stderr, WSL distribution names, registry display names, or
  raw error text;
- config contents, credentials, or keychain data.

A manual pack contributes only a numeric public release version, a manifest-declared
path template plus a match boolean, booleans for read/restart/session, and
fixed evidence ids. It cannot carry an absolute path, an attachment, or a
credential.

The workflow uploads exactly the two known files and only after the collection
step succeeded, both files passed an existence/non-empty check, and
`validate_output.py` accepted the emitted structure (manual rows under
`clients[*].manual_verification`, not at the top level) and checked that the
Markdown matches the validated JSON. The validator alone appends the report to
the GitHub job summary after these checks; rejected versions are not echoed.
There is no directory-wide upload and no `always()` upload.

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
Before upload, `scripts/client-verification/validate_output.py` checks the
actual emitted structure on both platforms, including `slice: 2`, every
`clients[*].manual_verification.rows`, manual-report/evidence consistency, and
summary counts.

## Local static and synthetic checks

Run only these; they do not touch real client state:

```sh
python3 -m unittest discover -s scripts/client-verification/tests -v
actionlint .github/workflows/client-verification.yml
actionlint .github/workflows/desktop-official-windows-client-acceptance.yml
python3 -m py_compile scripts/client-verification/verify.py scripts/client-verification/validate_output.py
```

The suite includes validation tests for the observation pack (per-check
evidence ids, redaction attestation, undeclared client paths, WSL-scoped vs
native paths, bad version tokens, restart flag/mode/evidence mismatch, WSL
scope rules, duplicates, malformed `client_id` types, and repo confinement). It
also runs `validate_output.py` against real emitted macOS and Windows fixture
artifacts and tampers with them to prove the validator reads
`clients[*].manual_verification.rows`, rejects top-level rows, a missing client
matrix, a Windows template on a WSL row, a summary mismatch, and an invalid
version. It also verifies that only validated reports reach the job summary.
No test writes an observation pack into the repository; fixture-mode tests use
a temporary root.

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
python3 scripts/client-verification/validate_output.py --out "$tmp/out"
```

The fake `claude` script must not be executed; the test suite asserts that a
sentinel file it would create is absent.

## Windows official-client acceptance

`windows_official_clients.py` is the Windows counterpart of the macOS proof in
`.github/workflows/desktop-official-client-acceptance.yml`. The manual
`.github/workflows/desktop-official-windows-client-acceptance.yml` calls it. It
is inert on import: it executes no client, installs no package, and reads no
real profile. It supplies the pieces the workflow calls:

- `HostedRoot` creates and re-validates one
  `%RUNNER_TEMP%\alloto-installed-smoke-XXXXXX` root with `home`, `tmp`,
  `home\AppData\Roaming`, and `home\AppData\Local`, and builds the child
  environment that points `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`,
  `TEMP`, and `TMP` at that root. It enforces the canonical, non-reparse
  shape; owner-only Windows ACL proof stays with the product hosted guard.
  Ambient credential names are refused.
- `CLIENTS` pins the official npm packages and native Windows images for both
  x64 and arm64: `@anthropic-ai/claude-code` with
  `claude-code-win32-<arch>/claude.exe`, and `@openai/codex` with
  `codex-win32-<arch>/vendor/<vendor>-pc-windows-msvc/bin/codex.exe`.
  `resolve_native_binary` checks the top and platform `package.json`
  name/version, requires exactly one real `.exe` of at least 1 MB inside the
  private clients root, and reads the PE machine field instead of launching it.
  Shell shims (`.cmd`, `.bat`, `.js`, `node`) are never selected.
- `verify_registry_metadata` requires the official
  `https://registry.npmjs.org/` tarball before installation.
- `fixture_files`/`write_fixtures` create only the selected client's fake
  files: Claude Code `settings.json` with an unrelated `editor` key and the
  fixture model, or Codex `config.toml` with an unrelated `approval_policy`
  plus opaque non-UTF-8 `auth.json` bytes.
- `verify_configured` checks the exact managed values. Claude Code must have
  `env.ANTHROPIC_BASE_URL = http://127.0.0.1:<port>`,
  `env.ANTHROPIC_AUTH_TOKEN = <synthetic key>`, `env.ALLOTO_MANAGED = 1`, and
  the original model. Codex must have `model_provider = alloto` with
  `http://127.0.0.1:<port>/v1` and the synthetic key in that provider's table,
  `model = <fixture model>`, the unrelated `approval_policy`, and an unchanged
  `auth.json`.
  No production origin may appear.
- `assert_phase_requests` consumes the existing `loopback_server.py` evidence
  ledger (`request_id`, method/path, authenticated, model, status, rejected,
  phase) and requires fresh exact authenticated requests for the `first` and
  `restarted` processes; `assert_no_prompt_requests` proves the `--version`
  process sent none. Rejected prompt-route POSTs fail too, so a wrong request
  plus a right one cannot pass.
- The evidence publisher keeps the POSIX `O_NOFOLLOW` path; on Windows it
  publishes through a unique `O_EXCL` pending file, so an existing link or file
  is never followed or clobbered. The capability summary requires the
  hosted-profile verification step to pass.
- Codex output uses the exact Mac event policy, including compact JSON and
  `file_change`/tool/web events.
- `client_argv` keeps the Claude Code prompt immediately after `-p` and before
  the greedy `--mcp-config`, and keeps Codex's ordinary read-only, no-tools,
  non-interactive flags.
- `verify_restored` compares every original settings/TOML/auth byte after Undo
  and rejects the synthetic key in CLI output, even when the client process
  failed. The client processes read a copy under the same root, not the
  configured originals, so a client write cannot turn Undo into a conflict.
- `cli_configure_argv`, `cli_undo_argv`, and `cli_undo_all_argv` pin the only
  allowed product write routes; the key is never an argument.
- `safe_output_lines`/`emit_failure_diagnostic` bound and redact diagnostics
  and neutralize both `::command::` and `##[command]` GitHub syntaxes.

Run only the inert tests:

```sh
python3 -m unittest discover -s scripts/client-verification/tests \
  -p 'test_windows_official_clients.py' -v
```

### Resolved Windows hosted route (`0d02fc32`) and staging gate

The sibling Windows hosted route now fixes the contract this adapter follows:

- `$R = %RUNNER_TEMP%\alloto-installed-smoke-XXXXXX` with exactly six
  alphanumeric characters, canonical and directly under `RUNNER_TEMP`.
- `USERPROFILE = $R\home` (and optional `HOME` the same);
  `TEMP = $R\tmp` (and optional `TMP` the same); `LOCALAPPDATA` and `APPDATA`
  point at `$R\home\AppData\Local` and `$R\home\AppData\Roaming`.
  `CLAUDE_CONFIG_DIR` and `CODEX_HOME` are unset completely.
- `$R`, `$R\home`, and `$R\tmp` use protected owner-only DACLs; `home\AppData`,
  `home\AppData\Local`, and `home\AppData\Roaming` are owned with no
  group/other writes. `HostedRoot` binds each freshly generated fixture
  directory to the exact current token user SID and replaces its DACL with the
  single protected inheritable owner-only ACE using one `Set-Acl -LiteralPath`
  operation over the exact `O:<sid>D:PAI(A;OICI;FA;;;<sid>)` descriptor; the
  product guard re-proves them. Seeded client config directories are left
  untouched.
  The Core state is `home\AppData\Local\Alloto\desktop`; the product writes
  `~/.claude` and `~/.codex` under the synthetic home.
- The guard requires the real hosted markers `GITHUB_ACTIONS=true`,
  `RUNNER_ENVIRONMENT=github-hosted`, `RUNNER_OS=Windows`,
  `RUNNER_ARCH=X64|ARM64`, and an exact nonzero
  `ALLOTO_TEST_ENDPOINT_PORT`; the endpoint is literal loopback only.
- The compiled `alloto-desktop --features test-endpoint` CLI owns
  `configure --client ... --key-stdin`, `undo --client ...`, and `undo --all`;
  no PowerShell substitute writes product configuration.

The workflow is a manual `workflow_dispatch` lane only. `0d02fc32` settles the
route, but actual compliance awaits the sibling storage/executor implementation
in `main`. Until it lands, the compiled CLI fails closed with its structured
unsupported result and the workflow claims no acceptance; the official client is
not launched before the CLI configure step succeeds. The workflow remains
`workflow_dispatch` from `main` with `contents: read`, no secrets, no
environment, no paid runner, and an exact reviewed lowercase 40- or 64-hex SHA
guard equal to the dispatch SHA. It runs both clients on `windows-2022` first.
A separate explicit `windows-11-arm` dispatch may follow only after both x64
lanes pass; the matrix never adds ARM64 automatically and never orders clients
across dispatches.

## Deliberate gaps after slice 2

These gaps describe the slice-2 metadata workflow. The separate Windows
official-client acceptance lane above is the only lane that executes a client,
and only on a manual hosted dispatch.

Slice 2 adds the checklist and a validated intake, not any real observation.
Still open:

- Real config **format** produced by each client after a non-login first run.
- Official CLI/desktop install, executable version, and runtime gateway checks.
  Version and path match require a human pack; the slice-2 metadata workflow
  never executes a client.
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
