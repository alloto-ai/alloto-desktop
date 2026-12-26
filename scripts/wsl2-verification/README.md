# WSL2 setup acceptance harness

This directory holds the opt-in, disposable Windows-hosted WSL2 acceptance lane
for Alloto's `--wsl` setup route. It is intentionally outside `ci.yml`, is not a
required check, and cannot block a pull request or the MergeSpan queue.

Files:

- `.github/workflows/wsl2-setup-acceptance.yml` — pre-merge opt-in
  `pull_request: labeled` (same-repository PR from the exact trusted head branch
  `feat/wsl2-client-setup` into `main`, dedicated human-applied label
  `wsl2-setup-acceptance`) plus manual `workflow_dispatch` on merged `main`.
  One ordinary free `windows-2025` x64 runner, `contents: read`, no secrets, no
  paid runner, 60-minute job cap, no artifact upload, no
  `pull_request_target`.
- `wsl2_acceptance.py` — fixture/provisioning/verification adapter. Pure helpers
  are locally testable; live WSL/WMI code runs only on the hosted Windows job.
- `wsl_gateway.mjs` — loopback-only fake gateway that runs inside the disposable
  distribution. It reads its synthetic key/model and evidence paths from one
  JSON file (never argv), binds only `127.0.0.1:<port>`, and accepts only the
  fixed routes, bearer key, and model.
- `tests/test_wsl2_acceptance.py` — local contract tests, including workflow
  trigger/guard assertions and a local Node integration test of the loopback
  gateway when `node` is installed.

The adapter reuses the repository's existing read-only synthetic fixtures:
`scripts/client-verification/loopback_server.py`,
`scripts/client-verification/windows_official_clients.py` (hosted synthetic root,
private DACLs, official-client argv, profile snapshot, report checks), and the
compiled `alloto-desktop --features test-endpoint` CLI.

## Invocation

### Pre-merge opt-in (`pull_request: labeled`)

GitHub runs a `pull_request: labeled` workflow from the PR merge ref
(`refs/pull/<n>/merge`), using the workflow file in that merge ref. This
workflow therefore does **not** need to exist on `main` first, and no separate
bootstrap PR is required: the same-repository PR that carries this file can
itself be labeled and verified before merge. The requirement that the workflow
already exist on the default branch applies only to manual `workflow_dispatch`.

1. **Label prerequisite:** the dedicated label `wsl2-setup-acceptance` must
   exist in the repository (create it once in repository settings; maintainer
   action). Repository permission rules let only users with triage/write access
   apply labels.
2. Open a **same-repository PR** whose base is `main` and whose head branch is
   exactly `feat/wsl2-client-setup`. Fork PRs, `pull_request_target`, any other
   base ref, and any other head branch are rejected by both the job `if` and the
   event guard shell validation; forks never run.
3. After reviewing the exact head commit, a human user (sender type `User`)
   applies the label `wsl2-setup-acceptance` through a user-authenticated `gh`
   CLI session or the GitHub UI. Only the `labeled` action triggers the job.
   Pushing new commits does not rerun it automatically: remove and re-apply the
   label after a new head commit. A bot/app applying the label is rejected by
   the guard, and label events created by `GITHUB_TOKEN` (for example a step in
   another workflow) cannot trigger new workflow runs at all, so they never
   start this lane.
4. Before any checkout or runner work, the job guard validates the exact
   repository, workflow name, workflow ref (`refs/pull/<n>/merge`), `labeled`
   action, open state, base `main`, same-repository non-fork head, exact head
   branch `feat/wsl2-client-setup`, dedicated label, human sender, and full
   lowercase 40- or 64-hex PR head SHA. It exports that exact head SHA as the
   checkout ref.
5. Checkout uses `ref: ${{ steps.guard.outputs.checkout_ref }}` with
   `persist-credentials: false`. The next step proves `git rev-parse HEAD` is
   exactly that SHA and (for PRs) that HEAD is detached, not a mutable branch
   ref, and that the tree is clean.

### Manual dispatch after merge (`workflow_dispatch`)

1. Merge this workflow to `main`;
   `workflow_dispatch` only runs from the default branch.
2. Open Actions → **wsl2-setup-acceptance** → **Run workflow**.
3. Enter `reviewed_sha` = the full lowercase 40- or 64-hex `main` commit SHA
   being dispatched (it must equal `GITHUB_SHA`).
4. Dispatch from `refs/heads/main` only. Any other ref is a skipped no-op; the
   guard rejects wrong workflow/repository/runner/event/SHA.

The workflow is not referenced by `ci.yml`. It has no push, schedule, or
MergeSpan trigger and changes no required-check or PR-target settings. Local
checks before publishing:

```sh
python3 -B -m unittest discover -s scripts/wsl2-verification/tests -p 'test_*.py' -v
python3 -B -m py_compile scripts/wsl2-verification/wsl2_acceptance.py
node --check scripts/wsl2-verification/wsl_gateway.mjs
actionlint .github/workflows/wsl2-setup-acceptance.yml
```

## What the live lane does

1. Asserts `windows-2025` x64 hosted markers, that `wsl.exe --version` works,
   and that the already-installed `VirtualMachinePlatform` optional feature is
   `Enabled`. It never enables a feature, never reboots, and never calls
   `wsl --shutdown`.
2. Requires **zero** WSL distributions registered in `HKCU\...\Lxss`, then runs
   the real compiled `alloto-desktop status` under a Windows WMI
   `Win32_ProcessStartTrace` watcher for `wsl%`. Any `wsl.exe` process start
   fails the lane; the status report must also contain no `wsl:` rows.
3. Downloads the pinned official Ubuntu rootfs and Node tarball, verifies both
   SHA-256 values, imports exactly one fresh uniquely named test distribution
   (`alloto-wsl2-<6 alnum>`) with `wsl --import ... --version 2`, asserts the
   registry `Version` is 2 and the distribution boots. It creates fixture user
   `alloto` with `/etc/wsl.conf` default user and home `/home/alloto`.
4. Installs pinned official Node and pinned official `@anthropic-ai/claude-code`
   and `@openai/codex` inside the disposable distribution with npm
   `--ignore-scripts` and the public npm registry. It then verifies both exact
   pinned top-level package manifests and each pinned optional dependency pin,
   and resolves each client's real Linux x64 native binary from only the two
   official npm layouts (with `<prefix>` = `~/.npm-global`):
   - hoisted beside the top package:
     - `<prefix>/lib/node_modules/@anthropic-ai/claude-code-linux-x64/claude`
     - `<prefix>/lib/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex`
   - nested under the top package:
     - `<prefix>/lib/node_modules/@anthropic-ai/claude-code/node_modules/@anthropic-ai/claude-code-linux-x64/claude`
     - `<prefix>/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex`

   Each present candidate must have the exact platform package manifest
   name/version (`@anthropic-ai/claude-code-linux-x64@2.1.358`; for the Codex
   alias directory `@openai/codex-linux-x64`, the manifest name is
   `@openai/codex` and version `0.180.0-linux-x64`), `os: ["linux"]`, and
   `cpu: ["x64"]`. Exactly one candidate copy may exist; both resolved native
   executables must be executable 64-bit little-endian x86-64 ELF files (a
   missing, mismatched, duplicate, unreadable, or wrong-architecture
   package/binary fails closed with a fixed code rather than running an
   unknown version). Because `--ignore-scripts` leaves Claude Code's
   `bin/claude.exe` wrapper as a non-ELF placeholder and Codex's `bin/codex.js`
   is only a Node launcher, the live lane runs these verified native
   executables directly.
5. Cold discovery: with the fixture distribution still **running** and no prior
   cache/state for it, runs the real compiled `alloto-desktop status` (bounded
   retry) and requires fresh `claude-code` and `codex` rows with scope
   `wsl:<distro>` and `installed: true` before any explicit `configure`/`undo`.
6. Stopped no-start: terminates the fixture, runs `alloto-desktop status` while
   it is stopped, and asserts it stays stopped immediately and after a short
   settle. The rare running-list-to-next-command transition race (a distro that
   stops right after the running check may be restarted) is accepted by the
   brief and is not a negative test case.
7. Starts two local fake gateways with the repository's public synthetic key:
   the Windows Python loopback fixture **outside** WSL for Alloto's model-list
   fetch, and the in-distribution Node loopback fixture **inside** WSL on the
   same numeric port for the real Linux clients (WSL2 and Windows have separate
   loopback namespaces, so the config's literal `127.0.0.1:<port>` reaches the
   in-distribution fixture). Both bind only `127.0.0.1`; the synthetic key is
   never in process argv or environment, travels to configure on standard input
   and to the in-distribution gateway only in a private JSON file, and the
   managed configs are asserted to contain the literal loopback origin and no
   production origin.
8. For each of `claude-code` and `codex`: writes synthetic original config
   files into the fixture config directory with owner-only `0700`/`0600`
   permissions and ensures the fixture distribution is stopped, then runs the
   real CLI `configure --client ID --wsl <distro> --key-stdin` with the synthetic
   key only on standard input. Because this is an explicit user action, configure
   must bootstrap (start) the stopped fixture distribution; the harness asserts
   it did and that the command wrote the exact managed loopback values with mode
   0600 while Alloto's model-list fetch hit the outside Windows loopback gateway.
   It then starts the in-distribution loopback gateway, runs the real pinned
   Linux client binary with an inert prompt (no tools, read-only sandbox for
   Codex, no ambient credentials), verifies an authenticated expected-model
   `POST /v1/messages` or `POST /v1/responses` in the in-distribution gateway
   evidence, and runs `undo` and compares every original byte, the exact file
   set, and owner-only `0600` mode. In the `claude-code` case the fixture is
   stopped again before `undo` to prove explicit undo also bootstraps a stopped
   fixture; the `codex` undo runs against the already-running fixture.
9. Restarts the fixture distribution for the two symlink cases after resetting
   the fixture home:
   - `~/.claude` is a symlink to a directory on the Windows drive mount
     (`/mnt/<drive>/...`): the fixture target directory has a protected
     owner-only Windows DACL and its `settings.json` has a protected owner-only
     Windows DACL; configure writes the true Windows target through its
     resolved Windows path; the link and its target are preserved; undo restores
     exact bytes and the exact file set.
   - `~/.codex` is a symlink to a directory elsewhere in the distribution
     (owner-only `0700`/`0600` fixture): configure writes the true
     in-distribution target through the distribution share with mode 0600; the
     link is preserved; undo restores exact bytes, file set, and mode.
10. Unregisters only its own uniquely named fixture distribution and the
    workflow verifies the real hosted runner profile hash is unchanged
    before/after the lane.

No real client config, keychain, login, production endpoint, real API key, or
paid API call is used. No credential is passed in process arguments or child
environment.

## Pinned official artifacts

| Artifact | Pin | SHA-256 |
| --- | --- | --- |
| Ubuntu 24.04 WSL rootfs (`ubuntu-noble-wsl-amd64-24.04lts.rootfs.tar.gz`) | `https://cloud-images.ubuntu.com/wsl/releases/24.04/current/` | `2a790896740b14d637dbdc583cce1ba081ac53b9e9cdb46dc09a2f73abbd9934` |
| Node.js Linux x64 tarball | `v24.24.0`, `https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.gz` | `dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937` |
| `@anthropic-ai/claude-code` | `2.1.358` (public npm registry) | npm integrity |
| `@anthropic-ai/claude-code-linux-x64` | `2.1.358`, optional dependency of the Claude Code pin; native binary `claude` | npm integrity |
| `@openai/codex` | `0.180.0` (public npm registry) | npm integrity |
| `@openai/codex-linux-x64` | npm alias of `@openai/codex@0.180.0-linux-x64` (manifest name `@openai/codex`), optional dependency of the Codex pin; native binary `vendor/x86_64-unknown-linux-musl/bin/codex` | npm integrity |

To update a pin, change the constants and SHA-256 in `wsl2_acceptance.py` and
re-run the local checks. These are public official sources only; no private
build or mirror is used.

## Product contract the lower WSL core must supply

The harness adds **no** new CLI flags, helper binaries, environment overrides,
or production seams. It drives only the existing CLI surface. Before the live
lane can pass, the product must satisfy:

1. **Existing write commands:** `alloto-desktop configure --client <id> --wsl
   <distro> --key-stdin` and `alloto-desktop undo --client <id> --wsl <distro>`
   (arguments already parsed by `crates/alloto-desktop/src/cli.rs`) work for
   `claude-code` and `codex` in the existing compiled `test-endpoint` hosted
   mode (`GITHUB_ACTIONS`, `RUNNER_ENVIRONMENT`, `RUNNER_OS=Windows`,
   `RUNNER_ARCH=X64`, `ALLOTO_TEST_ENDPOINT_PORT`, and the validated
   `RUNNER_TEMP/alloto-installed-smoke-XXXXXX` root). These explicit actions are
   the only place a stopped fixture may be started: `configure --wsl` and
   `undo --wsl` on a stopped distribution must bootstrap it, complete the
   requested write/restore, and report success.
2. **Loopback endpoint in test builds:** in `test-endpoint` mode, WSL writes use
   the catalog's literal loopback endpoint exactly like native writes:
   `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>` for Claude Code and
   `base_url=http://127.0.0.1:<port>/v1` for Codex; the production origin
   `api.alloto.ai` must not appear. The harness asserts the same managed values
   as the native acceptance lane (`ALLOTO_MANAGED=1`, `ANTHROPIC_AUTH_TOKEN`,
   `ANTHROPIC_MODEL`, Codex `model_provider="alloto"`, `wire_api="responses"`,
   `experimental_bearer_token`, unrelated fields and Codex `auth.json`
   preserved).
3. **Report shape and state:** configure returns one JSON row with `scope:
   "wsl:<distro>"` and `state: "configured"`; undo returns `scope:
   "wsl:<distro>"` and `state: "not_configured"`. Backups and rollback state are
   per client + distro under the hosted synthetic core state, not the real
   profile.
4. **Distribution discovery, cold status, and home:** `alloto-desktop status`
   must return fresh installed rows for both pinned clients in an
   already-running distribution before any explicit action (the brief's first
   automatic discovery: running distributions are probed without requiring a
   prior cache). The running list is bounded (at most 3 seconds old) and
   confirmed before probing/reading. A distribution that was already stopped
   must not be started by detection/refresh/status. The rare race where a
   distribution stops just after the running-list confirmation and is therefore
   restarted is accepted, not a failure case. The default user created via
   `/etc/wsl.conf` (`alloto`, `/home/alloto`) is used; files are
   `~/.claude/settings.json`, `~/.codex/config.toml` (plus untouched
   `~/.codex/auth.json`). Managed files are made owner-only (`0600`) with a
   `wsl.exe -d <distro> ... chmod go-rwx <file>` style call; the synthetic key
   never appears in `wsl.exe` arguments.
5. **Symlinks and Windows ACLs:** both config-directory symlink targets work: a
   link to `/mnt/<drive>/...` is written through the resolved Windows drive path
   (`C:\...`, `D:\...`, etc.; `RUNNER_TEMP` is not assumed to be on `C:`) using
   the native Windows owner-only private DACL proofs, and a link to another
   location inside the distro is written through the distribution share/true
   target. The symlink itself is never replaced, deleted, or rewritten, and
   undo restores the true target's original bytes without leaving temporary
   files.
6. **Read-only status and explicit actions:**
   - with zero registered distributions, it completes successfully, emits no
     `wsl:` rows, and does not launch `wsl.exe` (checked by the actual Windows
     process-start trace, not a product mock);
   - with the fixture distribution already running and uncached, it discovers
     both installed clients (cold discovery);
   - with the fixture distribution stopped, it never starts it: it remains
     stopped immediately after the call and after a short settle time. The
     accepted transition race above is not tested as a negative;
   - only explicit `configure --wsl` / `undo --wsl` may bootstrap a stopped
     distribution.
7. **No real-system access and no credential leakage:** status stays read-only;
   no real client config, keychain, login, profile state, or production network
   route is read or written outside the disposable root/distribution; the
   synthetic key never appears in process argv, child environment, or gateway
   evidence, and clients talk only to the literal loopback fake gateways.

No `--wsl-cache`, `--fake-wsl`, registry override, endpoint override, or other
production flag is requested.

## Known live gaps and non-claims

- This harness was authored and locally unit-tested with mocks; it has not been
  dispatched, and no Wine or real local WSL run was performed while authoring.
- On the current product baseline before the sibling WSL executor and
  cold-discovery status land, the live lane is expected to fail at cold
  discovery (no fresh probe) or at the first `configure --wsl`
  (`unsupported_replace`).
- **Label / permission external constraints:** the dedicated label
  `wsl2-setup-acceptance` must exist in the repository (a maintainer creates it
  once), and the label must be applied by a human user with repository label
  permission (triage/write) through a user-authenticated `gh` CLI session or the
  GitHub UI. `pull_request: labeled` runs from the PR merge ref
  (`refs/pull/<n>/merge`) and needs no workflow on `main` and no separate
  bootstrap PR; only manual `workflow_dispatch` requires the workflow on merged
  `main`. Label events created by `GITHUB_TOKEN` cannot trigger workflow runs.
  This slice cannot push, apply the label, or dispatch the workflow.
- The live lane assumes the hosted `windows-2025` image already has working
  WSL2 components and nested virtualization, as intended by the brief. If
  `VirtualMachinePlatform` is not enabled or `wsl --version` fails, the lane
  fails closed with a fixed code and does not enable features or reboot.
- It assumes `wsl --import` accepts the pinned compressed official rootfs,
  that npm can fetch the pinned packages inside the disposable distribution, and
  that the installed package layouts are exactly the pinned official ones
  listed in step 4: the top package manifest names/versions and optional
  dependency pins, and at most one hoisted or nested copy of the matching
  Linux x64 platform package with the verified manifest name/version,
  `os: ["linux"]`, `cpu: ["x64"]`, and binary path. Any package name, version,
  dependency pin, platform, duplicate copy, or unknown/badly-typed ELF drift
  fails closed with a fixed code and should be re-pinned deliberately.
- The zero-registration proof relies on the hosted runner's elevated WMI
  `Win32_ProcessStartTrace` availability. If WMI is unavailable the lane fails
  closed with `process_trace_unavailable`; it never claims the proof.
- The Windows-mount symlink case creates its disposable target with the same
  protected owner-only Windows DACL helper the hosted fixtures use; it asserts
  bytes, exact file set, and preserved symlink, not POSIX mode bits on drvfs.
  The in-distribution symlink case asserts mode `0600` as well.
- The cold-discovery check retries bounded status invocations for up to 45
  seconds to tolerate a background probe completing, but requires the real CLI
  to return both installed client rows without any prior cache/configure.
- Not claimed: production endpoint or traffic, real credentials/login, any real
  user machine or pre-existing distribution, GUI interaction, Wine, updates,
  signing, packaging, release, publication, artifact upload, or any change to
  the required `ci` / `ci-full` gate or PR-target/required-check settings.
