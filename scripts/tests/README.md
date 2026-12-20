# Config-write isolation (D1)

The D1 guard refuses to run a test command unless it can verify the macOS
filesystem policy. Redirecting environment variables alone is not isolation.
**Do not adopt this wrapper in a D1 lane yet.** On the tested macOS runtime,
Seatbelt's policy query reports a nonexistent name as denied even when the
policy permits creation. The guard detects that ambiguity and stops. Use a
disposable guest for config-writing tests until there is a proven backend.

## What the guard checks

1. Looks up the effective OS account's home independently of `HOME` and
   protects both locations when they differ. It includes configured client
   roots (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `HERMES_HOME`,
   `CLAUDE_DESKTOP_CONFIG_DIR` and the four XDG directories) and both homes'
   client defaults, including `~/.config/Claude-3p/configLibrary`. A missing
   account home or a supplied root that is relative, absent or redirected
   blocks the command. An unset inherited `HOME` is not required.
2. Refuses symlinks rather than inspecting their targets: this includes links
   in protected paths' ancestors and inside candidate directories. The parent
   snapshots metadata (not file contents), including lexical ancestor and root
   identities, and checks the same locations after the proof or command. Any
   traversal error or observed change fails the guard.
3. Validates the parent before allocation. The default is `/private/tmp` on
   macOS, not an inherited temporary-directory setting. `--sandbox PATH`
   requires an absolute, nonexistent path under a validated parent outside
   both homes and all configured roots. The staging directory is private.
4. Uses `/usr/bin/sandbox-exec` and the macOS `sandbox_check` SPI to query
   `file-write-create` on genuinely absent names, `file-write-data` on existing
   targets, and `file-read-data`/`file-read-metadata` on existing config
   candidates. The probes do not open the protected files or attempt a write,
   link, create or removal in a protected tree. All staging writes are inside
   the disposable sandbox.
5. Requires every exact path/operation pair to be permitted under a permissive
   reference profile first. The same queries must then report the exact
   parent-defined outcomes under the enforcing profile, including an allowed
   fresh-create control inside the sandbox. A missing entry, unexpected result,
   duplicate, or unavailable or ambiguous query blocks the command. The
   enforcing profile protects both homes and configured roots, with writable
   staging, workspace and explicitly configured Cargo/Rustup locations only
   where those write allowances do not overlap protected config.
6. If the proof passes, runs the command with home, client config and temp
   variables redirected into staging. This is a targeted filesystem policy
   check, not verification of every filesystem operation or a network sandbox.

Linux and Windows refuse to launch (exit `2`). A failed proof or metadata
postcheck returns `3`. Otherwise the guard returns the command's exit status
(`0` for a successful `--check-only`). A missing or changed private macOS SPI
is not a reason to fall back to environment-only isolation.

## Hosted boundary scaffold — disabled

**No hosted isolation proof exists. This scaffold does not authorize candidate
execution or config-writing tests.** The #22 wrapper and required CI are
unchanged. `.github/workflows/d1-isolation.yml` is dispatch-only from `main` and
contains only a refusal step: it reports `refused` and exits `2` without
checkout, candidate fetch, toolchain installation, `sudo`, or test execution.
The `d1_hosted_isolation.py` CLI also exits `2` before using any arguments or
opening any paths, including its draft internal helper modes. No flag,
environment variable, or candidate SHA can open either gate.

The immutable list in `scripts/tests/d1_trusted_pins.json` still contains only
the reviewed `45d1ad4` guard commit and the `29b0da0` merge that preserves it.
The new #17 head `582c923` is not authorized. No moving PR ref can grant trust.

The dormant helper keeps the draft synthetic-account/scratch checks, snapshot,
bounded artifact staging, and offline build/test logic. Its artifact selector
requires one `profile.test` library artifact with the exact path Cargo ID
`path+file://<reviewed-source>/crates/alloto-core#0.1.0`, the corresponding
manifest and `src/lib.rs`, and the unit-test executable under `target/debug/deps`.
Result accounting requires each of the 21 named terminal rows exactly once
(`execute` 16, `fsops` 3, `store` 2), a single final footer consistent with those
rows, and zero failures/ignored tests for success. A terse or summary-only result
is not evidence. These checks have synthetic coverage only.

Do not enable the workflow or helper until a separate review verifies both:

1. **Cold dependency and toolchain provenance.** The network-enabled candidate
   fetch and mutable toolchain action were removed, not replaced by a proven
   fetcher. Cold preparation must use independently reviewed, allowlisted and
   pinned dependency inputs (including transitive registry and git sources),
   verify their checksums/revisions, and use an independently pinned toolchain
   and immutable installer or artifacts. Candidate Cargo manifests, lockfiles,
   config, and environment must not drive a network-enabled command. The
   candidate build and test must stay offline and OS-denied network access.
2. **Full process-tree shutdown and account cleanup.** The draft bounded runner
   only waits for and can kill its direct child. It does not prove descendant
   termination before staging, postchecks, or cleanup, including on timeout,
   output overflow, or cancellation. Draft deletion checks account absence by
   both name and UID after deletion, but that lookup has not been verified on
   the hosted image and does not prove process quiescence. A hosted proof needs
   OS-backed containment and verified teardown of both throwaway accounts.

## Trusted runner preflight — manual, synthetic only

`.github/workflows/d1-runner-preflight.yml` is a separate, input-free
`workflow_dispatch` job that only runs from `main` on a fresh GitHub-hosted
`macos-15` runner. It is not the D1 candidate gate: it does not enable
`d1-isolation.yml`, does not consult `d1_trusted_pins.json`, and never fetches,
builds or accepts a candidate commit. The complete Alloto dependency closure
remains unproved.

The preflight prepares a fresh `CARGO_HOME` and a separate build-owned
`RUSTUP_HOME`; the root-owned rustup launcher lives in a third, separate
directory. With no cache action, it verifies the pinned rustup installer, the
official `channel-rust-1.100.1.toml` hash, and the exact host
`rust-1.100.1-aarch64-apple-darwin.tar.xz` distribution hash before
installing. The installed `rustc`/`cargo` bytes are compared with the verified
archive, and every version probe runs as the synthetic build identity in a
synthetic working directory, never as root.

A reviewed minimal fixture builds with one fixed crates.io package
(`cfg-if 1.0.0`, published checksum `baf1de43…40fd`) and one deterministic
local Git commit (`df71bbd1…8257`), whose source and tree hashes are pinned
independently. The reviewed `Cargo.lock.in` is rendered, validated and made
immutable before any fetch; its bytes are re-read after fetch and again before
the offline compile. The frozen manifest, lockfile, source and local Git
objects then build/test with `--locked --offline` under a sandbox that denies
all networking and every file write outside the disposable tree.

A loopback listener is started by the trusted parent. A control process
connects successfully without the sandbox, then the same connection is denied
with the sandboxed profile. A separate synthetic directory outside the sandbox
writable tree is world-writable: the same throwaway UID writes it successfully
without the sandbox, while the sandboxed probe is denied both overwrite and
fresh creation, and its bytes are checked unchanged. A probe also requires
writes to the synthetic scratch to succeed, while a deliberately world-writable
control inside the protected tree is still denied for reads, writes and fresh
creation. The protected manifest bytes are snapshotted before and after. These
are real reachable controls, not assumptions that networking or UNIX
permissions are broken.

The trusted root parent observes PIDs by UID with `/bin/ps`, outside the
sandbox. Before every teardown it records the parent PID, process group,
identity UID, and every live child PID/UID/process group/state. Normal,
non-zero, timeout and bounded-output-overflow cases each leave a synthetic
child process behind; the parent terminates the whole session and requires both
throwaway UIDs to become idle before continuing. The protected manifest is
snapshotted before and after. Both throwaway accounts are deleted and verified
absent by name and UID. The synthetic base and outside directories are removed
even when account setup fails before either identity is created.

Limits recorded in the report:

* only the reviewed synthetic two-package fixture closure is proved;
* actual GitHub Actions cancellation is **unproved**. The workflow has no
  `if: always()` cleanup and makes no claim that Python `finally` code survives
  a runner cancellation. Same-host independent durable cancellation evidence is
  not available;
* no candidate code, full Alloto workspace, app, CLI, credential, deployment,
  runtime service or real user path is used. Public Rust distribution and
  crates.io inputs are pinned and fetched only during trusted preparation.

## Verification

Run only the synthetic tests on a real host. They create no accounts, run no
`sudo`, dispatch no workflow, and execute no candidate code.

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d1_runner_preflight.py' -v
python3 -B -m unittest discover -s scripts/tests -p 'test_d1_hosted_isolation.py' -v
actionlint .github/workflows/d1-runner-preflight.yml
```

The #22 wrapper's separate macOS integration tests exercise the native policy
query; run them only in a disposable guest, not as part of the hosted scaffold
verification.
