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

## Independent hosted boundary

`d1_hosted_isolation.py` is the independent hosted proof used when the #22
policy query above cannot prove the current macOS runtime. It is not a
replacement and does not change the wrapper's exit semantics. It is called only
by `.github/workflows/d1-isolation.yml`, a manual `workflow_dispatch` workflow
that runs only from `main` and is never a required check or part of `ci.yml`.

The workflow checks out reviewed `main`, requires an explicit exact
`candidate_sha` input, and accepts it only when it appears in the tracked
`scripts/tests/d1_trusted_pins.json`. The list documents the earlier reviewed
`45d1ad4` guards and the current approved `29b0da0` merge that preserves them;
no pull-request head is trusted automatically and unreviewed follow-up work is
not listed. The workflow fetches only `refs/pull/17/head`, verifies the exact
SHA, proves the preserved base with `git merge-base`, records git and pin-list
provenance, and writes one `git archive` with its SHA-256. It never executes
candidate bootstrap; the reviewed helper then:

- creates two throw-away, non-admin macOS identities (build and test);
- requires an explicit approved hosted-launch marker, runner OS account home,
  runner uid, hosted-runner environment and repository;
- keeps a sealed root-owned synthetic account/config tree and a distinct
  writable scratch, with canonical paths and ordinary ownership/mode checks;
- proves scratch read/write/fresh-create success and protected open-read,
  open-write and fresh-create denial with real OS permission checks;
- denies the real runner home and `/Users` to the candidate processes and
  starts every candidate command through `sudo -u` with a cleared environment;
- snapshots only the synthetic protected tree before the proof and verifies it
  in `finally`, even when a phase fails;
- imports the single archive as the confined build identity, runs only
  `cargo fetch --locked` in a separate network-enabled fetch phase, and runs the
  candidate compile under `--offline` plus OS deny-all networking;
- accepts exactly one `alloto-core` `profile.test` compiler artifact bound to
  the package, manifest and `src/lib.rs`; streams those exact artifact bytes
  once from the confined build identity, bounded, into a fresh root-owned
  destination outside the real HOME; and lists/runs the ignored `setup::` tests
  in the same isolation;
- requires the unique 21-test baseline (`execute` 16, `fsops` 3, `store` 2)
  with zero failures and zero ignored/refused rows, handles the actual libtest
  pretty footer and explicit terse footer fixtures, and sets
  `ALLOTO_ISOLATED_MUTATION_TESTS=1` only after the boundary proof; and
- executes the file-only suite under an OS-enforced deny-all network profile.
  Loopback client verification belongs to B; no production traffic is sent.

Cleanup is independent of the test outcome: every recorded path and partial
identity is rolled back in `finally`, and cleanup errors are reported rather
than hidden. A successful run also removes the users and synthetic base.

Windows and Linux exit `2` before any account or probe. A proof/postcheck
failure exits `3`; a build/list/test contract failure exits `4`. The report is
published even when a phase fails. Never run the helper locally: account
creation and real permission probes happen only in the reviewed hosted script.

## Verification

```sh
python3 -B -m unittest discover -s scripts/tests -v
```

The tests use disposable, synthetic account homes and client roots. On macOS
they exercise the real policy query and verify that an unproven fresh-create
result prevents a command from running. The macOS integration tests are skipped
if `sandbox-exec` is unavailable. Use `--check-only` only in a disposable guest
when evaluating a potential backend; it does not launch a test command. The
hosted helper's own tests are synthetic too: they create no accounts, run no
sudo, never read a real HOME, and exercise only parsers, environment contracts,
snapshots, refusal paths and workflow text.
