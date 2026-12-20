# D Claude-3p configLibrary boundary — dormant

`d_claude_isolation.py` is a separate, dormant D foundation. It is not the D
write suite and it is not a candidate runner: it accepts no candidate, no
arbitrary command and no path from a caller. `d_claude_isolation_manifest.json`
is the fixed approved manifest; it pins the reviewed fixture's SHA-256 and the
only allowed write roots. The harness also pins the manifest's own SHA-256, and
both files are read from beside the script, so a CLI argument cannot replace
either one. The fixture independently refuses any path outside a private
`/private/var/tmp/alloto-d-claude-*` root, so direct standard input cannot
address a real home either.

When the input-free hosted trial runs, a fixed synthetic fixture must prove:

1. It can create, replace and read back synthetic `inferenceModels.json` files
   only under the private scratch `Claude-3p/configLibrary` and backup roots.
2. It cannot read, write or create in the other synthetic home canaries, in a
   separate stand-in host home, or in other scratch locations. Replacing `HOME`
   and `CLAUDE_CONFIG_DIR` with the stand-in host tree does not grant access.
   The trusted harness checks the fixed protected paths, including their final
   components and identities, immediately before and after each enforcing run.
   The fixture still checks accessible components and uses no-follow opens;
   denied metadata checks in the protected subtrees do not stand in for denied
   operations.
3. Two live loopback listeners are used. The permissive control reaches both
   before and after enforcement. The enforcing profile reaches only the
   explicitly allowed endpoint; the second live listener and an external
   TEST-NET connection must return explicit `EACCES`/`EPERM`. Timeout, refusal
   or missing fixture output is never accepted as denial.
4. Synthetic homes are private (0700), the fixed parent is outside the account
   home, and the protected synthetic home root plus descendants keep their
   exact metadata/content snapshot after the run. Only the two explicitly
   writable subtrees (configLibrary and backup root) are excluded.

The trial is `.github/workflows/d-claude-isolation.yml`: dispatch-only, no
inputs, no secrets, main-only, `macos-15`, and no `sudo`, accounts, candidate
fetch, toolchain install, dependency download, external service or real profile
access. Its first step is a case-sensitive shell trust guard for the manual
event, repository, main ref, workflow ref and full lowercase 64-hex SHA; the
pinned checkout action checks out the exact SHA and a following
step verifies `git rev-parse HEAD` before any repository code runs. Before any
confinement, the harness resolves the confined fixture interpreter from the
fixed Command Line Tools `Python3.framework` root: it walks every component from
`/` without following links, requires root ownership and no group or world write
through the binary, and queries the macOS extended ACL on a metadata-only
descriptor for each component. Any extended ACL or unreadable or ambiguous ACL
status refuses the path. Only then does `/usr/bin/codesign` verify Apple's
pinned designated requirement `identifier "com.apple.python3" and anchor apple`
before any interpreter execution. Only after that identity check does it run the
compatibility probe. It never uses PATH, a PYTHON* override or Apple's
`/usr/bin/python3` developer shim, whose `xcrun_db` cache write the enforcing
policy correctly denies. The Xcode layout is not accepted because
`/Applications` is group-writable, and a link anywhere in the approved path is
refused rather than resolved. If no approved direct interpreter passes these
checks the trial reports that instead of falling back. The script refuses
`--prove-boundary` outside that exact GitHub-hosted main context, so do not run
a native proof on a developer Mac. The workflow is staged for review and is not
dispatched by this branch.

**This does not authorise D write-suite execution.** No write suite, candidate
or real Claude desktop profile is reachable from this harness. Enabling a D
write suite remains separate and requires both independent review and an actual
successful hosted proof; the existing #36 basic proof is not treated as a
substitute or weakened here.

Local synthetic verification only:

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_d_claude_isolation.py' -v
python3 -B scripts/tests/d_claude_isolation.py --check-manifest
```

Both commands read and execute no real config, create no OS account and start
no native sandbox proof. The default no-argument CLI and any candidate/command
argument fail closed.
