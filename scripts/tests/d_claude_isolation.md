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
3. A loopback listener is positively reachable (in a permissive control and in
   the enforcing profile). In the enforcing profile a closed loopback port and
   an external TEST-NET connection are OS-denied; the permissive control shows
   the closed loopback port is not inherently denied.
4. Synthetic homes are private (0700), the fixed parent is outside the account
   home, and the protected synthetic trees keep their exact metadata/content
   snapshot after the run.

The trial is `.github/workflows/d-claude-isolation.yml`: dispatch-only, no
inputs, no secrets, main-only, `macos-15`, and no `sudo`, accounts, candidate
fetch, toolchain install, dependency download, external service or real profile
access. The script refuses `--prove-boundary` outside that exact GitHub-hosted
main context, so do not run a native proof on a developer Mac. The workflow is
staged for review and is not dispatched by this branch.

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