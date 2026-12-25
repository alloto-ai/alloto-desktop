# Synthetic adapter fixtures (batch 4B preparation)

These files are illustrative, synthetic before/expected samples for the
thirteen-client setup adapters. Batch 4B (report lines 65-73) asks for one
de-identified sample and an expected difference per client; batch 4A owns the
product adapters and the Claude Code / Codex paths. This directory adds only
the missing samples for the adapter gaps called out in the plan, without
changing any adapter code.

Nothing here is real client output, a real user configuration, or a real key.
Every credential value is `SYNTHETIC-NOT-A-KEY` and every URL uses the reserved
`.invalid` TLD. No client is installed, launched, or read while using these
files.

## Provenance

- Starting samples are the slice-1 V files already in
  `scripts/client-verification/fixtures/formats/`. They are reused by
  reference and are **not** copied or modified here.
- Shapes were cross-checked read-only against the local, unmerged reference
  commit `1e9f01c` (`feat/desktop-setup-core`), especially
  `crates/alloto-core/src/setup/adapters/mod.rs`. No adapter source was copied
  into the fixtures.
- `expected/` files are illustrative managed projections, not byte-exact
  promises. Batch 4A/4B must assert the actual adapter bytes; formatting,
  key order, and whitespace in the reference adapter may differ from these
  hand-written samples.
- Failure and ambiguity cases intentionally have no `expected/` tree. They
  record the behavior the adapter must not silently fake.

## Layout

Each case directory contains:

- `case.json` - client id, setup mode, synthetic label, expected result,
  provenance, and the V sample it reuses;
- `before/` - a synthetic HOME tree (or, for Roo Code, HOME plus a `state/`
  placeholder for the app state root);
- `expected/` - the desired managed result for `write` cases only.

`case.json` fields:

```json
{
  "schema_version": 1,
  "synthetic": true,
  "client_id": "opencode",
  "label": "OpenCode 2.x native providers map",
  "platform": "macos",
  "scope": "native",
  "setup_mode": "automatic",
  "expected_result": "write",
  "expected_absent": [".config/opencode/opencode.jsonc"],
  "notes": "Synthetic ...",
  "provenance": {
    "reference_commit": "1e9f01c",
    "reference_path": "crates/alloto-core/src/setup/adapters/mod.rs",
    "v_sample": "scripts/client-verification/fixtures/formats/opencode.jsonc"
  },
  "reuses": ["scripts/client-verification/fixtures/formats/opencode.jsonc"]
}
```

`expected_result` is `write`, `failure`, or `ambiguous`. `failure` cases add a
`failure` object with a stable `kind`; `ambiguous` cases add an `ambiguity`
string. `expected_absent` lists paths that the desired behavior must not create
(for example the other WorkBuddy edition directory).

## Cases

| Case | Client | Result | Illustrates |
| --- | --- | --- | --- |
| `opencode-v2-native` | OpenCode | write | OpenCode 2.x `providers` native map; the legacy `provider` map is untouched; comments and a trailing comma survive |
| `opencode-json-filename` | OpenCode | write | an existing `opencode.json` is updated; `opencode.jsonc` is not created |
| `kilo-code-json-filename` | Kilo Code | write | only `kilo.json` exists; that file is updated in place and `kilo.jsonc` is not created |
| `roo-code-staged-import` | Roo Code | write | the import file is staged and the VS Code pointer is set; confirmation happens inside Roo Code, so undo only restores staged files |
| `codebuddy-available-models` | CodeBuddy | write | `availableModels` receives the Alloto ids and keeps user ids |
| `codebuddy-no-available-models` | CodeBuddy | write | an absent `availableModels` key stays absent |
| `codebuddy-strict-json` | CodeBuddy | failure | a comment makes the file invalid strict JSON; report the file and line and keep the original bytes |
| `workbuddy-global-only` | WorkBuddy | write | global edition only; the CN directory is not created |
| `workbuddy-cn-only` | WorkBuddy | write | CN edition only; the global directory is not created |
| `workbuddy-both-editions` | WorkBuddy | write | both edition directories exist without an override, so both are confirmed and both files are updated |
| `workbuddy-no-confirmed-edition` | WorkBuddy | failure | no edition folder exists and no override is set; fail closed and create neither credential destination |
| `workbuddy-edition-ambiguous` | WorkBuddy | historical | superseded preparation sample, excluded from the current contract and kept only as extra input for the adapter test; the settled batch 1 decision writes both confirmed editions |

## Scope and non-goals

- No real data, keys, login state, account names, machine paths, or client
  databases. `state/` in the Roo case is a synthetic placeholder; the real
  adapter writes the absolute app-state path.
- No pending/confirmed/undo semantics beyond staging. For Roo Code and
  Cherry Studio, Alloto can stage files or open a deep link; it cannot claim
  the client accepted the import. Undo restores the staged files only.
- No Claude Desktop third-party mode, restart proof, Cherry Studio deep-link
  confirmation, Cursor/Cline manual-page proof, WorkBuddy edition detection,
  or `/v1/models` response is represented here. V and D4 own those
  observations.
- No adapter product changes. Batch 4A/4B implements and verifies against these
  samples.
- Not duplicated here: Claude Code and Codex (batch 4A), the OpenClaw and
  Hermes Agent baselines already carried by `1e9f01c`, and the Claude Desktop,
  Cherry Studio, Cursor, and Cline mode observations owned by V/4A. This
  directory adds only the gaps the plan names for 4B.

## Check

```sh
cargo test --locked -p alloto-core --test setup_adapter_fixtures
```

The test enforces synthetic labels, registered client ids, setup-mode
consistency, result/tree consistency, strict JSON for `models.json` write
cases, V-sample reuse, and coverage of the five named gaps.
