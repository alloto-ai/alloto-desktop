# Synthetic Hermes Agent adapter fixtures

These files are synthetic before/expected samples for the Hermes Agent adapter
(official stable v1.1.1). They are not real client output, real user
configurations or real keys. Credential values are `SYNTHETIC-NOT-A-KEY` or
`SYNTHETIC-*-KEY`; endpoints use reserved `.invalid` hosts. In `expected/` the
Alloto host is written as `https://api.example.invalid/v1` so no fixture
contains a production host.

`crates/alloto-core/src/setup/adapters/hermes.rs` runs every write case through
the real planner, asserts the exact projected bytes (after substituting the
placeholder host), and asserts undo returns the exact `before` bytes.
`shared-variable-conflict`, `anchors-conflict`, `flow-conflict`,
`alias-key-conflict` and `multiline-ambiguous-conflict` are failure cases
(`Conflict`) that must leave both files untouched. `multiline-other-value` and
`multiline-fake-only` prove a line that only looks like `ALLOTO_API_KEY=...`
inside another variable's quoted multiline value stays untouched while the real
assignment is planned and undone.
