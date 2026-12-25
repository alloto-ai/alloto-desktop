# Synthetic omp adapter fixtures

These files are synthetic before/expected samples for the omp adapter
(v19.8.14). They are not real client output, real user configurations or real
keys. Credential values are `SYNTHETIC-NOT-A-KEY` or other `SYNTHETIC-*-KEY`
values; endpoints in `expected/` use reserved `.invalid` hosts with
`https://api.example.invalid` standing in for the Alloto host (with `/v1` for
the provider base and without it for the Claude model override), so no fixture
contains a production host.

`crates/alloto-core/src/setup/adapters/omp.rs` runs every write case through
the real planner, substitutes the placeholder host, asserts the exact
projected bytes, and asserts undo returns the exact `before` bytes.
`anchors`, `flow` and `disabled-provider` are failure cases (`Conflict`) that
must leave both files untouched and have no `expected/` tree.
