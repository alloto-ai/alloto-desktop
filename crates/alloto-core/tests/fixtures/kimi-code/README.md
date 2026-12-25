# Synthetic Kimi Code adapter fixtures

These files are synthetic before/expected samples for the Kimi Code adapter
(CLI 2.11.0). They are not real client output, real user configurations or
real keys. Credential values are `SYNTHETIC-NOT-A-KEY` or `SYNTHETIC-*-KEY`;
endpoints use the reserved `.invalid` host. In `expected/` the Alloto host is
written as `https://api.example.invalid` (and `/v1` for the OpenAI protocols)
so no fixture contains a production host.

`crates/alloto-core/src/setup/adapters/kimi.rs` runs each `write` case through
the real planner and asserts the exact projected bytes, then asserts undo
returns the exact `before` bytes. `broken-reference` and `invalid-toml` are
failure cases (`Conflict`; an existing malformed configuration is refused with
nothing changed) that must leave the file untouched.
