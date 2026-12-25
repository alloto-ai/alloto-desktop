# Synthetic Qwen Code adapter fixtures

These files are synthetic before/expected samples for the Qwen Code adapter
(CLI 0.31.1). They are not real client output, real user configurations or
real keys. Credential values are `SYNTHETIC-NOT-A-KEY` or `SYNTHETIC-*-KEY`;
endpoints use reserved `.invalid` hosts. In `expected/` the Alloto host is
written as `https://api.example.invalid` (with `/v1` for the OpenAI group and
without it for the Anthropic group) so no fixture contains a production host.

`crates/alloto-core/src/setup/adapters/qwen.rs` runs every `write` case through
the real planner and asserts the exact projected bytes (after substituting the
placeholder host), then asserts undo returns the exact `before` bytes.
`preview-providers` (top-level 1.x preview layout) and `broken-json` are failure
cases (`Conflict`) that must leave the file untouched.
