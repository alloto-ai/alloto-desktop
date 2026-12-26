# Synthetic ZCode adapter fixtures

These are synthetic before/expected samples for the ZCode adapter (official
ZCode v4.0.0 schema and encoder order). They are not real client output, real
user configurations or real keys. Credential values are synthetic strings and
unrelated endpoints use the reserved `.invalid` host.

The shell is the strict v4.0.0 `provider_config.json` shape: `schemaVersion` is
the literal 1, `config` holds only the four official members,
`providerConfigRules.providerRules` is an array, and `modelConfigRules` carries
both `providerModelRules` and `manualProviderModelRules`. The Alloto entry is
rendered in the official encoder key order. `invalid-*` cases, BOM and an
Alloto entry Alloto did not write are refused as `Conflict` and must leave the
file byte-for-byte untouched.

`edited-whitespace`, `edited-crlf` and `edited-final-newline` hold the live
`applied/` bytes after a user edit that changed only indentation, line endings
or the final newline, plus the exact `expected/` bytes Undo must leave. Only
the exact originally applied bytes may return the recorded baseline; every
later edit is undone by splicing only Alloto's owned entry and its own
separator out of the live bytes. `official-minified/expected` is the official
minified input after Alloto's entry is added: restoring those untouched bytes
returns the no-final-newline `before` bytes exactly.

`crates/alloto-core/src/setup/adapters/zcode/tests.rs` runs every case through
the real planner and asserts exact untouched undo and later-edit preservation.
