# Synthetic Goose adapter fixtures

These files are synthetic before/expected samples for the Goose adapter
(official stable v1.64.0). They are not real client output, real user
configurations or real keys. Credential values are `SYNTHETIC-NOT-A-KEY` or
`SYNTHETIC-*-KEY`; endpoints use reserved `.invalid` hosts. In `expected/` the
Alloto host is written as `https://api.example.invalid/v1` so no fixture
contains a production host.

`crates/alloto-core/src/setup/adapters/goose.rs` runs every write case through
the real planner and asserts the exact projected bytes, then asserts undo
returns the exact `before` bytes (or removes a provider file Alloto created).
The failure cases must return `Conflict` and leave every file untouched.
`existing-alloto` also keeps an old authorization header, tenant header, auth
command and environment key; the written `alloto.json` must contain only
Alloto's exact `Authorization: Bearer` header and no carried-over credential.

The `migrated-*` cases model Goose v1.64.0's own `migrate_provider_config`
after Alloto wrote the legacy `GOOSE_PROVIDER`/`GOOSE_MODEL` keys: it removes
comments, deletes the flat keys and `*_configured` markers, and writes
`active_provider` plus `providers` entries (using `model: ''` for non-active
providers). `migrated-structured` and `migrated-user-changes` keep the
remaining structured layout, restore the baseline provider/model there (as
the official migration would have represented the baseline), and retain
provider entries and unrelated user edits. That output already has
`active_provider` and `providers` with no flat or `*_configured` keys, so
Goose's next launch leaves it effective. `migrated-reverse-flat` has no other
structured entries, so undo returns to the flat baseline keys; Goose's next
launch migrates those keys back to the baseline provider/model. No case may
contain both layouts.
