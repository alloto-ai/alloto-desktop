# Inert updater fixtures

Everything in this directory is test-only. The public key and signatures were
made with a public constant seed in `../tests/support/mod.rs`; they must never
be used to sign a real release or configured as a production key.

- `sample-envelope.json` — a signed envelope pointing at the payload below
- `sample-payload.json` — the exact signed payload bytes
- `sample-artifact.bin` — the exact bytes covered by the artifact signatures
- `test-public-key.txt` — standard-base64 inert Ed25519 public key

`tests/fixtures.rs` verifies these files end to end on every test run.

Regenerate after an intentional wire-format change:

```sh
cargo test --offline --test fixtures -- --ignored regenerate_inert_fixtures
```

See `../WIRE_FORMAT.md` for the contract.
