# downloads.json offline sample

Deterministic test data for the Desktop release rehearsal and the website download
page. Nothing here is live release data, and the tiny files under `artifacts/` stand
in for the four final installers.

- `plan.json` is a complete tag-only rehearsal plan with a `downloads` section.
- `downloads.json` is the checked-in sample generated from those staged bytes.
- `artifacts/v0.1.0/...` are the tiny stand-in installer files.

The rehearsal test runs the real generator and compares the result byte-for-byte with
`downloads.json`; drift fails the test instead of rewriting the snapshot. Regenerate
only explicitly:

```sh
python3 scripts/release/rehearse-release.py \
  --plan scripts/release/tests/fixtures/downloads-manifest/plan.json \
  --downloads-out scripts/release/tests/fixtures/downloads-manifest/downloads.json
```
