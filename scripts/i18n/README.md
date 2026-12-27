# Maintaining translations

Run these commands from the app directory with Node 20+. Use the website's normal Bun install, or run `npm ci --prefix scripts/i18n --ignore-scripts` in the desktop repository. No language service or API key is required.

## Change a message

1. Edit the English Fluent file in `src/i18n/en/` (web) or `i18n/en/` (desktop). Use a stable ID unique across modules, a complete sentence, and named variables. Attach a `#` comment directly above the message to explain where it appears and what its variables mean.
2. Run `node scripts/i18n/cli.mjs sync` to update generated types, prune obsolete reviews and see pending work. It leaves translations untouched. Use `status` for a read-only summary.
3. Run `node scripts/i18n/cli.mjs translate ja > ja.json` to prepare a local AI work packet, or `export ja` for the same delta without AI instructions. Both commands work offline. The packet includes the glossary, context, source, variables and previous translations.
4. Fill only each row's `translation` with the translated Fluent pattern after the equals sign. Leave uncertain entries as `null`. Review the changes, especially amounts, renewals, key handling and undo actions. Then run `node scripts/i18n/cli.mjs import ja.json --reviewed`. Re-export if the source, previous translation or glossary changed in the meantime.
5. Repeat for the other affected languages. Run `node scripts/i18n/cli.mjs check` and commit the FTL changes and `reviews.json` together. Keep temporary packets outside Git. A clean export has an empty `entries` list.

For direct edits, review the translated files and run `node scripts/i18n/cli.mjs approve ja message-id other-id`. Each fingerprint covers one language, source message, English context and translated value. Editing a source invalidates just that message in all languages. Changing only a translation affects just that locale. When removing a message, remove it from every locale and run `sync`.

## Add a language

In the website app run `node scripts/i18n/cli.mjs add it` (or `add it Italiano it-IT`), check the generated name, aliases and region, extend the glossary and fill the new language via the usual export/import workflow. Empty files deliberately fail the completeness check.

The website owns the language list, glossary and `common.ftl`. In the desktop repository use `node scripts/sync-locales.mjs <web-checkout> <git-rev>` to update them. Desktop translation packets only contain desktop messages.

This sync reads a committed Git snapshot from a local website checkout. It imports only the language manifest, glossary and common translations, then writes the source revision and a content digest to `i18n/shared.json`. Run `node scripts/sync-locales.mjs --check` to verify the copy without website access. Commit the lock and resources together. Normal desktop builds and CI need no website checkout or credentials.

After syncing a new locale, fill the desktop messages before building. The build generates the list of languages and embeds the Fluent resources. Run `cargo test --locked -p alloto-desktop --test localization` for static message and UI checks. Use the headless UI harness to check long labels, keyboard controls and layout in the smallest window.

## Checks

- `node --test scripts/i18n/*.test.mjs` runs the workflow tests against disposable catalogs.
- `check` requires valid Fluent messages, unique IDs, complete translations and glossary entries, matching named variables and current review fingerprints. Use `check --syntax` during initial migration to skip only review checks.
- `init` is only for starting a complete, reviewed catalog with no review file. Keep the review file tracked across updates.

On the web, `node scripts/i18n/guard.mjs` also checks static message references and rendered JSX text, including accessible labels, placeholders and template literals. The guard follows local constants and alternatives. It skips dynamic message IDs, API data and test fixtures. Narrow exceptions for product names and protocol examples are documented in the script. Run `node --test scripts/i18n/guard.test.mjs` when changing it.
