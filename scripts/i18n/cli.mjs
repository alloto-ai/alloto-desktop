import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { catalog, digest, ensure, problem, read, revision, save, serializeReviews, validatePattern } from './catalog.mjs';

const usage = `Usage: node scripts/i18n/cli.mjs
  status | sync | init | check [--syntax]
  add TAG [NATIVE_NAME] [REGION]
  export TAG | translate TAG
  import FILE --reviewed
  approve TAG ID [ID ...]`;
const sharedHelp = 'Sync from the website with node scripts/sync-locales.mjs <web-checkout> <git-rev>';
const web = existsSync('src/i18n/locales.json');
const root = web ? 'src/i18n' : 'i18n';
const manifest = join(root, 'locales.json');
const glossaryFile = join(root, 'glossary.json');
const reviewFile = join(root, 'reviews.json');
const typeFile = join(root, 'locale-id.ts');

function validateLocales(locales) {
  ensure(Array.isArray(locales) && locales.some(item => item.tag === 'en'), 'Missing English source locale');
  for (const { tag, id, path, name, region, aliases } of locales) {
    ensure(typeof tag === 'string' && new Intl.Locale(tag).toString() === tag, 'Invalid locale tag');
    ensure(/^[a-zA-Z][a-zA-Z0-9-]*$/.test(id) && typeof id === 'string', `Invalid ID for ${tag}`);
    ensure(tag === 'en' ? path === '' : /^[a-z0-9-]+$/.test(path) && typeof path === 'string', `Invalid path for ${tag}`);
    ensure(typeof name === 'string' && name.trim() && new Intl.Locale(region), `Expected name and region for ${tag}`);
    ensure(Array.isArray(aliases) && aliases.includes(tag), `Missing alias for ${tag}`);
  }
  for (const field of ['tag', 'id', 'path', 'aliases']) {
    const values = locales.flatMap(locale => locale[field]).map(value => value.toLowerCase());
    ensure(values.length === new Set(values).size, `Duplicate locale ${field}`);
  }
}

function validateGlossary(locales) {
  const glossary = JSON.parse(read(glossaryFile));
  ensure(Array.isArray(glossary) && glossary.length, 'Expected terms in glossary.json');
  const known = new Set();
  for (const { term, context, translations } of glossary) {
    ensure(typeof term === 'string' && term.trim() && typeof context === 'string' && context.trim(),
      'Glossary entries need a term and context');
    const key = JSON.stringify([term, context]);
    ensure(!known.has(key), `Duplicate glossary term and context: ${term}`);
    known.add(key);
    for (const { tag } of locales) {
      const value = translations?.[tag];
      ensure(typeof value === 'string' && value.trim(), `Missing ${tag} glossary translation for ${term}`);
    }
  }
}

function typeDeclaration(locales) {
  return `export type LocaleId = ${locales.map(({ id }) => `'${id}'`).join(' | ')};\n`;
}

function add(locales, tag, label, region) {
  ensure(web, sharedHelp);
  const locale = new Intl.Locale(tag);
  const country = locale.maximize().region;
  const name = label ?? new Intl.DisplayNames([tag], { type: 'language' }).of(tag);
  locales.push({
    tag, id: tag, path: tag.toLowerCase(),
    name: label ?? name[0].toLocaleUpperCase(tag) + name.slice(1),
    region: region ?? (country && !locale.region ? `${tag}-${country}` : tag), aliases: [tag],
  });
  validateLocales(locales);
  ensure(!existsSync(join(root, tag)), `Locale directory already exists: ${tag}`);
  const { files } = catalog(root, 'en');
  ensure(files.size, 'No source files found');
  for (const file of files.keys()) save(join(root, tag, file), '');
  save(manifest, '[\n' + locales.map(item => '  ' + JSON.stringify(item)).join(',\n') + '\n]\n');
  save(typeFile, typeDeclaration(locales));
  console.log(`Added ${tag}. Run export ${tag} to translate the new locale.`);
}

function inspect(tags, source, reviews, command, syntaxOnly) {
  const errors = [];
  const known = new Set();
  const checkReviews = command !== 'init' && !syntaxOnly;
  for (const tag of tags) {
    const { messages } = catalog(root, tag);
    let done = 0;
    for (const [id, original] of source) {
      const target = messages.get(id);
      const issue = problem(original, target, tag, checkReviews ? reviews : null);
      if (issue) {
        const help = !web && original.file === 'common.ftl' ? `. ${sharedHelp}` : '';
        errors.push(`${tag}/${original.file} ${id}: ${issue}${help}`);
        continue;
      }
      done++;
      if (command === 'init') (reviews[id] ??= {})[tag] = revision(original, target, tag);
    }
    for (const [id, { file }] of messages) {
      known.add(id);
      if (!source.has(id)) errors.push(`${tag}/${file}: obsolete message ${id}`);
    }
    console.log(`${tag}: ${done}/${source.size}`);
  }
  for (const id of Object.keys(reviews)) {
    if (source.has(id)) continue;
    if (command === 'sync' && !known.has(id)) delete reviews[id];
    else errors.push(`Obsolete review: ${id}. Remove translated entries and run sync.`);
  }
  if (errors.length) {
    console.error(errors.slice(0, 25).join('\n'));
    if (errors.length > 25) console.error(`... ${errors.length - 25} more. Run export TAG for the full delta.`);
    if (command === 'init' || command === 'check') throw new Error(`${errors.length} localization issue(s)`);
  }
  if (command === 'init' || (command === 'sync' && existsSync(reviewFile))) save(reviewFile, serializeReviews(reviews));
}

function pending(tag, source, messages, reviews, glossary) {
  const rows = new Map();
  for (const [id, original] of source) {
    const { file, context, variables, text } = original;
    if (!web && file === 'common.ftl') continue;
    const target = messages.get(id);
    const reason = problem(original, target, tag, reviews);
    if (!reason) continue;
    ensure(!target || file === target.file, `Move ${id} to ${file} before translating`);
    rows.set(id, {
      id, file, context, variables, source: text, previous: target?.text ?? null,
      reason, revision: digest(revision(original, target, tag), reviews[id]?.[tag], glossary),
      translation: null,
    });
  }
  return rows;
}

function apply(packet, pendingRows, source, target, reviews) {
  const { tag, entries } = packet;
  const edits = new Map();
  ensure(Array.isArray(entries), 'Invalid translations');
  // Resolve all files and positions from the live catalog. Never trust a path from a packet.
  for (const row of entries) {
    if (row.translation === null) continue;
    const expected = pendingRows.get(row.id);
    ensure(expected && isDeepStrictEqual({ ...row, translation: null }, expected),
      `Rejected stale, duplicate or already reviewed entry ${row.id}. Export again.`);
    pendingRows.delete(row.id);
    validatePattern(source.get(row.id), row.translation);
    const current = target.messages.get(row.id);
    const file = expected.file;
    if (!edits.has(file)) edits.set(file, []);
    edits.get(file).push({ id: row.id, current, text: row.translation });
  }
  ensure(edits.size, 'No reviewed translations to import');
  // Validate the whole batch before the first write. Splice from the end so comments,
  // spacing, and unchanged entries stay untouched and offsets remain valid.
  const updates = new Map();
  for (const [file, changes] of edits) {
    let contents = target.files.get(file) ?? '';
    for (const { current, text, id } of changes.sort((a, b) => (b.current?.start ?? -1) - (a.current?.start ?? -1))) {
      if (current) contents = contents.slice(0, current.start) + text + contents.slice(current.end);
      else contents += (contents && !contents.endsWith('\n') ? '\n' : '') + `${id} = ${text}\n`;
      (reviews[id] ??= {})[tag] = revision(source.get(id), { text }, tag);
    }
    updates.set(join(root, tag, file), contents);
  }
  for (const [path, contents] of updates) save(path, contents);
  save(reviewFile, serializeReviews(reviews));
}

function main([command, arg, ...rest]) {
  if (!command || command === '--help') return console.log(usage);
  ensure(existsSync(manifest), 'Run in apps/web or the desktop repository root');
  const locales = JSON.parse(read(manifest));
  validateLocales(locales);
  if (command === 'add') {
    ensure(arg && rest.length <= 2, usage);
    return add(locales, arg, ...rest);
  }
  const tags = locales.map(({ tag }) => tag).filter(tag => tag !== 'en');
  const source = catalog(root, 'en').messages;
  ensure(source.size && tags.length, 'Missing source messages or target languages');
  const reviews = Object.create(null);
  if (existsSync(reviewFile)) {
    ensure(command !== 'init', 'Reviews already initialized. Use sync and approve for changes.');
    Object.assign(reviews, JSON.parse(read(reviewFile)));
  }

  if (['init', 'check', 'sync', 'status'].includes(command)) {
    const syntaxOnly = command === 'check' && arg === '--syntax';
    ensure(!rest.length && (!arg || syntaxOnly), usage);
    if (command === 'init' || command === 'check') validateGlossary(locales);
    if (web && command === 'sync') save(typeFile, typeDeclaration(locales));
    if (web && command === 'check') ensure(read(typeFile) === typeDeclaration(locales), 'Run sync to update locale-id.ts');
    return inspect(tags, source, reviews, command, syntaxOnly);
  }

  ensure(['approve', 'export', 'translate', 'import'].includes(command) && arg, usage);
  let packet;
  if (command === 'import') {
    ensure(rest.length === 1 && rest[0] === '--reviewed', 'Use import FILE --reviewed after checking the translations');
    packet = JSON.parse(read(arg));
    ensure(packet.version === 1 && packet.product === (web ? 'web' : 'desktop'), 'Wrong product or packet version');
  }
  const tag = packet ? packet.tag : arg;
  ensure(tags.includes(tag), `Unknown target locale: ${tag}`);
  const target = catalog(root, tag);
  if (command === 'approve') {
    ensure(rest.length, usage);
    for (const id of rest) {
      const original = source.get(id);
      const translated = target.messages.get(id);
      ensure(original, `Unknown source message: ${id}`);
      const error = problem(original, translated, tag);
      ensure(!error, `${id}: ${error}`);
      (reviews[id] ??= {})[tag] = revision(original, translated, tag);
    }
    return save(reviewFile, serializeReviews(reviews));
  }
  const glossary = JSON.parse(read(glossaryFile));
  const rows = pending(tag, source, target.messages, reviews, digest(glossary));
  if (packet) {
    ensure(isDeepStrictEqual(packet.glossary, glossary), 'Glossary changed. Export again.');
    return apply(packet, rows, source, target, reviews);
  }
  ensure(!rest.length, usage);
  const instructions = command === 'translate'
    ? 'Fill only translation with a Fluent pattern for the target language. Use the context and glossary. Preserve variables, product names, amounts, and code. Keep a good previous translation if still accurate. Leave uncertain entries null for review.'
    : undefined;
  console.log(JSON.stringify({
    version: 1, product: web ? 'web' : 'desktop', tag, instructions, glossary, entries: [...rows.values()],
  }, null, 2));
}

try {
  main(process.argv.slice(2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
