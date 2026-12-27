// Import only the public localization data from a local Git checkout. No
// private credentials, network calls, or code execution from the source tree.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { catalog, ensure, problem, read, revision, save, serializeReviews } from './i18n/catalog.mjs';

const root = 'i18n';
const lock = join(root, 'shared.json');
const type = 'common.ftl';

function snapshot(load) {
  const files = new Map();
  function file(name) {
    const contents = load(name).replaceAll('\r\n', '\n');
    files.set(name, contents);
    return contents;
  }
  const locales = JSON.parse(file('locales.json'));
  const terms = JSON.parse(file('glossary.json'));
  const tags = new Set();
  for (const { tag } of locales) {
    ensure(/^[a-zA-Z][a-zA-Z0-9-]*$/.test(tag) && new Intl.Locale(tag).toString() === tag, 'Invalid language');
    ensure(!tags.has(tag), 'Duplicate language: ' + tag);
    tags.add(tag);
    file(tag + '/' + type);
  }
  ensure(tags.has('en'), 'Missing English');
  for (const term of terms) {
    for (const tag of tags) {
      ensure(term.translations[tag]?.trim(), 'Missing ' + tag + ' glossary term: ' + term.term);
    }
  }
  const sha256 = createHash('sha256').update(JSON.stringify([...files])).digest('hex');
  return { tags, files, sha256 };
}

function local() {
  return snapshot(name => read(join(root, name)));
}

function sync(checkout, rev) {
  const git = (...args) => execFileSync('git', ['-C', checkout, ...args], { encoding: 'utf8' });
  const commit = git('rev-parse', '--verify', '--end-of-options', rev + '^{commit}').trim();
  const fromWeb = name => git('show', commit + ':apps/web/src/i18n/' + name);
  const next = snapshot(fromWeb);
  if (existsSync(lock)) {
    const current = local();
    ensure(current.sha256 === JSON.parse(read(lock)).sha256, 'Uncommitted edits to shared resources. Resolve them before syncing.');
    for (const tag of current.tags) ensure(next.tags.has(tag), 'Refusing to remove a language: ' + tag);
  }
  const temp = mkdtempSync(join(tmpdir(), 'alloto-locale-import-'));
  try {
    for (const [name, text] of next.files) save(join(temp, name), text);
    // Validate the selected data and its source review status before writing.
    const source = catalog(temp, 'en').messages;
    const webReviews = JSON.parse(fromWeb('reviews.json'));
    const reviews = JSON.parse(read(join(root, 'reviews.json')));
    const previous = catalog(root, 'en').messages;
    for (const [id, old] of previous) {
      if (old.file === type) delete reviews[id];
    }
    ensure(source.size, 'Empty shared catalog');
    for (const id of source.keys()) {
      ensure(id.startsWith('shared-') && (!previous.has(id) || previous.get(id).file === type), 'Not a shared ID: ' + id);
      reviews[id] = {};
    }
    for (const tag of next.tags) {
      const dir = join(root, tag);
      if (existsSync(dir)) ensure(lstatSync(dir).isDirectory(), 'Invalid language directory');
      if (tag === 'en') continue;
      const target = catalog(temp, tag).messages;
      ensure(target.size === source.size, 'Unexpected shared entries: ' + tag);
      for (const [id, original] of source) {
        const translated = target.get(id);
        const issue = problem(original, translated, tag, webReviews);
        ensure(!issue, tag + '/' + id + ': ' + issue);
        reviews[id][tag] = revision(original, translated, tag);
      }
    }
    for (const [name, text] of next.files) save(join(root, name), text);
    save(join(root, 'reviews.json'), serializeReviews(reviews));
    save(lock, JSON.stringify({ commit, sha256: next.sha256 }, null, 2) + '\n');
    console.log('Imported ' + next.tags.size + ' shared locales at ' + commit);
  } finally {
    rmSync(temp, { force: true, recursive: true });
  }
}

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === '--check') {
  const { commit, sha256 } = JSON.parse(read(lock));
  ensure(/^[a-f0-9]{40}$/.test(commit) && local().sha256 === sha256, 'Shared locale drift. Sync the website snapshot.');
} else if (args.length === 2) {
  sync(...args);
} else {
  throw new Error('Usage: node scripts/sync-locales.mjs <website-checkout> <revision> | --check');
}
