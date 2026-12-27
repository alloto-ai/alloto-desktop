import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
const english = '## Quota\n\n# $count is the number of clients\nclients = { $count } clients\n# API credential\nkey = Key\n';
const german = '# Keep this comment\nclients = { $count ->\n    [one] Ein Client\n   *[other] { $count } Clients\n    }\nkey = Schlüssel\n';

function fixture(t, web = false) {
  const cwd = mkdtempSync(join(tmpdir(), 'alloto-i18n-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const root = join(cwd, web ? 'src/i18n' : 'i18n');
  const read = (file) => readFileSync(join(root, file), 'utf8');
  const write = (file, content) => writeFileSync(join(root, file), content);
  const locales = ['en', 'de'].map(tag => ({
    tag, id: tag, path: tag === 'en' ? '' : tag, region: tag, name: tag, aliases: [tag],
  }));
  for (const { tag } of locales) mkdirSync(join(root, tag), { recursive: true });
  write('locales.json', JSON.stringify(locales));
  write('glossary.json', JSON.stringify([{ term: 'Key', context: 'API', translations: { en: 'Key', de: 'Schlüssel' } }]));
  if (web) write('locale-id.ts', "export type LocaleId = 'en' | 'de';\n");
  write('en/account.ftl', english);
  write('de/account.ftl', german);

  const command = (success, ...args) => {
    const result = spawnSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8' });
    assert.equal(result.status, success ? 0 : 1, [args.join(' '), result.stderr, result.stdout].join('\n'));
    return success ? result.stdout : result.stderr;
  };
  const ok = (...args) => command(true, ...args);
  const fail = (...args) => command(false, ...args);
  const packet = (tag = 'de') => JSON.parse(ok('export', tag));
  const submit = (data, invoke = ok) => {
    write('changes.json', JSON.stringify(data));
    return invoke('import', join(root, 'changes.json'), '--reviewed');
  };
  return { ok, fail, packet, submit, read, write };
}

test('changing a single message or context exports only its delta and preserves other content', t => {
  const { ok, fail, packet, submit, read, write } = fixture(t);
  assert.match(fail('check'), /review/i);
  ok('init');
  ok('check');
  assert.deepEqual(packet().entries, []);
  assert.match(fail('init'), /already/i);
  write('en/account.ftl', english.replace('API credential', 'Current secret'));
  ok('sync');
  assert.match(fail('check'), /key/);
  const delta = JSON.parse(ok('translate', 'de'));
  assert.equal(delta.entries.length, 1);
  assert.equal(delta.entries[0].id, 'key');
  assert.equal(delta.entries[0].previous, 'Schlüssel');
  assert.match(delta.entries[0].context, /Current secret/);
  assert.match(delta.instructions, /translation/);
  assert.equal(delta.glossary[0].term, 'Key');
  assert.match(fail('import', 'example.json'), /reviewed/);
  delta.entries[0].translation = 'API-Schlüssel';
  submit(delta);
  assert.equal(read('de/account.ftl'), german.replace('Schlüssel', 'API-Schlüssel'));
  ok('check');
  assert.deepEqual(packet().entries, []);
  assert.match(submit(delta, fail), /stale|reviewed/);
  write('en/account.ftl', english.replace('API credential', 'Current secret').replace('clients =', 'clients = Active'));
  assert.deepEqual(packet().entries.map(row => row.id), ['clients']);
});

test('an old packet cannot overwrite a newer translation or source, even during a partial review', t => {
  const { ok, fail, packet, submit, read, write } = fixture(t);
  ok('init');
  write('en/account.ftl', english.replace('Key', 'API key'));
  const delta = packet();
  delta.entries[0].translation = 'Alter Schlüssel';
  write('en/account.ftl', english.replace('Key', 'New key'));
  assert.match(submit(delta, fail), /stale/);
  const newer = packet();
  newer.entries[0].translation = 'Neuer Schlüssel';
  write('de/account.ftl', german.replace('Schlüssel', 'Aktueller Schlüssel'));
  assert.match(submit(newer, fail), /stale/);
  assert.match(read('de/account.ftl'), /Aktueller Schlüssel/);
  ok('approve', 'de', 'key');
  ok('check');
  assert.deepEqual(packet().entries, []);
});

test('invalid imports reject the entire batch, valid partial imports keep the other entries open', t => {
  const { ok, fail, packet, submit, read, write } = fixture(t);
  ok('init');
  const initialReviews = read('reviews.json');
  write('en/account.ftl', english + 'retry = Retry\namount = { $usd } USD\n');
  const delta = packet();
  const retry = delta.entries.find(row => row.id === 'retry');
  const amount = delta.entries.find(row => row.id === 'amount');
  assert.deepEqual(amount.variables, ['usd']);
  retry.translation = 'Erneut versuchen';
  for (const invalid of ['{ $eur }', '{ $usd }\ninjected = Danger', '{ $usd', '', '{ "" }']) {
    amount.translation = invalid;
    submit(delta, fail);
    assert.equal(read('de/account.ftl'), german);
    assert.equal(read('reviews.json'), initialReviews);
  }
  amount.translation = null;
  submit(delta);
  assert.match(fail('check'), /amount/);
  const rest = packet();
  assert.deepEqual(rest.entries.map(row => row.id), ['amount']);
  rest.entries[0].translation = '{ $usd } USD';
  submit(rest);
  ok('check');
});

test('source deletions require explicit removal of orphan translations before synchronization', t => {
  const { ok, fail, read, write } = fixture(t);
  ok('init');
  write('en/account.ftl', english.split('# API')[0]);
  assert.match(fail('check'), /key/);
  write('de/account.ftl', german.split('key =')[0]);
  ok('sync');
  assert.doesNotMatch(read('reviews.json'), /"key"/);
  ok('check');
});

test('check rejects junk, duplicate IDs across files, and parameter drift even in nested variants', t => {
  const { ok, fail, write } = fixture(t);
  ok('check', '--syntax');
  write('de/account.ftl', german + 'invalid = {\n');
  assert.match(fail('check', '--syntax'), /de\/account.ftl.*E\d+/);
  write('de/account.ftl', german.replace('[one] Ein', '[one] { $unexpected } Ein'));
  assert.match(fail('check', '--syntax'), /unexpected/);
  write('de/account.ftl', german);
  write('en/duplicate.ftl', 'clients = Duplicate\n');
  assert.match(fail('check', '--syntax'), /duplicate.*clients/i);
});

test('adding a locale updates the manifest and web type but never marks untranslated English as done', t => {
  const { ok, fail, packet, submit, read, write } = fixture(t, true);
  ok('init');
  fail('add', '../oops');
  fail('add', 'DE');
  ok('add', 'it');
  const before = read('locales.json');
  assert.equal(JSON.parse(before).at(-1).name, 'Italiano');
  assert.match(read('locale-id.ts'), /'it'/);
  assert.match(fail('check'), /it/);
  const list = packet('it');
  assert.equal(list.entries.length, 2);
  for (const row of list.entries) {
    assert.equal(row.previous, null);
    row.translation = row.id === 'clients' ? '{ $count } client' : 'Chiave';
  }
  submit(list);
  assert.match(fail('check'), /it glossary/);
  const glossary = JSON.parse(read('glossary.json'));
  glossary[0].translations.it = 'Chiave';
  write('glossary.json', JSON.stringify(glossary));
  ok('check');
  assert.match(ok('status'), /it.*2\/2/);
  fail('add', 'it');
  assert.equal(read('locales.json'), before);
});

test('desktop imports cannot overwrite the website-owned common module', t => {
  const { ok, fail, packet, read, write, submit } = fixture(t);
  write('en/common.ftl', 'shared-key = Key\n');
  write('de/common.ftl', 'shared-key = Schlüssel\n');
  ok('init');
  assert.match(fail('add', 'ja'), /sync-locales/);
  write('en/common.ftl', 'shared-key = API key\n');
  assert.match(fail('check'), /sync-locales/);
  const delta = packet();
  assert.deepEqual(delta.entries, []);
  delta.entries.push({ id: 'shared-key', translation: 'Alter Schlüssel' });
  submit(delta, fail);
  assert.equal(read('de/common.ftl'), 'shared-key = Schlüssel\n');
  write('de/common.ftl', 'shared-key = API-Schlüssel\n');
  ok('approve', 'de', 'shared-key');
  ok('check');
});

test('a path supplied by a translation file is never used as a write destination', t => {
  const { ok, fail, packet, read, write, submit } = fixture(t);
  ok('init');
  write('en/account.ftl', english + 'retry = Retry\n');
  const delta = packet();
  delta.entries[0].file = '../locales.json';
  delta.entries[0].translation = 'Wiederholen';
  const before = read('locales.json');
  submit(delta, fail);
  assert.equal(read('locales.json'), before);
  assert.equal(read('de/account.ftl'), german);
});

test('does not invalidate reviews on a CRLF checkout and reads packet paths with spaces', t => {
  const { ok, packet, read, write } = fixture(t, true);
  ok('sync');
  ok('init');
  const original = read('reviews.json');
  for (const file of ['en/account.ftl', 'de/account.ftl', 'locale-id.ts', 'reviews.json']) {
    write(file, read(file).replaceAll('\n', '\r\n'));
  }
  ok('check');
  assert.deepEqual(packet().entries, []);
  assert.equal(read('reviews.json').replaceAll('\r\n', '\n'), original);
  write('en/account.ftl', english.replace('Key', 'Access key').replaceAll('\n', '\r\n'));
  const delta = packet();
  delta.entries[0].translation = 'Zugriffsschlüssel';
  write('German translation.json', JSON.stringify(delta, null, 2).replaceAll('\n', '\r\n'));
  ok('import', 'src/i18n/German translation.json', '--reviewed');
  ok('check');
});

test('glossary omissions block initialization, and changes to source context or glossary invalidate packets', t => {
  const { ok, fail, packet, submit, read, write } = fixture(t);
  const glossary = JSON.parse(read('glossary.json'));
  glossary[0].translations.de = '   ';
  write('glossary.json', JSON.stringify(glossary));
  assert.match(fail('init'), /de glossary.*Key/);
  glossary[0].translations.de = 'Schlüssel';
  write('glossary.json', JSON.stringify(glossary));
  ok('init');
  write('en/account.ftl', english.replace('API credential', 'Login credential'));
  const original = packet();
  original.entries[0].translation = 'Anmeldeschlüssel';
  write('en/account.ftl', english.replace('API credential', 'Access credential'));
  assert.match(submit(original, fail), /stale/);
  const next = packet();
  next.entries[0].translation = 'Zugriffsschlüssel';
  glossary[0].context = 'API token';
  write('glossary.json', JSON.stringify(glossary));
  assert.match(submit(next, fail), /Glossary changed/);
  assert.equal(read('de/account.ftl'), german);
});
