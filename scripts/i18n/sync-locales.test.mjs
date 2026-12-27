import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../sync-locales.mjs', import.meta.url));
const i18n = fileURLToPath(new URL('../../i18n/', import.meta.url));

test('only the reviewed public data at the pinned revision crosses repositories', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'alloto-share-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const site = join(cwd, 'web');
  const source = join(site, 'apps/web/src/i18n');
  const target = join(cwd, 'i18n');
  cpSync(i18n, target, { recursive: true });
  cpSync(i18n, source, { recursive: true });
  const git = (...args) => execFileSync('git', ['-C', site, ...args], { encoding: 'utf8' }).trim();
  const commit = () => {
    git('add', 'apps');
    return git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
      'commit-tree', git('write-tree'), '-m', 'test(i18n): fixture');
  };
  const run = (ok, ...args) => {
    const r = spawnSync(process.execPath, [script, ...args], { cwd, encoding: 'utf8' });
    assert.equal(r.status, ok ? 0 : 1, r.stderr);
    return r.stderr;
  };
  git('init', '--quiet');
  writeFileSync(join(source, 'en/private.ftl'), 'private = internal\n');
  const revision = commit();
  const en = 'en/common.ftl';
  const original = readFileSync(join(target, en), 'utf8');
  const before = readFileSync(join(target, 'reviews.json'), 'utf8');
  writeFileSync(join(source, en), original.replace(/^shared-retry = .+$/m, 'shared-retry = Try again'));
  run(true, site, revision);
  run(true, '--check');
  assert.equal(JSON.parse(readFileSync(join(target, 'shared.json'))).commit, revision);
  assert.equal(readFileSync(join(target, en), 'utf8'), original);
  assert.equal(readFileSync(join(target, 'reviews.json'), 'utf8'), before);
  assert.equal(existsSync(join(target, 'en/private.ftl')), false);
  assert.match(run(false, site, commit()), /needs review/);
  assert.equal(readFileSync(join(target, en), 'utf8'), original);
  writeFileSync(join(target, en), original + '\n# local edit\n');
  assert.match(run(false, '--check'), /drift/);
  assert.match(run(false, site, revision), /Uncommitted edits/);
});
