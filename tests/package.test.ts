import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { checkInstalledFiles, checkPackage } from '../scripts/check-package.ts';

const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')) as {
  name: string; version: string; files: string[]; exports: Record<string, { import: string; types: string }>;
};

async function fixture() {
  const dir = await mkdtemp(join(tmpdir(), 'oauth-inventory-'));
  const { name, version } = manifest;
  const filename = name + '-' + version + '.tgz';
  const archive = join(dir, filename);
  const report = join(dir, 'pack.json');
  const data = Buffer.from('archive integrity test');
  const integrity = 'sha512-' + createHash('sha512').update(data).digest('base64');
  const paths = ['package.json', 'LICENSE', ...manifest.files.filter(file => file.endsWith('.md'))];
  for (const entry of Object.values(manifest.exports)) {
    const js = entry.import.slice(2);
    paths.push(js, js + '.map', entry.types.slice(2));
  }
  await writeFile(archive, data);
  async function check(files = paths, file = filename) {
    await writeFile(report, JSON.stringify([{ name, version, filename: file, integrity, files: files.map(path => ({ path })) }]));
    return checkPackage(report);
  }
  async function cleanup() { await rm(dir, { recursive: true, force: true }); }
  return { paths, archive, check, cleanup };
}

test('release check binds the npm report to the named archive and its exact bytes', async () => {
  const f = await fixture();
  try {
    assert.equal(await f.check(), f.archive);
    await assert.rejects(f.check(f.paths, 'another.tgz'), /Invalid archive filename/);
    await assert.rejects(f.check(f.paths, '../other.tgz'), /Invalid archive filename/);
    await writeFile(f.archive, 'changed after packing');
    await assert.rejects(f.check(), /differs from npm pack report/);
  } finally { await f.cleanup(); }
});

test('release check rejects test artifacts, duplicate paths and incomplete public exports', async () => {
  const f = await fixture();
  try {
    for (const path of ['dist/examples/demo.js', 'dist/src/probe.test.js', 'dist/adapters/test-fixtures.js',
      'dist/src/../data.js', 'src/index.ts', '.npmrc', 'RELEASE.md', 'dist/src/index.js']) {
      await assert.rejects(f.check([...f.paths, path]));
    }
    const root = manifest.exports['.']!.import.slice(2);
    for (const missing of [root, root + '.map', manifest.exports['.']!.types.slice(2), 'LICENSE', 'README.md']) {
      await assert.rejects(f.check(f.paths.filter(path => path !== missing)), /Missing/);
    }
  } finally { await f.cleanup(); }
});

test('installed package keeps external maps without embedded sources or the release guide', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'oauth-installed-'));
  try {
    const dist = join(directory, 'dist', 'src');
    await mkdir(dist, { recursive: true });
    const path = join(dist, 'index.js.map');
    const map = { version: 3, sources: ['../../src/index.ts'], names: [], mappings: '' };
    await writeFile(path, JSON.stringify(map));
    await checkInstalledFiles(directory);
    await writeFile(path, JSON.stringify({ ...map, sourcesContent: ['export const demo = 1;'] }));
    await assert.rejects(checkInstalledFiles(directory), /Embedded source text/);
    await writeFile(path, JSON.stringify(map));
    await writeFile(join(directory, 'RELEASE.md'), 'Repository instructions');
    await assert.rejects(checkInstalledFiles(directory), /RELEASE\.md/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
