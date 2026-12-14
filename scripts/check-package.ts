import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Inspect the installed archive independently of the source checkout and npm's file list. */
export async function checkInstalledFiles(directory: string): Promise<void> {
  const paths = await readdir(directory, { recursive: true });
  assert.ok(!paths.includes('RELEASE.md'), 'RELEASE.md belongs only in the repository');
  for (const path of paths) {
    if (!path.endsWith('.js.map')) continue;
    const map = JSON.parse(await readFile(resolve(directory, path), 'utf8'));
    assert.ok(!Object.hasOwn(map, 'sourcesContent'), `Embedded source text in ${path}`);
  }
}

/** Validate npm's pack report and its matching archive. Returns the archive path. */
export async function checkPackage(reportPath: string): Promise<string> {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const pkg = JSON.parse(await readFile(resolve(root, 'package.json'), 'utf8')) as {
    name: string; version: string; files: string[];
    exports: Record<string, { import: string; types: string }>;
  };
  const reports = JSON.parse(await readFile(reportPath, 'utf8')) as Array<{
    name: string; version: string; filename: string; integrity: string; files: Array<{ path: string }>;
  }>;
  assert.equal(reports.length, 1, 'Expected one npm package');
  const pack = reports[0]!;
  assert.equal(pack.name, pkg.name);
  assert.equal(pack.version, pkg.version);
  assert.equal(pack.filename, basename(pack.filename), 'Invalid archive filename');
  assert.equal(pack.filename, pkg.name + '-' + pkg.version + '.tgz', 'Invalid archive filename');
  const archive = resolve(dirname(resolve(reportPath)), pack.filename);
  const integrity = 'sha512-' + createHash('sha512').update(await readFile(archive)).digest('base64');
  assert.equal(integrity, pack.integrity, 'Archive differs from npm pack report');
  const files = new Set(pack.files.map(file => file.path));
  assert.equal(files.size, pack.files.length, 'Duplicate file in package report');
  assert.ok(!files.has('RELEASE.md'), 'RELEASE.md belongs only in the repository');
  const documents = new Set(['package.json', 'LICENSE', 'README.md', ...pkg.files.filter(file => file.endsWith('.md'))]);
  for (const path of files) {
    assert.ok(!path.startsWith('/') && !path.split('/').includes('..'), `Invalid path: ${path}`);
    assert.ok(!path.includes('.test.') && !path.includes('/test-fixtures.'), `Unexpected test file: ${path}`);
    assert.ok(documents.has(path) || /^dist\/(?:src|adapters|testing)\/(?:[\w-]+\/)*[\w-]+\.(?:js|js\.map|d\.ts)$/.test(path),
      `Unexpected package file: ${path}`);
    if (path.endsWith('.js')) {
      assert.ok(files.has(path + '.map'), `Missing source map for ${path}`);
      assert.ok(files.has(path.slice(0, -3) + '.d.ts'), `Missing declarations for ${path}`);
    }
  }
  for (const document of documents) assert.ok(files.has(document), `Missing ${document}`);
  for (const entry of Object.values(pkg.exports)) {
    for (const target of [entry.import, entry.types]) assert.ok(files.has(target.replace(/^\.\//, '')), `Missing export: ${target}`);
  }
  return archive;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const report = process.argv[2];
  assert.ok(report, 'Usage: node scripts/check-package.ts path/to/pack.json');
  console.log(await checkPackage(report));
}
