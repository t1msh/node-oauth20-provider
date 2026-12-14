import { writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';

interface Database { exec(sql: string): void; close(): void }
interface Module {
  Database?: new (filename: string) => Database;
  DatabaseSync?: new (filename: string) => Database;
}
const [filename, readyFile] = process.argv.slice(2);
if (!filename || !readyFile) throw new Error('Missing lock worker arguments');
const specifier: string = process.versions.bun ? 'bun:sqlite' : 'node:sqlite';
const module = await import(specifier) as Module;
const Constructor = module.Database ?? module.DatabaseSync;
if (!Constructor) throw new Error('SQLite driver unavailable');
const database = new Constructor(filename);
try {
  database.exec('PRAGMA busy_timeout=5000');
  database.exec('BEGIN IMMEDIATE');
  await writeFile(readyFile, 'locked');
  await delay(500);
  database.exec('COMMIT');
} finally { database.close(); }
