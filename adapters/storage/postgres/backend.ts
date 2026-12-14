import type { OperationContext } from 'oauth20-provider/storage';
import type { Backend, Change, Entry, Outcome } from '../shared/atomic/contracts.ts';
import { POSTGRES_SCHEMA, SQL } from './queries.ts';
import { transaction } from './transaction.ts';
import type { PostgresClient, PostgresStoreOptions } from './types.ts';

class Expired extends Error {}

async function readValues(client: PostgresClient, keys: string[]): Promise<(string | null)[]> {
  const { rows } = await client.query(SQL.read, [keys]);
  return rows.map(function payload(row) {
    if (row.payload !== null && typeof row.payload !== 'string') throw new TypeError('Invalid PostgreSQL payload');
    return row.payload;
  });
}

async function persist(client: PostgresClient, sql: string, entries: readonly Entry[]): Promise<void> {
  if (!entries.length) return;
  const keys: string[] = [], values: string[] = [], deadlines: number[] = [];
  for (const entry of entries) {
    keys.push(entry.key);
    values.push(entry.value);
    deadlines.push(entry.retainUntil);
  }
  await client.query(sql, [keys, values, deadlines]);
}

export function createPostgresBackend({ pool, initializeSchema = true }: PostgresStoreOptions): Backend {
  async function initialize(): Promise<void> {
    async function setup(client: PostgresClient): Promise<void> {
      if (initializeSchema) {
        await client.query(SQL.schemaLock);
        await client.query(POSTGRES_SCHEMA);
      } else await client.query(SQL.probe);
    }
    await transaction(pool, setup);
  }

  async function read(keys: string[]): Promise<(string | null)[]> {
    const client = await pool.connect();
    try { return await readValues(client, keys); }
    finally { client.release(); }
  }

  async function commit(change: Change, operation?: OperationContext): Promise<Outcome> {
    const { conditions, inserts, replacements, expiresAt } = change;
    async function apply(client: PostgresClient): Promise<Outcome> {
      const keys = [...conditions, ...inserts, ...replacements].map(item => item.key);
      await client.query(SQL.lock, [keys]);
      operation?.throwIfAborted();
      // READ COMMITTED gives this statement a fresh snapshot after lock acquisition.
      if (conditions.length) {
        const current = await readValues(client, conditions.map(condition => condition.key));
        for (const [index, condition] of conditions.entries()) {
          if (current[index] !== condition.expected) return 'conflict';
        }
      }
      await persist(client, SQL.insert, inserts);
      await persist(client, SQL.replace, replacements);
      // A slow lock or write must not permit issuance after the earliest expiry.
      if (expiresAt !== undefined) {
        const { rows } = await client.query(SQL.now);
        const now = Number(rows[0]?.now);
        if (!Number.isSafeInteger(now) || Math.max(Date.now(), now) >= expiresAt) throw new Expired();
      }
      return 'committed';
    }
    try { return await transaction(pool, apply, operation); }
    catch (error) {
      if (error instanceof Expired) return 'expired';
      throw error;
    }
  }
  return { initialize, read, commit };
}
