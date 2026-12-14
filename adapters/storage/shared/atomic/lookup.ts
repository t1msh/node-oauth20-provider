import type { GrantKey, OperationContext } from 'oauth20-provider/storage';
import type { ScopedRecord } from '../validation.ts';
import { decode, revokedId } from './records.ts';
import type { Connection } from './connection.ts';

export async function lookup<T extends ScopedRecord>(db: Connection, key: string, operation?: OperationContext,
  pendingOnly = false): Promise<T | null> {
  const [raw] = await db.read([key], operation);
  if (!raw) return null;
  const { record, consumed } = decode<T>(raw);
  return pendingOnly && consumed ? null : record;
}

/** Discover the grant key first, then check both records in the same snapshot. */
export async function active<T extends GrantKey & ScopedRecord>(db: Connection, key: string,
  operation?: OperationContext): Promise<T | null> {
  const [raw] = await db.read([key], operation);
  if (!raw) return null;
  const { record, consumed } = decode<T>(raw);
  if (consumed) return null;
  const [current, revoked] = await db.read([key, revokedId(record)], operation);
  return current === raw && revoked === null ? record : null;
}
