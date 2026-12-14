import type { OperationContext } from 'oauth20-provider/storage';
import { MAX_TIMEOUT_MS } from '../../../src/core/constants.ts';
import type { PostgresClient, PostgresPool } from './types.ts';

interface Transaction<T> { (client: PostgresClient): Promise<T> }

/** Hold one checked-out connection from BEGIN through COMMIT or ROLLBACK. */
export async function transaction<T>(pool: PostgresPool, action: Transaction<T>,
  operation?: OperationContext): Promise<T> {
  operation?.throwIfAborted();
  const client = await pool.connect();
  let destroy = false;
  try {
    operation?.throwIfAborted();
    await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    if (operation) {
      const remaining = Math.max(1, Math.min(MAX_TIMEOUT_MS, Math.ceil(operation.deadlineAt - Date.now())));
      await client.query("SELECT set_config('statement_timeout', $1, true)", [String(remaining)]);
    }
    const result = await action(client);
    operation?.throwIfAborted();
    await client.query('COMMIT');
    return result;
  } catch (error) {
    try { await client.query('ROLLBACK'); }
    catch { destroy = true; }
    throw error;
  } finally { client.release(destroy); }
}
