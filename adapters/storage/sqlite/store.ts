import { sqliteExtensions } from './extensions.ts';
import { createAccessTokenRepository } from './access-tokens.ts';
import { createAuthorizationRepository } from './authorization.ts';
import { createConsentRepository } from './consent.ts';
import { createSqliteConnection } from './connection.ts';
import { createMaintenanceRepository } from './maintenance.ts';
import { createRefreshRepository } from './refresh.ts';
import type { SqliteStore, SqliteStoreOptions } from './types.ts';

export type { SqliteStore, SqliteStoreOptions } from './types.ts';

/** Assemble explicit repositories over one transaction/lifecycle boundary. */
export function createSqliteStore(options: SqliteStoreOptions): SqliteStore {
  const connection = createSqliteConnection(options);
  return {
    init: connection.init,
    close: connection.close,
    ...sqliteExtensions(connection),
    ...createAccessTokenRepository(connection),
    ...createAuthorizationRepository(connection),
    ...createRefreshRepository(connection),
    ...createConsentRepository(connection),
    ...createMaintenanceRepository(connection),
  };
}
