import { SQLITE_SCHEMA_VERSION } from './constants.ts';
import { SQLITE_QUERIES } from './queries.ts';
import type { SqliteDatabase } from './types.ts';

const TABLES_AND_INDEXES = `
  CREATE TABLE IF NOT EXISTS oauth_extensions (id TEXT PRIMARY KEY, data TEXT NOT NULL, retain_until INTEGER NOT NULL);
  CREATE INDEX IF NOT EXISTS oauth_extensions_expiry ON oauth_extensions(retain_until);
  CREATE TABLE IF NOT EXISTS oauth_access_tokens (
    token_hash TEXT PRIMARY KEY, grant_key TEXT NOT NULL, expires_at INTEGER NOT NULL, data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_authorization_transactions (
    token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1)), data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
    token_hash TEXT PRIMARY KEY, grant_key TEXT NOT NULL, expires_at INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1)), data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash TEXT PRIMARY KEY, grant_key TEXT NOT NULL, expires_at INTEGER NOT NULL, family_expires_at INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1)), data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_revoked_grants (grant_key TEXT PRIMARY KEY, revoked_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_consents (consent_key TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, data TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS oauth_access_grant ON oauth_access_tokens(grant_key);
  CREATE INDEX IF NOT EXISTS oauth_refresh_grant ON oauth_refresh_tokens(grant_key);
  CREATE INDEX IF NOT EXISTS oauth_codes_grant ON oauth_authorization_codes(grant_key);
  CREATE INDEX IF NOT EXISTS oauth_access_expiry ON oauth_access_tokens(expires_at);
  CREATE INDEX IF NOT EXISTS oauth_refresh_expiry ON oauth_refresh_tokens(family_expires_at);
`;

/** Refuse unknown schemas instead of silently reading records under the wrong contract. */
export function ensureSqliteSchema(database: SqliteDatabase): void {
  database.exec(SQLITE_QUERIES.createSchemaVersion);
  const schema = database.prepare(SQLITE_QUERIES.selectSchemaVersion).get();
  if (schema && schema.version !== SQLITE_SCHEMA_VERSION) throw new Error('Unsupported OAuth SQLite schema version');
  database.exec(TABLES_AND_INDEXES);
  if (!schema) database.prepare(SQLITE_QUERIES.insertSchemaVersion).run(SQLITE_SCHEMA_VERSION);
}
