/** Parameterized statements; record values never become part of the SQL text. */
export const SQLITE_QUERIES = {
  createSchemaVersion: 'CREATE TABLE IF NOT EXISTS oauth_schema (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL)',
  selectSchemaVersion: 'SELECT version FROM oauth_schema WHERE id=1',
  insertSchemaVersion: 'INSERT INTO oauth_schema(id,version) VALUES(1,?)',
  selectRevocation: 'SELECT grant_key FROM oauth_revoked_grants WHERE grant_key=?',
  insertRevocation: 'INSERT INTO oauth_revoked_grants(grant_key,revoked_at) VALUES(?,?) ON CONFLICT(grant_key) DO NOTHING',
  insertAccess: 'INSERT INTO oauth_access_tokens(token_hash,grant_key,expires_at,data) VALUES(?,?,?,?)',
  selectAccess: `SELECT data FROM oauth_access_tokens a WHERE token_hash=?
    AND NOT EXISTS(SELECT 1 FROM oauth_revoked_grants r WHERE r.grant_key=a.grant_key)`,
  insertRefresh: 'INSERT INTO oauth_refresh_tokens(token_hash,grant_key,expires_at,family_expires_at,data) VALUES(?,?,?,?,?)',
  selectRefresh: 'SELECT data FROM oauth_refresh_tokens WHERE token_hash=?',
  selectActiveRefresh: `SELECT data FROM oauth_refresh_tokens f WHERE token_hash=? AND consumed=0
    AND NOT EXISTS(SELECT 1 FROM oauth_revoked_grants r WHERE r.grant_key=f.grant_key)`,
  selectRefreshState: 'SELECT data,consumed FROM oauth_refresh_tokens WHERE token_hash=?',
  consumeRefresh: 'UPDATE oauth_refresh_tokens SET consumed=1 WHERE token_hash=?',
  insertTransaction: 'INSERT INTO oauth_authorization_transactions(token_hash,expires_at,data) VALUES(?,?,?)',
  selectPendingTransaction: 'SELECT data FROM oauth_authorization_transactions WHERE token_hash=? AND consumed=0',
  selectTransactionState: 'SELECT data,consumed FROM oauth_authorization_transactions WHERE token_hash=?',
  consumeTransaction: 'UPDATE oauth_authorization_transactions SET consumed=1 WHERE token_hash=?',
  insertCode: 'INSERT INTO oauth_authorization_codes(token_hash,grant_key,expires_at,data) VALUES(?,?,?,?)',
  selectCode: 'SELECT data FROM oauth_authorization_codes WHERE token_hash=?',
  selectCodeState: 'SELECT data,consumed FROM oauth_authorization_codes WHERE token_hash=?',
  consumeCode: 'UPDATE oauth_authorization_codes SET consumed=1 WHERE token_hash=?',
  selectConsent: 'SELECT data FROM oauth_consents WHERE consent_key=?',
  upsertConsent: `INSERT INTO oauth_consents(consent_key,expires_at,data) VALUES(?,?,?)
    ON CONFLICT(consent_key) DO UPDATE SET expires_at=excluded.expires_at,data=excluded.data`,
  deleteExpiredAccess: 'DELETE FROM oauth_access_tokens WHERE expires_at<=?',
  deleteExpiredTransactions: 'DELETE FROM oauth_authorization_transactions WHERE expires_at<=?',
  deleteExpiredConsents: 'DELETE FROM oauth_consents WHERE expires_at<=?',
  deleteRetiredRefresh: `DELETE FROM oauth_refresh_tokens WHERE family_expires_at<=?
    AND NOT EXISTS(SELECT 1 FROM oauth_access_tokens a WHERE a.grant_key=oauth_refresh_tokens.grant_key)`,
  deleteRetiredCodes: `DELETE FROM oauth_authorization_codes WHERE expires_at<=?
    AND NOT EXISTS(SELECT 1 FROM oauth_access_tokens a WHERE a.grant_key=oauth_authorization_codes.grant_key)
    AND NOT EXISTS(SELECT 1 FROM oauth_refresh_tokens f WHERE f.grant_key=oauth_authorization_codes.grant_key)`,
  deleteRetiredRevocations: `DELETE FROM oauth_revoked_grants
    WHERE NOT EXISTS(SELECT 1 FROM oauth_access_tokens a WHERE a.grant_key=oauth_revoked_grants.grant_key)
    AND NOT EXISTS(SELECT 1 FROM oauth_refresh_tokens f WHERE f.grant_key=oauth_revoked_grants.grant_key)
    AND NOT EXISTS(SELECT 1 FROM oauth_authorization_codes c WHERE c.grant_key=oauth_revoked_grants.grant_key)`,
} as const;
