/** Credential JSON is kept as text for byte-exact conditional writes across runtimes. */
export const POSTGRES_SCHEMA = `
  CREATE TABLE IF NOT EXISTS oauth_credentials (
    id text PRIMARY KEY,
    payload text NOT NULL,
    retain_until bigint NOT NULL CHECK (retain_until > 0)
  );
  CREATE INDEX IF NOT EXISTS oauth_credentials_retention ON oauth_credentials (retain_until);
`;

const databaseTime = 'floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint';
const insert = `
  INSERT INTO oauth_credentials (id, payload, retain_until)
  SELECT * FROM unnest($1::text[], $2::text[], $3::bigint[])`;

export const SQL = {
  schemaLock: "SELECT pg_advisory_xact_lock(hashtextextended('oauth_credentials:schema', 0))",
  probe: 'SELECT id, payload, retain_until FROM oauth_credentials LIMIT 0',
  // Acquire even absent keys in a stable order. A grant marker may be inserted concurrently.
  lock: `SELECT pg_advisory_xact_lock(lock_id) FROM (
    SELECT DISTINCT hashtextextended(id, 0) AS lock_id FROM unnest($1::text[]) AS keys(id)
    ORDER BY lock_id
  ) AS ordered`,
  read: `SELECT c.payload FROM unnest($1::text[]) WITH ORDINALITY AS keys(id, position)
    LEFT JOIN oauth_credentials c ON c.id = keys.id ORDER BY keys.position`,
  insert,
  replace: insert + ' ON CONFLICT (id) DO UPDATE SET payload = excluded.payload, retain_until = excluded.retain_until',
  now: 'SELECT ' + databaseTime + ' AS now',
  prune: `DELETE FROM oauth_credentials WHERE retain_until <=
    floor(extract(epoch FROM statement_timestamp()) * 1000)::bigint`,
} as const;
