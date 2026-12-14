import { createHash, randomUUID } from 'node:crypto';
import type { AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction, RefreshTokenRecord } from 'oauth20-provider/storage';

export function uniqueHash(): string {
  return createHash('sha256').update(randomUUID()).digest('hex');
}

/** Use distinct opaque keys even if a test database is reused across runs. */
export function records() {
  const now = Date.now();
  const authority = {
    clientId: 'contract-client', subjectId: 'contract-user', tenantId: 'contract-tenant',
    scopes: ['read'], resource: 'urn:contract', issuedAt: now,
  };
  const transaction: AuthorizationTransaction = {
    ...authority, transactionHash: uniqueHash(), sessionHash: uniqueHash(), csrfHash: uniqueHash(),
    version: randomUUID(), redirectUri: 'https://client.example/callback',
    codeChallenge: Buffer.from(uniqueHash(), 'hex').toString('base64url'), expiresAt: now + 300_000,
  };
  const grant = { ...authority, grantId: randomUUID() };
  const code: AuthorizationCodeRecord = {
    ...grant, version: randomUUID(), codeHash: uniqueHash(), expiresAt: now + 60_000,
    redirectUri: transaction.redirectUri, codeChallenge: transaction.codeChallenge,
  };
  const access: AccessTokenRecord = { ...grant, tokenHash: uniqueHash(), expiresAt: now + 120_000 };
  const refresh: RefreshTokenRecord = {
    ...grant, tokenHash: uniqueHash(), version: randomUUID(), expiresAt: now + 600_000, familyExpiresAt: now + 900_000,
  };
  return { now, transaction, code, access, refresh };
}
