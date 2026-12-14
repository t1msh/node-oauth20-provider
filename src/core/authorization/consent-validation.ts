import { scopes } from '../internal.ts';
import type { AuthorizationTransaction, ConsentKey, ConsentRecord } from '../types.ts';

/** Saved consent is exact for actor/client/tenant/resource and covers every requested permission. */
export function isActiveConsent(consent: ConsentRecord | null, transaction: AuthorizationTransaction,
  now: number,
): consent is ConsentRecord {
  if (consent === null) return false;
  if (consent.version !== undefined && (typeof consent.version !== 'string' || !consent.version)) return false;
  const approved = scopes(consent.scopes);
  if (consent.issuer !== transaction.issuer || consent.subjectId !== transaction.subjectId || consent.clientId !== transaction.clientId
    || consent.tenantId !== transaction.tenantId || consent.resource !== transaction.resource
    || !Number.isSafeInteger(consent.expiresAt) || consent.expiresAt <= now || consent.revokedAt !== undefined) return false;
  for (const scope of transaction.scopes) if (!approved.includes(scope)) return false;
  return true;
}

export function consentKey(transaction: AuthorizationTransaction): ConsentKey {
  return { subjectId: transaction.subjectId, clientId: transaction.clientId,
    ...(transaction.issuer === undefined ? {} : { issuer: transaction.issuer }),
    ...(transaction.tenantId === undefined ? {} : { tenantId: transaction.tenantId }), resource: transaction.resource };
}
