import { OAuthError } from '../errors.ts';
import { clientSnapshot, hash } from '../internal.ts';
import { validateClientGrant, validateClientScopes } from '../token/validation.ts';
import { permits } from '../resources.ts';
import type { RequestExecution } from '../runtime/contracts.ts';
import type { AuthorizationIdentity, Client, DeviceRecord } from '../types.ts';
import { CODE_ALPHABET, DEVICE_GRANT } from './constants.ts';

export function userDigest(code: string): string {
  if (typeof code !== 'string' || code.length > 32) throw new OAuthError('invalid_request');
  const normalized = code.toUpperCase().replace(/[- ]/g, '');
  if (normalized.length !== 8 || [...normalized].some(letter => !CODE_ALPHABET.includes(letter))) {
    throw new OAuthError('invalid_request');
  }
  return hash(normalized);
}

export function isLiveDevice(record: DeviceRecord, now: number): boolean {
  return Number.isSafeInteger(record.issuedAt) && Number.isSafeInteger(record.expiresAt)
    && record.issuedAt <= now && now < record.expiresAt;
}

export function sameServer(execution: RequestExecution, record: DeviceRecord): boolean {
  return record.issuer === execution.configuration.issuer && record.tenantId === execution.context.tenantId;
}

/** Never expose the device credential or its digest to the browser. Bind the form to the logged-in session. */
export function confirmation(record: DeviceRecord, actor: AuthorizationIdentity): string {
  return hash(JSON.stringify([record.deviceHash, record.userCodeHash, actor.subjectId, actor.sessionId]));
}

export async function currentClient(execution: RequestExecution, record: DeviceRecord): Promise<Client> {
  const found = await execution.options.clients.findClient(record.clientId, execution.context);
  if (!found || found.id !== record.clientId || found.tenantId !== record.tenantId) throw new OAuthError('invalid_client');
  const client = clientSnapshot(found);
  validateClientGrant(client, DEVICE_GRANT);
  validateClientScopes(client, record.scopes);
  if (!permits(execution.configuration, client, record.resource)) throw new OAuthError('invalid_target');
  return client;
}
