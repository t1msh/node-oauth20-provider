import { response } from '../../protocol/response.ts';
import { MILLISECONDS_PER_SECOND } from '../constants.ts';
import type { HttpResponse } from '../types.ts';
import type { IssuedAccessToken } from '../runtime/contracts.ts';

/** Once a code or refresh token is consumed, response assembly must not call host hooks. */
export function tokenResponse(issued: IssuedAccessToken, refreshToken?: string, observedAt?: number): HttpResponse {
  const { record, token, startedAt } = issued;
  const elapsed = Math.max(0, performance.now() - startedAt);
  const age = Math.max(elapsed, (observedAt ?? record.issuedAt) - record.issuedAt);
  const remaining = record.expiresAt - record.issuedAt - age;
  // A committed refresh successor is the client's only way to recover after a delayed response.
  if (remaining <= 0 && !refreshToken) throw new Error('Access token expired during persistence');
  return response(200, {
    access_token: token,
    token_type: record.dpopJkt ? 'DPoP' : 'Bearer',
    ...(refreshToken === undefined ? {} : { refresh_token: refreshToken }),
    expires_in: Math.max(0, Math.ceil(remaining / MILLISECONDS_PER_SECOND)),
    scope: record.scopes.join(' '),
  });
}
