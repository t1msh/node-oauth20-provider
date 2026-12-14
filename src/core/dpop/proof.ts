import { header } from '../../protocol/request.ts';
import { OAuthError } from '../errors.ts';
import { hash } from '../crypto.ts';
import type { RequestExecution } from '../runtime/contracts.ts';
import type { Client, HttpHeaders } from '../types.ts';
import { digest, isDigest, signedProof } from './signature.ts';

interface ProofTarget {
  readonly method: string;
  readonly url: string;
  readonly access?: { readonly token: string; readonly jkt: string };
}

export function authorizationThumbprint(params: URLSearchParams, enabled: boolean): string | undefined {
  const value = params.get('dpop_jkt');
  if (value === null) return undefined;
  if (!enabled || !isDigest(value)) throw new OAuthError('invalid_request');
  return value;
}

/** Ignore query and fragment on the actual request. A proof must omit both. */
function targetUri(value: string): string {
  try {
    if (!/^https:\/\/[^/]/i.test(value) || /[\s\\]/.test(value)) throw new Error();
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password) throw new Error();
    return url.origin + url.pathname;
  } catch { throw new OAuthError('invalid_dpop_proof'); }
}

export function proofHeader(headers: HttpHeaders): string | undefined {
  try { return header(headers, 'dpop'); }
  catch { throw new OAuthError('invalid_dpop_proof'); }
}

export async function verifyProof(execution: RequestExecution, raw: string, target: ProofTarget): Promise<string> {
  const config = execution.configuration.dpop;
  if (!config) throw new OAuthError('invalid_dpop_proof');
  const { claims, jkt } = signedProof(raw);
  const { jti, htm, htu, iat } = claims;
  if (typeof jti !== 'string' || !jti.trim() || jti.length > 256 || htm !== target.method
    || typeof htu !== 'string' || /[?#\s\\]/.test(htu) || targetUri(htu) !== targetUri(target.url)) {
    throw new OAuthError('invalid_dpop_proof');
  }
  const now = execution.clock.now();
  // iat is in seconds. Allow a small positive clock skew and retain jti through its entire window.
  if (typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat * 1000 > now + 5000
    || (iat + config.maxAge) * 1000 <= now) throw new OAuthError('invalid_dpop_proof');
  if (target.access && (target.access.jkt !== jkt || claims.ath !== digest(target.access.token))) {
    throw new OAuthError('invalid_dpop_proof');
  }
  const id = hash(JSON.stringify([jkt, jti]));
  const { store, maxAge } = config;
  const expiresAt = (iat + maxAge) * 1000;
  function claim() {
    return store.claimDPoPProof(id, expiresAt, now, execution.scope.context);
  }
  if (await execution.storage.write(claim) !== true || execution.clock.now() >= expiresAt) throw new OAuthError('invalid_dpop_proof');
  return jkt;
}

export async function tokenProof(execution: RequestExecution, headers: HttpHeaders, client: Client): Promise<string | undefined> {
  const config = execution.configuration.dpop;
  const raw = proofHeader(headers);
  if (raw === undefined && !config?.required && !client.requireDPoP) return undefined;
  if (!raw || !config) throw new OAuthError('invalid_dpop_proof');
  return verifyProof(execution, raw, { method: 'POST', url: config.tokenUrl });
}
