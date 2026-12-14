import { createHash, createPublicKey, verify } from 'node:crypto';
import { OAuthError } from '../errors.ts';

const MAX_PROOF_LENGTH = 8192;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const decoder = new TextDecoder('utf-8', { fatal: true });
type JsonObject = Record<string, unknown>;

export function digest(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}

/** Reject alternate encodings of a key or signature, padding and ignored punctuation. */
function decode(value: string): Buffer {
  if (!BASE64URL.test(value)) throw new OAuthError('invalid_dpop_proof');
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw new OAuthError('invalid_dpop_proof');
  return bytes;
}

export function isDigest(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 43) return false;
  try { return decode(value).length === 32; }
  catch { return false; }
}

function object(value: unknown): asserts value is JsonObject {
  if (typeof value !== 'object' || !value || Array.isArray(value)) throw new OAuthError('invalid_dpop_proof');
}

function parse(segment: string): JsonObject {
  const value: unknown = JSON.parse(decoder.decode(decode(segment)));
  object(value);
  return value;
}

/** Only a public P-256 verification key can supply the RFC 7638 thumbprint. */
function publicJwk(header: JsonObject) {
  const { jwk } = header;
  object(jwk);
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk || !isDigest(jwk.x) || !isDigest(jwk.y)
    || ('alg' in jwk && jwk.alg !== 'ES256') || ('use' in jwk && jwk.use !== 'sig')) {
    throw new OAuthError('invalid_dpop_proof');
  }
  return { crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y };
}

/** Verify the exact compact JWS bytes. Never resolve a supplied key URL or select a caller algorithm. */
export function signedProof(raw: string) {
  try {
    if (raw.length > MAX_PROOF_LENGTH) throw new OAuthError('invalid_dpop_proof');
    const parts = raw.split('.');
    const [first, second, last] = parts;
    if (parts.length !== 3 || !first || !second || !last) throw new OAuthError('invalid_dpop_proof');
    const header = parse(first);
    if (header.typ !== 'dpop+jwt' || header.alg !== 'ES256' || 'crit' in header || 'b64' in header) {
      throw new OAuthError('invalid_dpop_proof');
    }
    const jwk = publicJwk(header);
    const key = createPublicKey({ format: 'jwk', key: jwk });
    const signature = decode(last);
    if (signature.length !== 64 || !verify('sha256', Buffer.from(first + '.' + second),
      { key, dsaEncoding: 'ieee-p1363' }, signature)) throw new OAuthError('invalid_dpop_proof');
    return { claims: parse(second), jkt: digest(JSON.stringify(jwk)) };
  } catch { throw new OAuthError('invalid_dpop_proof'); }
}
