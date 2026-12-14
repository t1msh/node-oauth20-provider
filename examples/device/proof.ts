import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';

// Demo client only. Keep the private key local to the device for the entire refresh family.
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const jwk = publicKey.export({ format: 'jwk' });

function encode(value: object): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

export function proof(method: string, url: string, token?: string): string {
  const { origin, pathname } = new URL(url);
  const header = encode({ typ: 'dpop+jwt', alg: 'ES256', jwk });
  const payload = encode({
    htm: method, htu: origin + pathname, iat: Math.floor(Date.now() / 1000), jti: randomUUID(),
    ...(token ? { ath: createHash('sha256').update(token).digest('base64url') } : {}),
  });
  const input = header + '.' + payload;
  const signature = sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return input + '.' + signature.toString('base64url');
}
