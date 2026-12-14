/** A trusted host supplies the external origin. Never read Host or forwarding headers for DPoP. */
export function proofTarget(method: string, path: string, publicOrigin?: string) {
  if (!publicOrigin) return {};
  const url = new URL(publicOrigin);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash
    || url.pathname !== '/' || !path.startsWith('/')) throw new TypeError('Invalid public origin or request path');
  return { method, url: url.origin + path };
}
