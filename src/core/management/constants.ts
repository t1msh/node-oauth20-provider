export const METADATA_PATH = '/.well-known/oauth-authorization-server';
export const DEFAULT_PATHS = Object.freeze({
  token: '/token',
  authorization: '/authorize',
  revocation: '/revoke',
  introspection: '/introspect',
});

export const CONFIDENTIAL_METHODS = Object.freeze(['client_secret_basic', 'client_secret_post']);
export const CLIENT_METHODS = Object.freeze([...CONFIDENTIAL_METHODS, 'none']);
