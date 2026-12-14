export { MAX_FORM_BODY_BYTES as FORM_BODY_LIMIT } from '../../../src/protocol/constants.ts';
export const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded';
export const AUTHORIZATION_METHOD = 'GET';
export const DECISION_METHOD = 'POST';
export const DEFAULT_AUTHORIZATION_PATH = '/authorize';
export const DEFAULT_DECISION_PATH = '/decision';
export const INVALID_BODY_STATUS = 400;
export const BODY_TOO_LARGE_STATUS = 413;
export const IDENTITY_REQUIRED_STATUS = 401;

export const NO_CACHE_HEADERS = Object.freeze({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
export const CONSENT_PRIVACY_HEADERS = Object.freeze({
  ...NO_CACHE_HEADERS,
  'Referrer-Policy': 'no-referrer',
});

export const CSP_HEADER = 'Content-Security-Policy';
// Chromium checks form-action on redirects after submission, including the client's callback.
export const DEFAULT_CONSENT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
