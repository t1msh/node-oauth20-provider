import { MAX_AUTHORIZATION_TTL_SECONDS, MAX_LIFETIME_SECONDS, MILLISECONDS_PER_SECOND } from '../../../../src/core/constants.ts';

export const MAX_LIFETIME_MS = MAX_LIFETIME_SECONDS * MILLISECONDS_PER_SECOND;
export const MAX_CODE_MS = MAX_AUTHORIZATION_TTL_SECONDS * MILLISECONDS_PER_SECOND;
// A grant can span an authorization code, a refresh family, then one final access token.
export const REVOCATION_RETENTION_MS = MAX_CODE_MS + 2 * MAX_LIFETIME_MS;
export const MAX_CONFLICTS = 8;
