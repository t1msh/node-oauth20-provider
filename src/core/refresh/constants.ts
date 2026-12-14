export const REFRESH_GRANT_TYPE = 'refresh_token';
export const INITIAL_REFRESH_GRANT_TYPE = 'authorization_code';
export const REFRESH_REQUIRED_STORE_METHODS = ['findRefreshToken', 'rotateRefreshToken', 'revokeGrant'] as const;
export { MILLISECONDS_PER_SECOND } from '../constants.ts';
