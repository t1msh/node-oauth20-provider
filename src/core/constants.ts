/** Default server configuration. Durations state their unit in the name. */
export const DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 3600;
export const DEFAULT_OPERATION_TIMEOUT_MS = 10_000;
export const DEFAULT_SHUTDOWN_TIMEOUT_MS = 10_000;
export const DEFAULT_TELEMETRY_TIMEOUT_MS = 1000;
export const MAX_TIMEOUT_MS = 2_147_483_647;
export const MAX_LIFETIME_SECONDS = 31_536_000;
export const MILLISECONDS_PER_SECOND = 1000;

export const DEFAULT_CODE_TTL_SECONDS = 60;
export const DEFAULT_TRANSACTION_TTL_SECONDS = 300;
export const MAX_AUTHORIZATION_TTL_SECONDS = 600;
export const DEFAULT_CONSENT_TTL_SECONDS = 2_592_000;
export const DEFAULT_REFRESH_TTL_SECONDS = 604_800;
export const DEFAULT_REFRESH_FAMILY_TTL_SECONDS = 2_592_000;

export const RANDOM_TOKEN_BYTES = 32;
export const TOKEN_HASH_ALGORITHM = 'sha256';
export const TOKEN_HASH_TEXT_ENCODING = 'utf8';
export const TOKEN_HASH_ENCODING = 'hex';
export const PKCE_VERIFIER_MIN_LENGTH = 43;
export const PKCE_VERIFIER_MAX_LENGTH = 128;
export const PKCE_CHALLENGE_LENGTH = 43;
export const MAX_IDENTIFIER_LENGTH = 256;
export const MAX_CONTEXT_VALUES = 256;
export const MAX_CONTEXT_DEPTH = 8;
export const MAX_CONTEXT_BYTES = 16_384;
