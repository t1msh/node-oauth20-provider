/** Registration scopes contain one RFC 6749 scope-token per array item. */
export const SCOPE_TOKEN_PATTERN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
export const BASIC_CREDENTIALS_PATTERN = /^Basic +([A-Za-z0-9+/]+={0,2})$/i;
export const REQUEST_IDENTIFIER_CONTROL_PATTERN = /[\r\n]/;
