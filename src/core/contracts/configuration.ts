import type { Client, ClientRepository } from './clients.ts';
import type { OperationContext, RequestContext } from './context.ts';
import type {
  AccessTokenStore, AuthorizationCodeStore, ConsentStore, DeviceStore, DPoPReplayStore, ManagedRefreshTokenStore, RefreshTokenStore, RevocableTokenStore,
} from '../../storage/contracts.ts';
import type { ServerPolicy } from './policy.ts';
import type { ServerLogger } from './telemetry.ts';

export interface RefreshTokenOptions {
  /** Idle lifetime in seconds. Defaults to the shorter of seven days and familyTtl. */
  readonly tokenTtl?: number;
  /** Absolute family lifetime in seconds. Default 30 days, maximum 1 year. */
  readonly familyTtl?: number;
}

export interface AuthorizationCodeOptions {
  readonly transactionTtl?: number;
  readonly codeTtl?: number;
  readonly consentStore?: ConsentStore;
  readonly consentTtl?: number;
}

export interface ClientAuthenticator {
  (client: Client, secret: string, context: RequestContext, operation?: OperationContext): Promise<boolean>;
}

export interface ClockSource {
  (): number;
}

export interface IntrospectionOptions {
  /** Confidential clients allowed to inspect tokens in their tenant, subject to Client.resources. */
  readonly clientIds: readonly string[];
}

/** Public paths relative to the issuer's origin, including any external mount prefix. */
export interface EndpointPaths {
  readonly token?: string;
  readonly authorization?: string;
  readonly deviceAuthorization?: string;
  readonly revocation?: string;
  readonly introspection?: string;
}

export interface DPoPOptions {
  readonly required?: boolean;
  /** Maximum proof age in seconds. */
  readonly maxAge?: number;
}

export interface DeviceOptions {
  /** HTTPS page operated by the application for authenticated user confirmation. */
  readonly verificationUri: string;
  readonly ttl?: number;
  readonly interval?: number;
}

export interface BaseServerOptions {
  /** Exact public HTTPS identifier for discovery and authorization response iss. */
  readonly issuer?: string;
  readonly endpointPaths?: EndpointPaths;
  readonly clients: ClientRepository;
  readonly authenticateClient: ClientAuthenticator;
  readonly resource: string;
  /** Additional audiences. Each client explicitly registers the ones it can use. */
  readonly resources?: readonly string[];
  readonly dpop?: DPoPOptions;
  readonly device?: DeviceOptions;
  readonly clock?: ClockSource;
  /** Seconds. Defaults to the shorter of one hour and maxAccessTokenTtl. */
  readonly accessTokenTtl?: number;
  readonly maxAccessTokenTtl?: number;
  readonly policy?: ServerPolicy;
  readonly logger?: ServerLogger;
  readonly operationTimeoutMs?: number;
  readonly shutdownTimeoutMs?: number;
}

type RevocationOptions<Store extends AccessTokenStore> =
  | { readonly revocation?: false; readonly store: Store }
  | { readonly revocation: boolean; readonly store: Store & RevocableTokenStore };

export type ClientCredentialsServerOptions = BaseServerOptions & RevocationOptions<AccessTokenStore> & {
  readonly introspection?: IntrospectionOptions;
  readonly authorization?: never;
  readonly refresh?: never;
};

export type AuthorizationCodeServerOptions = BaseServerOptions & RevocationOptions<AuthorizationCodeStore> & {
  readonly introspection?: IntrospectionOptions;
  readonly authorization: AuthorizationCodeOptions;
  readonly refresh?: never;
};

type RefreshOptions = BaseServerOptions & { readonly refresh: RefreshTokenOptions } & (
  | { readonly revocation?: false; readonly introspection?: never; readonly store: RefreshTokenStore }
  | { readonly revocation?: boolean; readonly introspection?: IntrospectionOptions; readonly store: ManagedRefreshTokenStore }
);

export type RefreshTokenServerOptions = RefreshOptions & { readonly authorization: AuthorizationCodeOptions };
export type DeviceRefreshServerOptions = RefreshOptions & { readonly authorization?: never; readonly device: DeviceOptions };

/** Literal extension settings require the corresponding atomic operations at the factory. */
export type ExtensionRequirements<T> =
  (T extends { readonly device: DeviceOptions } ? { readonly store: DeviceStore } : unknown)
  & (T extends { readonly dpop: DPoPOptions } ? { readonly store: DPoPReplayStore; readonly issuer: string } : unknown);

/** Enabled grants determine the atomic operations required of the store. */
export type AuthorizationServerOptions =
  | ClientCredentialsServerOptions
  | AuthorizationCodeServerOptions
  | RefreshTokenServerOptions
  | DeviceRefreshServerOptions;
