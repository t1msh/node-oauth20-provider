import { randomBytes, randomUUID } from 'node:crypto';
import { MILLISECONDS_PER_SECOND, RANDOM_TOKEN_BYTES } from '../constants.ts';
import { hash, lifetime } from '../internal.ts';
import { createAuthorizationFlow } from '../authorization.ts';
import { createRefreshFlow } from '../refresh.ts';
import type { AccessTokenRecord, PolicyInput } from '../types.ts';
import type { RequestExecution, FlowRuntime, IssuedAccessToken } from './contracts.ts';

/** Timestamp arithmetic must not silently overflow JavaScript's integer range. */
function validateExpiry(expiresAt: number): void {
  if (!Number.isSafeInteger(expiresAt)) throw new TypeError('Invalid expiry');
}

/** Factories close over only the explicitly supplied server/request dependencies. */
export function createFlowRuntime(parameters: RequestExecution, dpopJkt?: string): FlowRuntime {
  const { options, configuration, clock, telemetry, scope } = parameters;

  async function makeToken(input: PolicyInput, grantId: string = randomUUID()): Promise<IssuedAccessToken> {
    const selectedLifetime = options.policy?.accessTokenLifetime
      ? await options.policy.accessTokenLifetime(input) : configuration.accessTokenTtlSeconds;
    const ttl = lifetime(selectedLifetime, configuration.maxAccessTokenTtlSeconds);
    const startedAt = performance.now();
    const issuedAt = clock.now();
    const expiresAt = issuedAt + ttl * MILLISECONDS_PER_SECOND;
    validateExpiry(expiresAt);
    const token = randomBytes(RANDOM_TOKEN_BYTES).toString('base64url');
    const record: AccessTokenRecord = Object.freeze({
      tokenHash: hash(token), grantId, clientId: input.client.id,
      ...(configuration.issuer === undefined ? {} : { issuer: configuration.issuer }),
      ...(input.context.tenantId === undefined ? {} : { tenantId: input.context.tenantId }),
      ...(input.subjectId === undefined ? {} : { subjectId: input.subjectId }),
      scopes: Object.freeze([...input.scopes]), resource: input.resource, issuedAt, expiresAt,
      ...(dpopJkt ? { dpopJkt } : {}),
    });
    return { token, record, startedAt };
  }

  function emitToken(input: PolicyInput, issuedAt: number): void {
    telemetry.emit({ name: 'token_issued', grantType: input.grantType,
      clientId: input.client.id, timestamp: issuedAt,
      durationMs: scope.durationMs(),
      ...(input.context.requestId === undefined ? {} : { requestId: input.context.requestId }) });
  }

  const helpers = { now: clock.now, makeToken, emitToken };
  const common = { resource: configuration.resource, resources: configuration.resources,
    ...(dpopJkt ? { dpopJkt } : {}), ...(options.policy ? { policy: options.policy } : {}) };
  const refresh = options.refresh && configuration.refresh ? createRefreshFlow({
    ...common, store: options.store, configuration: configuration.refresh, helpers,
  }) : undefined;
  const authorization = options.authorization && configuration.authorization ? createAuthorizationFlow({
    ...common, dpopEnabled: !!configuration.dpop, store: options.store, clients: options.clients, configuration: configuration.authorization,
    ...(options.authorization.consentStore ? { consentStore: options.authorization.consentStore } : {}),
    helpers: { ...helpers, ...(refresh ? { initialRefresh: refresh.initial } : {}) },
  }) : undefined;
  return { ...helpers, refresh, authorization };
}
