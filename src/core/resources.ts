import { OAuthError } from './errors.ts';
import type { Client } from './types.ts';

export interface ResourceConfiguration {
  readonly resource: string;
  readonly resources: readonly string[];
}
export interface ResourceGrant {
  readonly resource: string;
  readonly resources?: readonly string[];
}

/** RFC 8707 resource identifiers are absolute, literal URIs without fragments. */
function validUri(value: string): boolean {
  if (typeof value !== 'string' || /[^\x21-\x7e]|[#\\]|%(?![\da-f]{2})/i.test(value)) return false;
  try {
    const uri = new URL(value);
    return !uri.username && !uri.password;
  } catch { return false; }
}

export function configuredResources(primary: string, additional?: readonly string[]): readonly string[] {
  if (additional === undefined) return Object.freeze([primary]);
  if (!Array.isArray(additional) || !validUri(primary) || !additional.every(validUri)) {
    throw new TypeError('Expected absolute resource URIs without fragments');
  }
  return Object.freeze([...new Set([primary, ...additional])]);
}

/** A new audience needs explicit permission from both the server and the client registration. */
export function permits(config: ResourceConfiguration, client: Client, value: string): boolean {
  return config.resources.includes(value) && (client.resources?.includes(value) ?? value === config.resource);
}

/** Multi-resource approval is explicit. Never infer additional targets from client defaults. */
export function requestedGrant(params: URLSearchParams, config: ResourceConfiguration, client: Client): ResourceGrant {
  const values = params.getAll('resource');
  if (!values.length) values.push(config.resource);
  const resources = Object.freeze([...new Set(values)]);
  if (resources.length !== values.length || resources.some(value => !permits(config, client, value))) {
    throw new OAuthError('invalid_target');
  }
  return { resource: resources[0]!, ...(resources.length > 1 ? { resources } : {}) };
}

/** Recheck the complete authority before creating a usable refresh successor. */
export function validateGrant(grant: ResourceGrant, config: ResourceConfiguration, client: Client): void {
  if (!permits(config, client, grant.resource) || (grant.resources !== undefined
    && (!Array.isArray(grant.resources) || !grant.resources.includes(grant.resource)
      || grant.resources.some(value => !permits(config, client, value))))) throw new OAuthError('invalid_grant');
}

/** Issue for exactly one API. The refresh family keeps the original set of approved APIs. */
export function tokenAudience(params: URLSearchParams, config: ResourceConfiguration, client: Client,
  grant?: ResourceGrant): string {
  if (grant) validateGrant(grant, config, client);
  const resources = grant?.resources ?? (grant ? [grant.resource] : undefined);
  const selected = params.get('resource') ?? (resources?.length === 1 ? resources[0] : config.resource);
  if (!selected || !permits(config, client, selected) || (resources && !resources.includes(selected))) {
    throw new OAuthError('invalid_target');
  }
  return selected;
}
