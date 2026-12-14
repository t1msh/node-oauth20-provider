import { lifetime } from '../internal.ts';
import type { AuthorizationServerOptions, DPoPReplayStore } from '../types.ts';

export interface DPoPConfiguration {
  readonly store: DPoPReplayStore;
  readonly required: boolean;
  readonly maxAge: number;
  readonly tokenUrl: string;
}

/** Resource authentication and introspection must agree after a change of proof policy. */
export function acceptsAccessScheme(config: DPoPConfiguration | undefined, bound: boolean): boolean {
  return bound ? config !== undefined : !config?.required;
}

export function dpopConfiguration(options: AuthorizationServerOptions, tokenPath: string): DPoPConfiguration | undefined {
  const { dpop, store, issuer } = options;
  if (dpop === undefined) return undefined;
  if (!dpop || Array.isArray(dpop) || typeof dpop !== 'object' || (dpop.required !== undefined && typeof dpop.required !== 'boolean')) {
    throw new TypeError('Invalid DPoP configuration');
  }
  if (!issuer) throw new TypeError('DPoP requires an issuer');
  if (!('claimDPoPProof' in store) || typeof store.claimDPoPProof !== 'function') {
    throw new TypeError('DPoP requires an atomic DPoPReplayStore');
  }
  return Object.freeze({ store: store as DPoPReplayStore, required: dpop.required ?? false,
    maxAge: lifetime(dpop.maxAge ?? 60, 300), tokenUrl: new URL(issuer).origin + tokenPath });
}
