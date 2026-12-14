import { scopes } from '../internal.ts';
import type { RefreshDependencies, RefreshPolicyInput, RefreshPolicyParameters } from './contracts.ts';
import { REFRESH_GRANT_TYPE } from './constants.ts';
import { validateNarrowedRefreshScopes } from './validation.ts';

export function refreshPolicyInput(parameters: RefreshPolicyParameters): RefreshPolicyInput {
  return Object.freeze({ client: parameters.client, grantType: REFRESH_GRANT_TYPE,
    subjectId: parameters.record.subjectId, resource: parameters.resource,
    ...(parameters.record.resources ? { resources: Object.freeze([...parameters.record.resources]) } : {}),
    scopes: Object.freeze([...parameters.scopes]), context: parameters.context });
}

/** The hook changes only access-token permissions; successor refresh scope stays fixed. */
export async function applyRefreshPolicy(dependencies: RefreshDependencies,
  input: RefreshPolicyInput,
): Promise<RefreshPolicyInput> {
  if (!dependencies.policy?.authorizeRefreshToken) return input;
  const decision = await dependencies.policy.authorizeRefreshToken(input);
  if (decision.scopes === undefined) return input;
  const narrowed = scopes(decision.scopes);
  validateNarrowedRefreshScopes(narrowed, input.scopes);
  return Object.freeze({ ...input, scopes: narrowed });
}
