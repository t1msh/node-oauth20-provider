import { OAuthError } from '../errors.ts';
import { scopes } from '../internal.ts';
import { tokenResponse } from './response.ts';
import { validateClientScopes, validatePolicyScopes } from './validation.ts';
import type { HttpResponse, PolicyInput } from '../types.ts';
import type { ClientScopeParameters, ClientCredentialsParameters } from './contracts.ts';

function createPolicyInput(input: ClientScopeParameters, granted: readonly string[]): PolicyInput {
  return Object.freeze({ client: input.client, grantType: 'client_credentials',
    scopes: Object.freeze([...granted]), resource: input.resource, context: input.context });
}

export async function issueClientCredentials(input: ClientCredentialsParameters): Promise<HttpResponse> {
  if (input.client.type !== 'confidential') throw new OAuthError('unauthorized_client');
  let granted = input.requested ?? input.client.defaultScopes ?? [];
  validateClientScopes(input.client, granted);
  if (input.options.policy?.authorizeClientCredentials) {
    const decision = await input.options.policy.authorizeClientCredentials(createPolicyInput(input, granted));
    if (decision.scopes !== undefined) {
      const narrowed = scopes(decision.scopes);
      validatePolicyScopes(granted, narrowed);
      granted = narrowed;
    }
  }
  const policyInput = createPolicyInput(input, granted);
  const issued = await input.flows.makeToken(policyInput);
  await input.options.store.saveAccessToken(issued.record);
  const result = tokenResponse(issued, undefined, input.clock.observedTime());
  input.flows.emitToken(policyInput, issued.record.issuedAt);
  return result;
}
