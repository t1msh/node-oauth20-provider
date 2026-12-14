import type { PolicyInput, ServerPolicy } from '../types.ts';
import type { OperationBindings, PolicyScopeDecision } from './contracts.ts';

/** Policy callbacks receive the same cancellation context as storage and lookup. */
export function bindPolicy(policy: ServerPolicy, bindings: OperationBindings): ServerPolicy {
  function withOperation(input: PolicyInput): PolicyInput {
    return Object.freeze({ ...input, operation: bindings.scope.context });
  }
  function authorizeClientCredentials(input: PolicyInput): Promise<PolicyScopeDecision> {
    function invoke(): Promise<PolicyScopeDecision> { return policy.authorizeClientCredentials!(withOperation(input)); }
    return bindings.scope.read(invoke);
  }
  function authorizeAuthorizationCode(input: PolicyInput): Promise<PolicyScopeDecision> {
    function invoke(): Promise<PolicyScopeDecision> { return policy.authorizeAuthorizationCode!(withOperation(input)); }
    return bindings.scope.read(invoke);
  }
  function authorizeDevice(input: PolicyInput): Promise<PolicyScopeDecision> {
    function invoke(): Promise<PolicyScopeDecision> { return policy.authorizeDevice!(withOperation(input)); }
    return bindings.scope.read(invoke);
  }
  function authorizeRefreshToken(input: PolicyInput): Promise<PolicyScopeDecision> {
    function invoke(): Promise<PolicyScopeDecision> { return policy.authorizeRefreshToken!(withOperation(input)); }
    return bindings.scope.read(invoke);
  }
  function accessTokenLifetime(input: PolicyInput): Promise<number> {
    function invoke(): Promise<number> { return policy.accessTokenLifetime!(withOperation(input)); }
    return bindings.scope.read(invoke);
  }

  return {
    ...(policy.authorizeClientCredentials ? { authorizeClientCredentials } : {}),
    ...(policy.authorizeAuthorizationCode ? { authorizeAuthorizationCode } : {}),
    ...(policy.authorizeDevice ? { authorizeDevice } : {}),
    ...(policy.authorizeRefreshToken ? { authorizeRefreshToken } : {}),
    ...(policy.accessTokenLifetime ? { accessTokenLifetime } : {}),
  };
}
