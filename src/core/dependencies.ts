import type { AuthorizationCodeOptions, AuthorizationServerOptions, Client, RequestContext } from './types.ts';
import type { DependencyBindingParameters } from './dependencies/contracts.ts';
import { bindPolicy } from './dependencies/policy.ts';
import { bindAccessStore, bindCodeStore, bindConsentStore, bindRefreshStore } from './dependencies/storage.ts';

export type { DependencyBindingParameters, OperationBindings } from './dependencies/contracts.ts';

/** Every request gets explicit dependency bindings instead of shared mutable request state. */
export function bindDependencies(parameters: DependencyBindingParameters): AuthorizationServerOptions {
  const { options, scope } = parameters;

  function findClient(id: string, context: RequestContext): Promise<Client | null> {
    function invoke(): Promise<Client | null> { return options.clients.findClient(id, context, scope.context); }
    return scope.read(invoke);
  }
  function authenticateClient(client: Client, secret: string, context: RequestContext): Promise<boolean> {
    function invoke(): Promise<boolean> { return options.authenticateClient(client, secret, context, scope.context); }
    return scope.read(invoke);
  }

  function bindAuthorization(config: AuthorizationCodeOptions): AuthorizationCodeOptions {
    if (!config.consentStore) return config;
    return { ...config, consentStore: bindConsentStore(config.consentStore, parameters) };
  }

  const hooks = {
    clients: { findClient }, authenticateClient,
    ...(options.policy === undefined ? {} : { policy: bindPolicy(options.policy, parameters) }),
  };
  if (options.refresh) {
    const store = bindRefreshStore(options.store, parameters);
    if (!options.authorization) return { ...options, ...hooks, store };
    return { ...options, ...hooks, store, authorization: bindAuthorization(options.authorization) };
  }
  if (options.authorization) {
    const store = bindCodeStore(options.store, parameters);
    return { ...options, ...hooks, store, authorization: bindAuthorization(options.authorization) };
  }
  return { ...options, ...hooks, store: bindAccessStore(options.store, parameters) };
}
