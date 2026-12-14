import { tokenProof } from '../dpop/proof.ts';
import { OAuthError } from '../errors.ts';
import { tokenAudience } from '../resources.ts';
import { DEVICE_GRANT } from '../device/constants.ts';
import { pollDevice } from '../device/poll.ts';
import { form, header, scopeList } from '../../protocol/request.ts';
import { validateFormContentType } from '../../protocol/validation.ts';
import { createFlowRuntime } from '../runtime/flows.ts';
import { BASIC_AUTHENTICATION_PATTERN } from './constants.ts';
import { authenticateRegisteredClient } from './authenticate-client.ts';
import { issueClientCredentials } from './client-credentials.ts';
import { requireGrantType, validateClientGrant, validateEnabledGrant,
  validateTokenMethod } from './validation.ts';
import type { HttpResponse, TokenRequest } from '../types.ts';
import type { HandlerParameters } from '../runtime/contracts.ts';

/** One instance per token request keeps Basic challenge state out of the provider. */
export class TokenEndpointHandler {
  public basicAuthentication = false;

  public async handle({ request, execution }: HandlerParameters<TokenRequest>): Promise<HttpResponse> {
    const { options, configuration, context } = execution;
    const authorizationHeader = header(request.headers, 'authorization');
    this.basicAuthentication = authorizationHeader !== undefined && BASIC_AUTHENTICATION_PATTERN.test(authorizationHeader);
    validateTokenMethod(request.method);
    validateFormContentType(header(request.headers, 'content-type'));
    const parameters = form(request.body);
    const grantType = requireGrantType(parameters);
    validateEnabledGrant(grantType, configuration);
    const requested = parameters.has('scope') ? scopeList(parameters.get('scope')!) : undefined;
    const allowPublic = grantType === DEVICE_GRANT || grantType === 'authorization_code' || grantType === 'refresh_token';
    const client = await authenticateRegisteredClient({ parameters, context, authorizationHeader, allowPublic, options });
    validateClientGrant(client, grantType);
    const jkt = await tokenProof(execution, request.headers, client);
    const flows = createFlowRuntime(execution, jkt);
    // Missing handlers must never turn a user grant into a service credential.
    switch (grantType) {
      case 'client_credentials':
        return issueClientCredentials({ client, requested, context, resource: tokenAudience(parameters, configuration, client),
          options, flows, clock: execution.clock });
      case 'authorization_code':
        if (!flows.authorization) throw new OAuthError('unsupported_grant_type');
        return flows.authorization.redeem(client, parameters, context);
      case 'refresh_token':
        if (!flows.refresh) throw new OAuthError('unsupported_grant_type');
        return flows.refresh.redeem(client, parameters, context);
      case DEVICE_GRANT:
        return pollDevice(execution, client, parameters, flows);
      default:
        throw new OAuthError('unsupported_grant_type');
    }
  }
}
