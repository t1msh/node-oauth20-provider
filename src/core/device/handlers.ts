import { BASIC_AUTHENTICATION_PATTERN } from '../token/constants.ts';
import { errorResponse, response } from '../../protocol/response.ts';
import type { ServerRuntime } from '../runtime/executor.ts';
import type { AuthorizationServer, DeviceVerificationRequest, DeviceDecisionRequest, TokenRequest } from '../types.ts';
import { startDevice } from './authorization.ts';
import { verifyDevice as verify, decideDevice as decide } from './verification.ts';

export function deviceHandlers(runtime: ServerRuntime, enabled: boolean):
  Pick<AuthorizationServer, 'deviceAuthorization' | 'verifyDevice' | 'decideDevice'> {
  return {
    async deviceAuthorization(request: TokenRequest) {
      if (!enabled) return response(404, {});
      try { return await runtime.run({ name: 'deviceAuthorization', request, handler: startDevice }); }
      catch (error) {
        const basic = Object.entries(request.headers ?? {}).some(function isBasic([name, value]) {
          return name.toLowerCase() === 'authorization' && typeof value === 'string' && BASIC_AUTHENTICATION_PATTERN.test(value);
        });
        return errorResponse(error, 'token', basic);
      }
    },
    async verifyDevice(request: DeviceVerificationRequest) {
      if (!enabled) return response(404, {});
      try { return await runtime.run({ name: 'verifyDevice', request, handler: verify }); }
      catch (error) { return errorResponse(error, 'token'); }
    },
    async decideDevice(request: DeviceDecisionRequest) {
      if (!enabled) return response(404, {});
      try { return await runtime.run({ name: 'decideDevice', request, handler: decide }); }
      catch (error) { return errorResponse(error, 'token'); }
    },
  };
}
