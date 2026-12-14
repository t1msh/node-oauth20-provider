import Hapi from '@hapi/hapi';
import type { Request, Server } from '@hapi/hapi';
import type { AuthorizationServer } from 'oauth20-provider';
import { createHapiAdapter } from 'oauth20-provider/hapi';
import type { HapiOAuthAppState } from 'oauth20-provider/hapi';
import { createDemoAuthorizationServer } from '../shared/authorization-server.ts';
import { DEMO_HOST, DEMO_RESOURCE, DEMO_SCOPES, DEMO_SHUTDOWN_TIMEOUT_MS } from '../shared/constants.ts';
import type { DemoClose, DemoResourceBody } from '../shared/contracts.ts';
import { createDemoShutdown, drainAuthorizationServer, readDemoPort, rethrowAfterCleanup } from '../shared/lifecycle.ts';

export interface HapiDemoApplication {
  readonly app: Server;
  readonly authorizationServer: AuthorizationServer;
  readonly close: DemoClose;
}

function resource(request: Request): DemoResourceBody {
  const auth = (request.app as HapiOAuthAppState).oauth;
  if (!auth) throw new Error('Bearer authentication did not populate the request context');
  return { message: 'Authorized', clientId: auth.clientId };
}

export async function createDemoApp(port: number = readDemoPort()): Promise<HapiDemoApplication> {
  const authorizationServer = await createDemoAuthorizationServer();
  function closeCore(): Promise<void> { return drainAuthorizationServer(authorizationServer); }
  let close: DemoClose = closeCore;
  try {
    const app = Hapi.server({ host: DEMO_HOST, port });
    function stopTransport(): Promise<void> { return app.stop({ timeout: DEMO_SHUTDOWN_TIMEOUT_MS }); }
    close = createDemoShutdown({ authorizationServer, stopTransport });
    const oauth = createHapiAdapter(authorizationServer);
    app.route([oauth.token(), oauth.revoke(), oauth.introspect()]);
    if (authorizationServer.issuer) app.route(oauth.metadata());
    app.route({ method: 'GET', path: '/resource',
      options: { pre: [oauth.bearer({ scopes: DEMO_SCOPES, resource: DEMO_RESOURCE })] }, handler: resource });
    return { app, authorizationServer, close };
  } catch (error) { return rethrowAfterCleanup(error, close); }
}
