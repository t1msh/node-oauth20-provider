import Fastify from 'fastify';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { AuthorizationServer } from 'oauth20-provider';
import { createFastifyAdapter } from 'oauth20-provider/fastify';
import { createDemoAuthorizationServer } from '../shared/authorization-server.ts';
import { DEMO_RESOURCE, DEMO_SCOPES, DEMO_SHUTDOWN_TIMEOUT_MS } from '../shared/constants.ts';
import type { DemoClose, DemoResourceBody } from '../shared/contracts.ts';
import { createDemoShutdown, drainAuthorizationServer, rethrowAfterCleanup } from '../shared/lifecycle.ts';

export interface FastifyDemoApplication {
  readonly app: FastifyInstance;
  readonly authorizationServer: AuthorizationServer;
  readonly close: DemoClose;
}

function resource(request: FastifyRequest): DemoResourceBody {
  const auth = request.oauth;
  if (!auth) throw new Error('Bearer authentication did not populate the request context');
  return { message: 'Authorized', clientId: auth.clientId };
}

export async function createDemoApp(): Promise<FastifyDemoApplication> {
  const authorizationServer = await createDemoAuthorizationServer();
  function closeCore(): Promise<void> { return drainAuthorizationServer(authorizationServer); }
  let close: DemoClose = closeCore;
  try {
    const app = Fastify();
    function disconnectRemainingClients(): void { app.server.closeAllConnections(); }
    async function stopTransport(): Promise<void> {
      const deadline = setTimeout(disconnectRemainingClients, DEMO_SHUTDOWN_TIMEOUT_MS);
      try { await app.close(); } finally { clearTimeout(deadline); }
    }
    close = createDemoShutdown({ authorizationServer, stopTransport });
    const oauth = createFastifyAdapter(authorizationServer);
    await app.register(oauth.plugin);
    app.get('/resource', { preHandler: oauth.bearer({ scopes: DEMO_SCOPES, resource: DEMO_RESOURCE }) }, resource);
    return { app, authorizationServer, close };
  } catch (error) { return rethrowAfterCleanup(error, close); }
}
