import { createDemoApp } from './app.ts';
import { DEMO_HOST } from '../shared/constants.ts';
import { installShutdownSignals, readDemoPort, rethrowAfterCleanup } from '../shared/lifecycle.ts';

const port = readDemoPort();
const { app, close } = await createDemoApp();
const removeSignalHandlers = installShutdownSignals(close);
try {
  const address = await app.listen({ host: DEMO_HOST, port });
  console.log(`Fastify OAuth example listening at ${address}`);
} catch (error) {
  await rethrowAfterCleanup(error, close).finally(removeSignalHandlers);
}
