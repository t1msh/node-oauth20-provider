import { createDemoApp } from './app.ts';
import { installShutdownSignals, rethrowAfterCleanup } from '../shared/lifecycle.ts';

const { app, close } = await createDemoApp();
const removeSignalHandlers = installShutdownSignals(close);
try {
  await app.start();
  console.log(`Hapi OAuth example listening at ${app.info.uri}`);
} catch (error) {
  await rethrowAfterCleanup(error, close).finally(removeSignalHandlers);
}
