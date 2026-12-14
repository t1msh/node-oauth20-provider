import { createDemoApp } from './app.ts';

const port = Number(process.env.PORT ?? '3000');
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  throw new Error('PORT must be an integer between 0 and 65535');
}

const { app, authorizationServer } = await createDemoApp();
const listener = app.listen(port, '127.0.0.1', () => {
  const address = listener.address();
  if (address !== null && typeof address !== 'string') {
    console.log(`OAuth example listening at http://127.0.0.1:${address.port}`);
  }
});

let closing = false;
function shutdown(): void {
  if (closing) return;
  closing = true;
  const deadline = setTimeout(() => process.exit(1), 10_000);
  deadline.unref();
  listener.close((error) => {
    void authorizationServer.close().then(() => {
      clearTimeout(deadline);
      if (error) process.exitCode = 1;
    }, () => {
      clearTimeout(deadline);
      process.exitCode = 1;
    });
  });
}
listener.on('error', (error: Error) => {
  console.error('Unable to start the OAuth example:', error.message);
  process.exitCode = 1;
  shutdown();
});
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
