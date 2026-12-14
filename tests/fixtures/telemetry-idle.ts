import { createTelemetry } from '../../src/core/telemetry.ts';

createTelemetry({ timeoutMs: 60_000, event() { return new Promise(() => {}); } })
  .emit({ name: 'token_issued', timestamp: 0 });
