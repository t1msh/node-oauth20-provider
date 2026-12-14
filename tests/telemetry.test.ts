import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createTelemetry } from '../src/core/telemetry.ts';
import type { AuditEvent, TelemetryFailure } from '../src/index.ts';

const issued: AuditEvent = { name: 'token_issued', timestamp: 1234, grantType: 'client_credentials',
  clientId: 'client', requestId: 'request', durationMs: 1.5 };
async function within<T>(promise: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([promise, new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Telemetry test timed out')), 1000);
    })]);
  } finally { clearTimeout(timer); }
}

test('no-op telemetry returns immediately without touching a payload', () => {
  const event = new Proxy(issued, { getOwnPropertyDescriptor() { throw new Error('Do not inspect'); } });
  assert.equal(createTelemetry().emit(event), undefined);
});

test('telemetry copies and freezes only safe event fields without reading extra getters', async () => {
  let resolve!: (event: AuditEvent) => void;
  const delivered = new Promise<AuditEvent>(done => { resolve = done; });
  const mutable = { ...issued, grantId: 'grant', operation: 'token', reason: new Error('secret-token'),
    authorization: 'Bearer secret-token', attributes: { password: 'secret-token' } };
  Object.defineProperty(mutable, 'rawRequest', { get() { assert.fail('Unexpected property was inspected'); } });
  const telemetry = createTelemetry({ event(event) { resolve(event); } });
  telemetry.emit(mutable as unknown as AuditEvent);
  mutable.clientId = 'changed';
  const actual = await within(delivered);
  assert.deepEqual(actual, { ...issued, grantId: 'grant', operation: 'token', reason: 'internal_error' });
  assert.ok(Object.isFrozen(actual));
  assert.equal(JSON.stringify(actual).includes('secret-token'), false);
  assert.throws(() => { (actual as { clientId: string }).clientId = 'modified'; });
});

test('malformed optional identifiers and uncontrolled reasons are excluded or sanitized', async () => {
  const events: AuditEvent[] = [];
  const telemetry = createTelemetry({ event(event) { events.push(event); } });
  telemetry.emit({ ...issued, clientId: 'bad\r\nheader', grantId: 'g'.repeat(257), requestId: '',
    reason: 'raw-database-password', durationMs: Number.NaN, grantType: 'arbitrary' } as unknown as AuditEvent);
  telemetry.emit({ ...issued, reason: 'invalid_grant', operation: 'authenticate' });
  telemetry.emit({ ...issued, clientId: 'hidden\u0085line', requestId: 'hidden\u2028line' });
  await delay(0);
  assert.deepEqual(events[0], { name: issued.name, timestamp: issued.timestamp, reason: 'internal_error' });
  assert.equal(events[1]!.reason, 'invalid_grant');
  assert.equal(events[1]!.operation, 'authenticate');
  assert.equal(events[2]!.clientId, undefined);
  assert.equal(events[2]!.requestId, undefined);
});

test('invalid names, timestamps, and accessor event fields cannot reach the logger', async () => {
  const events: AuditEvent[] = [];
  const telemetry = createTelemetry({ event(event) { events.push(event); } });
  for (const event of [
    { ...issued, name: '__proto__' }, { ...issued, name: 'arbitrary-event' },
    { ...issued, timestamp: -1 }, { ...issued, timestamp: Number.POSITIVE_INFINITY },
    { ...issued, timestamp: 0.5 }, Object.defineProperty({}, 'name', { get() { assert.fail(); } }),
  ]) telemetry.emit(event as AuditEvent);
  await delay(0);
  assert.equal(events.length, 0);
});

test('logger exceptions and rejections report one sanitized delivery failure', async () => {
  for (const event of [
    () => { throw new Error('database password=secret'); },
    async () => { throw new Error('raw bearer secret'); },
  ]) {
    let resolve!: (failure: TelemetryFailure) => void;
    const failed = new Promise<TelemetryFailure>(done => { resolve = done; });
    createTelemetry({ event, onError(failure) { resolve(failure); } }).emit(issued);
    const failure = await within(failed);
    assert.deepEqual(Object.keys(failure).sort(), ['eventName', 'reason', 'timestamp']);
    assert.equal(failure.eventName, 'token_issued');
    assert.equal(failure.reason, 'delivery_failed');
    assert.ok(Object.isFrozen(failure));
    assert.equal(JSON.stringify(failure).includes('secret'), false);
  }
});

test('a hung logger reports timeout once and a later rejection is consumed', async () => {
  let rejectDelivery!: (error: Error) => void;
  let resolveFailure!: (failure: TelemetryFailure) => void;
  const failures: TelemetryFailure[] = [];
  const failed = new Promise<TelemetryFailure>(done => { resolveFailure = done; });
  const delivery = new Promise<void>((_resolve, reject) => { rejectDelivery = reject; });
  const telemetry = createTelemetry({ timeoutMs: 5, event() { return delivery; },
    onError(failure) { failures.push(failure); resolveFailure(failure); } });
  assert.equal(telemetry.emit(issued), undefined);
  assert.equal((await within(failed)).reason, 'delivery_timeout');
  rejectDelivery(new Error('late secret rejection'));
  await delay(10);
  assert.equal(failures.length, 1);
});

test('onError exceptions and rejected promises cannot recurse into telemetry', async () => {
  for (const rejectHandler of [false, true]) {
    let errors = 0;
    createTelemetry({ event() { throw new Error('failed'); }, onError() {
      errors++;
      if (rejectHandler) return Promise.reject(new Error('handler rejection'));
      throw new Error('handler exception');
    } }).emit(issued);
    await delay(10);
    assert.equal(errors, 1);
  }
});

test('successful delivery clears its timeout and retains logger method binding', async () => {
  let deliveries = 0;
  const failures: TelemetryFailure[] = [];
  const logger = { timeoutMs: 5,
    event() { assert.equal(this, logger); deliveries++; },
    onError(failure: TelemetryFailure) { failures.push(failure); },
  };
  createTelemetry(logger).emit(issued);
  await delay(15);
  assert.equal(deliveries, 1);
  assert.deepEqual(failures, []);
});

test('optional telemetry timers do not keep an otherwise idle process running', async () => {
  const fixture = new URL('./fixtures/telemetry-idle.ts', import.meta.url);
  await promisify(execFile)(process.execPath, [fileURLToPath(fixture)], { timeout: 2000 });
});

test('telemetry validates its timeout configuration', () => {
  for (const timeoutMs of [0, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 2_147_483_648]) {
    assert.throws(() => createTelemetry({ event() {}, timeoutMs }), TypeError);
  }
});
