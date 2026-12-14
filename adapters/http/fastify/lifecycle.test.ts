import assert from 'node:assert/strict';
import { EventEmitter, getEventListeners } from 'node:events';
import test from 'node:test';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { createAuthorizationServer } from '../../../src/index.ts';
import { createMemoryStore } from '../../storage/memory/store.ts';
import { FastifyRuntime } from './runtime.ts';

function transport(aborted = false, destroyed = false) {
  const socket = new EventEmitter();
  const rawRequest = Object.assign(new EventEmitter(), { aborted, socket });
  const rawReply = Object.assign(new EventEmitter(), { destroyed, writableEnded: false });
  const request = { raw: rawRequest } as unknown as FastifyRequest;
  let hijacked = 0;
  const reply = { raw: rawReply, request, sent: false,
    hijack() { hijacked++; },
  } as unknown as FastifyReply;
  return { request, reply, rawRequest, rawReply, socket, get hijacked() { return hijacked; } };
}

function runtime(): FastifyRuntime {
  const provider = createAuthorizationServer({ store: createMemoryStore(), resource: 'urn:fastify:lifecycle',
    clients: { async findClient() { return null; } }, async authenticateClient() { return false; },
  });
  return new FastifyRuntime({ server: provider, timeoutMs: 10_000, getContext: undefined });
}

function timeoutCount(): number {
  // Node exposes active timer resources; Bun exposes this API but omits timers.
  return process.getActiveResourcesInfo().filter(kind => kind === 'Timeout').length;
}

test('Fastify immediately disposes listeners and deadline timers for a pre-aborted or destroyed transport', async () => {
  for (const [aborted, destroyed] of [[true, false], [false, true]]) {
    const connection = transport(aborted, destroyed);
    const adapter = runtime();
    const timers = timeoutCount();
    const operation = adapter.begin(connection.request, connection.reply);
    assert.ok(operation.scope.context.signal.aborted);
    assert.equal(connection.rawRequest.listenerCount('aborted'), 0);
    assert.equal(connection.rawReply.listenerCount('close'), 0);
    assert.equal(connection.socket.listenerCount('close'), 0);
    assert.equal(getEventListeners(operation.scope.context.signal, 'abort').length, 0);
    assert.equal(timeoutCount(), timers);
    await adapter.dispatch(connection.request, connection.reply, async function mustNotRun() {
      assert.fail('A closed transport must not enter host hooks or core');
    });
    assert.equal(connection.hijacked, 1);
    assert.equal(timeoutCount(), timers);
  }
});

test('Fastify closed dispatch disposes an existing pre-handler operation without starting work', async () => {
  const connection = transport();
  const adapter = runtime();
  const timers = timeoutCount();
  const operation = adapter.begin(connection.request, connection.reply);
  assert.equal(connection.rawRequest.listenerCount('aborted'), 1);
  assert.equal(connection.rawReply.listenerCount('close'), 1);
  assert.equal(connection.socket.listenerCount('close'), 1);
  assert.equal(getEventListeners(operation.scope.context.signal, 'abort').length, 1);
  if (!process.versions.bun) assert.equal(timeoutCount(), timers + 1);
  // Model closure becoming visible between onRequest and the route handler.
  connection.rawReply.destroyed = true;
  await adapter.dispatch(connection.request, connection.reply, async function mustNotRun() {
    assert.fail('A closed transport must not enter host hooks or core');
  });
  assert.equal(connection.rawRequest.listenerCount('aborted'), 0);
  assert.equal(connection.rawReply.listenerCount('close'), 0);
  assert.equal(connection.socket.listenerCount('close'), 0);
  assert.equal(getEventListeners(operation.scope.context.signal, 'abort').length, 0);
  assert.equal(timeoutCount(), timers);
  assert.equal(connection.hijacked, 1);
});
