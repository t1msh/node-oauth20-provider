import type { OperationRunner } from '../../../src/core/operation.ts';
import { validateFormContentType } from '../../../src/protocol/validation.ts';
import { FORM_BODY_LIMIT } from '../shared/constants.ts';
import { invalidBodyResponse } from '../shared/response.ts';
import { json } from './response.ts';

function ignoreCancellation(): void { /* A closed transport may already have rejected the stream. */ }

/** Enforce the byte limit even with chunked input or an incorrect Content-Length. */
export async function readForm(request: Request, scope: OperationRunner): Promise<string | Response> {
  const stream = request.body;
  if (!stream || request.bodyUsed || stream.locked) return json(invalidBodyResponse());
  const reader = stream.getReader();
  let finished = false;
  try {
    validateFormContentType(request.headers.get('content-type') ?? undefined);
    const length = request.headers.get('content-length');
    if (length !== null && (!/^\d+$/.test(length) || Number(length) > FORM_BODY_LIMIT)) {
      return json(invalidBodyResponse(Number(length) > FORM_BODY_LIMIT));
    }
    const bytes = new Uint8Array(FORM_BODY_LIMIT);
    let used = 0;
    async function readChunk() { return reader.read(); }
    while (true) {
      const chunk = await scope.read(readChunk);
      if (chunk.done) { finished = true; break; }
      if (!(chunk.value instanceof Uint8Array)) return json(invalidBodyResponse());
      if (used + chunk.value.byteLength > FORM_BODY_LIMIT) return json(invalidBodyResponse(true));
      bytes.set(chunk.value, used);
      used += chunk.value.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, used));
  } catch {
    scope.context.throwIfAborted();
    return json(invalidBodyResponse());
  } finally {
    if (!finished) void reader.cancel().catch(ignoreCancellation);
    reader.releaseLock();
  }
}
