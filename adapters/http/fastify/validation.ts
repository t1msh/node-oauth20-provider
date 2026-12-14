import type { FastifyReply } from 'fastify';

/** No second response may be attempted after a send or a client disconnect. */
export function responseClosed(reply: FastifyReply): boolean {
  return reply.sent || reply.raw.destroyed || reply.raw.writableEnded || reply.request.raw.aborted;
}

/** Framework parser errors are translated to fixed, non-sensitive OAuth responses. */
export function parserError(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error
    && typeof error.code === 'string' && error.code.startsWith('FST_ERR_CTP_');
}

/** Keep oversized payloads distinct from other malformed forms. */
export function bodyTooLarge(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error
    && error.code === 'FST_ERR_CTP_BODY_TOO_LARGE';
}

/** Routes must be literal absolute paths; Fastify's register prefix remains available. */
export function routePath(value: string): string {
  if (typeof value !== 'string' || !value.startsWith('/') || /[?#*:\0]/.test(value)) {
    throw new TypeError('OAuth route path must be a literal absolute path');
  }
  return value;
}
