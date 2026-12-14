import { invalidBodyResponse, identityRequiredResponse } from '../shared/response.ts';
import type { FastifyReply } from 'fastify';
import type { HttpResponse } from 'oauth20-provider';
import { CONSENT_SECURITY_HEADERS } from '../shared/constants.ts';
import { responseClosed } from './validation.ts';

export function send(reply: FastifyReply, result: HttpResponse): void {
  if (responseClosed(reply)) return;
  reply.headers(result.headers).code(result.status).send(result.body);
}

export function invalidBody(reply: FastifyReply, tooLarge = false): void {
  send(reply, invalidBodyResponse(tooLarge));
}

export function identityRequired(reply: FastifyReply): void {
  send(reply, identityRequiredResponse());
}

export function consentHeaders(reply: FastifyReply): void {
  reply.headers(CONSENT_SECURITY_HEADERS);
}
