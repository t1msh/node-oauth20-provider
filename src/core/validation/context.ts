import type { ContextValue, RequestContext } from '../types.ts';
import {
  MAX_CONTEXT_BYTES, MAX_CONTEXT_DEPTH, MAX_CONTEXT_VALUES, MAX_IDENTIFIER_LENGTH,
} from '../constants.ts';
import { REQUEST_IDENTIFIER_CONTROL_PATTERN } from './constants.ts';
import type { ContextCloneState } from './contracts.ts';

/** Context IDs are trusted identifiers, not arbitrary multiline log payloads. */
function assertContextIdentifier(value: string | undefined): void {
  if (value !== undefined && (typeof value !== 'string' || !value.length
    || value.length > MAX_IDENTIFIER_LENGTH || REQUEST_IDENTIFIER_CONTROL_PATTERN.test(value))) {
    throw new TypeError('Invalid request context');
  }
}

/** Bound recursive input so metadata cannot consume unbounded CPU or memory. */
function countValue(state: ContextCloneState, depth: number): void {
  state.nodes++;
  if (state.nodes > MAX_CONTEXT_VALUES || depth > MAX_CONTEXT_DEPTH) {
    throw new TypeError('Context attributes exceed limits');
  }
}

/** Count UTF-8 bytes rather than code units so the bound matches serialized text. */
function countText(state: ContextCloneState, text: string): void {
  state.bytes += Buffer.byteLength(text);
  if (state.bytes > MAX_CONTEXT_BYTES) throw new TypeError('Context attributes exceed limits');
}

/** Only JSON containers are accepted: class instances, symbols and cycles are rejected. */
function assertContainer(input: object, state: ContextCloneState): void {
  if (state.visiting.has(input) || Object.getOwnPropertySymbols(input).length) {
    throw new TypeError('Context attributes must be plain JSON data');
  }
  if (!Array.isArray(input) && ![Object.prototype, null].includes(Object.getPrototypeOf(input))) {
    throw new TypeError('Context attributes must be plain JSON data');
  }
}

/** Read descriptors directly; copying metadata must not execute a getter. */
function descriptorValue(descriptor: PropertyDescriptor | undefined): unknown {
  if (!descriptor || !('value' in descriptor)) throw new TypeError('Context accessors are not allowed');
  return descriptor.value;
}

function cloneArray(input: readonly unknown[], state: ContextCloneState, depth: number): readonly ContextValue[] {
  // Sparse arrays and extra properties are not representable by this JSON contract.
  if (input.length > MAX_CONTEXT_VALUES || Object.keys(input).length !== input.length) throw new TypeError('Invalid context array');
  const descriptors = Object.getOwnPropertyDescriptors(input);
  const result: ContextValue[] = [];
  for (let index = 0; index < input.length; index++) {
    result.push(cloneValue(descriptorValue(descriptors[String(index)]), state, depth + 1));
  }
  return Object.freeze(result);
}

function cloneObject(input: object, state: ContextCloneState, depth: number): Readonly<Record<string, ContextValue>> {
  const result: Record<string, ContextValue> = {};
  for (const [key, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(input))) {
    // Hidden fields have no equivalent in the public JSON metadata contract.
    if (!descriptor.enumerable) throw new TypeError('Context accessors are not allowed');
    countText(state, key);
    // defineProperty treats a '__proto__' key as data instead of invoking a setter.
    Object.defineProperty(result, key, { value: cloneValue(descriptorValue(descriptor), state, depth + 1), enumerable: true });
  }
  return Object.freeze(result);
}

function cloneValue(input: unknown, state: ContextCloneState, depth: number): ContextValue {
  countValue(state, depth);
  if (input === null || typeof input === 'boolean') return input;
  if (typeof input === 'number' && Number.isFinite(input)) return input;
  if (typeof input === 'string') { countText(state, input); return input; }
  if (typeof input !== 'object' || input === null) throw new TypeError('Context attributes must be plain JSON data');
  assertContainer(input, state);
  state.visiting.add(input);
  const result = Array.isArray(input) ? cloneArray(input, state, depth) : cloneObject(input, state, depth);
  state.visiting.delete(input);
  return result;
}

/** Attributes are a named JSON object; scalar and array roots are not metadata maps. */
function assertAttributesObject(attributes: unknown): void {
  if (attributes !== undefined && (attributes === null || typeof attributes !== 'object' || Array.isArray(attributes))) {
    throw new TypeError('Context attributes must be an object');
  }
}

/** Snapshot once per operation; later caller mutations cannot change its decisions. */
export function context(value: RequestContext = {}): RequestContext {
  assertContextIdentifier(value.requestId);
  assertContextIdentifier(value.tenantId);
  assertAttributesObject(value.attributes);
  const state: ContextCloneState = { nodes: 0, bytes: 0, visiting: new Set<object>() };
  const attributes = value.attributes === undefined ? undefined
    : cloneValue(value.attributes, state, 0) as Readonly<Record<string, ContextValue>>;
  return Object.freeze({
    ...(value.requestId === undefined ? {} : { requestId: value.requestId }),
    ...(value.tenantId === undefined ? {} : { tenantId: value.tenantId }),
    ...(attributes === undefined ? {} : { attributes }),
  });
}
