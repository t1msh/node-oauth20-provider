import type { HttpHeaders } from '../core/types.ts';
import { validateFormEncoding, validateFormSize, validateHeaderValue, validateScopeList, validateUniqueParameter } from './validation.ts';

export function header(headers: HttpHeaders, name: string): string | undefined {
  let matches = 0;
  let selected: unknown;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name && value !== undefined) { matches++; selected = value; }
  }
  validateHeaderValue(matches, selected);
  return selected;
}

export function form(raw: string, multipleResources = false): URLSearchParams {
  validateFormSize(raw);
  validateFormEncoding(raw);
  const parameters = new URLSearchParams(raw);
  const names = new Set<string>();
  for (const [name] of parameters) {
    if (!multipleResources || name !== 'resource') validateUniqueParameter(name, names);
    names.add(name);
  }
  if (multipleResources) parameters.delete('resource', '');
  // RFC 6749 §3.2: treat empty values as omitted, after rejecting duplicates.
  for (const name of names) if (parameters.get(name) === '') parameters.delete(name);
  return parameters;
}

export function scopeList(value: string): readonly string[] {
  validateScopeList(value);
  return Object.freeze([...new Set(value.split(' '))]);
}
