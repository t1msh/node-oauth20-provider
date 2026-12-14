import { lifetime } from '../internal.ts';
import type { AuthorizationServerOptions, DeviceStore } from '../types.ts';
import { DEFAULT_DEVICE_TTL, DEFAULT_INTERVAL, MAX_DEVICE_TTL, MAX_INTERVAL } from './constants.ts';

export interface DeviceConfiguration {
  readonly store: DeviceStore;
  readonly verificationUri: string;
  readonly ttl: number;
  readonly interval: number;
}

function supportsDeviceStore(store: object): store is DeviceStore {
  for (const name of ['saveDevice', 'findDevice', 'findDeviceByUserCode', 'updateDevice'] as const) {
    if (typeof (store as Partial<DeviceStore>)[name] !== 'function') return false;
  }
  return true;
}

export function deviceConfiguration(options: AuthorizationServerOptions): DeviceConfiguration | undefined {
  const { device, store } = options;
  if (device === undefined) return undefined;
  if (!device || typeof device.verificationUri !== 'string') throw new TypeError('Device verification URI is required');
  const url = new URL(device.verificationUri);
  if (url.protocol !== 'https:' || url.username || url.password || device.verificationUri.includes('#')
    || url.searchParams.has('user_code')) throw new TypeError('Invalid device verification URI');
  if (!supportsDeviceStore(store)) throw new TypeError('Device flow requires DeviceStore');
  const ttl = lifetime(device.ttl ?? DEFAULT_DEVICE_TTL, MAX_DEVICE_TTL);
  const interval = lifetime(device.interval ?? DEFAULT_INTERVAL, MAX_INTERVAL);
  if (interval >= ttl) throw new TypeError('Device polling interval must be shorter than its lifetime');
  return Object.freeze({ store, verificationUri: url.href, ttl, interval });
}
