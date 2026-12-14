import type { RequestExecution } from '../runtime/contracts.ts';
import type { DeviceRecord, DeviceUpdate } from '../types.ts';
import { OAuthError } from '../errors.ts';
import { isLiveDevice } from './validation.ts';

/** Use the request's operation budget and wait for every atomic write to settle. */
export function deviceStorage(execution: RequestExecution) {
  const { storage, clock, configuration } = execution;
  if (!configuration.device) throw new OAuthError('unsupported_grant_type');
  const { store } = configuration.device;
  return {
    async save(record: DeviceRecord) {
      return await storage.write(function save(operation) { return store.saveDevice(record, operation); }) === true;
    },
    byUser(digest: string) {
      return storage.read(function lookup(operation) { return store.findDeviceByUserCode(digest, operation); });
    },
    byDevice(digest: string) {
      return storage.read(function lookup(operation) { return store.findDevice(digest, operation); });
    },
    async update(input: Omit<DeviceUpdate, 'now'>) {
      const now = clock.now();
      if (!isLiveDevice(input.previous, now)) throw new OAuthError('expired_token');
      return await storage.write(function update(operation) { return store.updateDevice({ ...input, now }, operation); }) === true;
    },
  };
}
