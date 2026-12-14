import type { DeviceRecord, DeviceUpdate, ExtensionStore, OperationContext } from 'oauth20-provider/storage';
import { copyRecord, hasEqualScopes, hasAuthorizationBinding, hasInitialRefreshBinding, isLive, isValidRefresh } from './validation.ts';
import { decode, entry, revokedId } from './atomic/records.ts';
import type { Connection } from './atomic/connection.ts';
import type { Condition } from './atomic/contracts.ts';

// Retain expired device hashes briefly so a late poll can receive expired_token.
const DEVICE_GRACE_MS = 60_000;

/** Approval binds a subject once. Only an approved request may issue tokens. */
function validTransition(current: DeviceRecord, input: DeviceUpdate): boolean {
  const { previous, next, now, accessToken: access, refreshToken: refresh } = input;
  if (current.version !== previous.version || !isLive(current, now) || next.version === current.version
    || current.deviceHash !== next.deviceHash || current.userCodeHash !== next.userCodeHash
    || current.expiresAt !== next.expiresAt || current.issuedAt !== next.issuedAt
    || next.tenantId !== current.tenantId || next.issuer !== current.issuer
    || next.clientId !== current.clientId || next.resource !== current.resource
    || !hasEqualScopes(next.scopes, current.scopes)) return false;

  if (current.status === 'consumed' || current.status === 'denied') return false;
  if (!access) {
    if (refresh || next.status === 'consumed') return false;
    if (current.status === 'approved') return next.status === 'approved' && current.subjectId === next.subjectId;
    if (next.status === 'approved') return !!next.subjectId;
    return (next.status === 'pending' || next.status === 'denied') && next.subjectId === undefined;
  }
  if (current.status !== 'approved' || next.status !== 'consumed' || !current.subjectId
    || next.subjectId !== current.subjectId || current.nextPollAt > now || !hasAuthorizationBinding(access, current)
    || access.issuedAt < current.issuedAt || !isLive(access, now)) return false;
  return !refresh || (isValidRefresh(refresh, now) && hasInitialRefreshBinding(refresh, access, current));
}

export function createExtensions(db: Connection): ExtensionStore {
  async function findDevice(digest: string, operation?: OperationContext): Promise<DeviceRecord | null> {
    const [raw] = await db.read(['device:' + digest], operation);
    return raw ? decode<DeviceRecord>(raw).record : null;
  }

  return {
    findDevice,
    async findDeviceByUserCode(digest, operation) {
      const [deviceHash] = await db.read(['user:' + digest], operation);
      return deviceHash ? findDevice(deviceHash, operation) : null;
    },
    async saveDevice(input, operation) {
      const record = copyRecord(input);
      const key = 'device:' + record.deviceHash;
      const user = 'user:' + record.userCodeHash;
      const retainUntil = record.expiresAt + DEVICE_GRACE_MS;
      const outcome = await db.commit({
        conditions: [{ key, expected: null }, { key: user, expected: null }],
        inserts: [entry(key, record, false, retainUntil), { key: user, value: record.deviceHash, retainUntil }],
        replacements: [], expiresAt: record.expiresAt,
      }, operation);
      return outcome === 'committed';
    },
    async updateDevice(input, operation) {
      const next = copyRecord(input.next);
      const access = input.accessToken && copyRecord(input.accessToken);
      const refresh = input.refreshToken && copyRecord(input.refreshToken);
      const update = { previous: copyRecord(input.previous), next, now: input.now,
        ...(access ? { accessToken: access } : {}), ...(refresh ? { refreshToken: refresh } : {}) };
      const key = 'device:' + next.deviceHash;
      const [raw] = await db.read([key], operation);
      if (!raw || !validTransition(decode<DeviceRecord>(raw).record, update)) return false;
      const conditions: Condition[] = [{ key, expected: raw }];
      const inserts = [];
      if (access) {
        conditions.push({ key: revokedId(access), expected: null });
        inserts.push(entry('access:' + access.tokenHash, access));
        if (refresh) inserts.push(entry('refresh:' + refresh.tokenHash, refresh));
      }
      const result = await db.commit({ conditions, inserts,
        replacements: [entry(key, next, false, next.expiresAt + DEVICE_GRACE_MS)],
        expiresAt: Math.min(next.expiresAt, access?.expiresAt ?? Infinity, refresh?.expiresAt ?? Infinity),
      }, operation);
      return result === 'committed';
    },
    async claimDPoPProof(digest, expiresAt, now, operation) {
      const key = 'proof:' + digest;
      const [current] = await db.read([key], operation);
      if (current === undefined || !Number.isSafeInteger(expiresAt) || expiresAt <= now
        || (current !== null && !(Number(current) <= now))) return false;
      const outcome = await db.commit({
        conditions: [{ key, expected: current }], inserts: [],
        replacements: [{ key, value: String(expiresAt), retainUntil: expiresAt }], expiresAt,
      }, operation);
      return outcome === 'committed';
    },
  };
}
