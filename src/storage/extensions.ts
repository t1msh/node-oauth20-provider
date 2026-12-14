import type { OperationContext } from '../core/contracts/context.ts';
import type { AccessTokenRecord, RefreshTokenRecord } from './contracts.ts';

export interface DPoPReplayStore {
  /** Accept a digest only once in the entire acceptance window, across processes. */
  claimDPoPProof(digest: string, expiresAt: number, now: number, operation?: OperationContext): Promise<boolean>;
}

export interface DeviceRecord {
  readonly deviceHash: string;
  readonly userCodeHash: string;
  readonly version: string;
  readonly issuer?: string;
  readonly tenantId?: string;
  readonly clientId: string;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly intervalMs: number;
  readonly nextPollAt: number;
  readonly status: 'pending' | 'approved' | 'denied' | 'consumed';
  readonly subjectId?: string;
}

export interface DeviceUpdate {
  readonly previous: DeviceRecord;
  readonly next: DeviceRecord;
  readonly now: number;
  readonly accessToken?: AccessTokenRecord;
  readonly refreshToken?: RefreshTokenRecord;
}

export interface DeviceStore {
  /** Reserve the device and user code hashes together. */
  saveDevice(record: DeviceRecord, operation?: OperationContext): Promise<boolean>;
  findDevice(deviceHash: string, operation?: OperationContext): Promise<DeviceRecord | null>;
  findDeviceByUserCode(userCodeHash: string, operation?: OperationContext): Promise<DeviceRecord | null>;
  /** Compare the prior revision. Consumption and credential issuance share one commit. */
  updateDevice(input: DeviceUpdate, operation?: OperationContext): Promise<boolean>;
}

export interface ExtensionStore extends DeviceStore, DPoPReplayStore {}
