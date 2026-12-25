export const ACCOUNT_SLOTS = ['owner-a', 'owner-b'] as const;

export type AccountSlot = (typeof ACCOUNT_SLOTS)[number];
export type AccountStatus = 'active' | 'disabled';
export type DeviceStatus = 'pending' | 'active' | 'revoked';
export type DeviceAuthorizationStatus = 'pending' | 'approved' | 'denied' | 'expired';

export interface AccountIdentity {
  id: AccountSlot;
  status: AccountStatus;
}

export interface DeviceIdentity {
  id: string;
  accountId: AccountSlot;
  label: string;
  status: DeviceStatus;
}

export interface DeviceAuthorizationRequest {
  id: string;
  accountId: AccountSlot;
  pendingDeviceId: string;
  status: DeviceAuthorizationStatus;
  expiresAt: number;
}

export function isAccountSlot(value: string): value is AccountSlot {
  return (ACCOUNT_SLOTS as readonly string[]).includes(value);
}

export function canAccessAccount(device: Pick<DeviceIdentity, 'accountId' | 'status'>): boolean {
  return device.status === 'active';
}

export function canApproveDevice(
  approver: Pick<DeviceIdentity, 'accountId' | 'status'>,
  request: Pick<DeviceAuthorizationRequest, 'accountId' | 'status' | 'expiresAt'>,
  now: number,
): boolean {
  return (
    approver.status === 'active' &&
    request.status === 'pending' &&
    approver.accountId === request.accountId &&
    request.expiresAt > now
  );
}
