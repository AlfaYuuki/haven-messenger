import { describe, expect, it } from 'vitest';
import {
  ACCOUNT_SLOTS,
  canAccessAccount,
  canApproveDevice,
  isAccountSlot,
  type DeviceAuthorizationRequest,
  type DeviceIdentity,
} from './identity';

describe('HAVEN identity contracts', () => {
  it('exposes exactly the two approved account slots', () => {
    expect(ACCOUNT_SLOTS).toEqual(['owner-a', 'owner-b']);
    expect(isAccountSlot('owner-a')).toBe(true);
    expect(isAccountSlot('owner-b')).toBe(true);
    expect(isAccountSlot('owner-c')).toBe(false);
  });

  it('allows account access only to active devices', () => {
    expect(canAccessAccount({ accountId: 'owner-a', status: 'active' })).toBe(true);
    expect(canAccessAccount({ accountId: 'owner-a', status: 'pending' })).toBe(false);
    expect(canAccessAccount({ accountId: 'owner-a', status: 'revoked' })).toBe(false);
  });

  it('requires an active device from the same account to approve a pending request', () => {
    const approver: DeviceIdentity = {
      id: 'device-a1',
      accountId: 'owner-a',
      label: 'Primary device',
      status: 'active',
    };
    const request: DeviceAuthorizationRequest = {
      id: 'request-b1',
      accountId: 'owner-a',
      pendingDeviceId: 'device-a2',
      status: 'pending',
      expiresAt: 2_000,
    };

    expect(canApproveDevice(approver, request, 1_000)).toBe(true);
    expect(canApproveDevice({ ...approver, accountId: 'owner-b' }, request, 1_000)).toBe(false);
    expect(canApproveDevice({ ...approver, status: 'revoked' }, request, 1_000)).toBe(false);
    expect(canApproveDevice(approver, { ...request, status: 'approved' }, 1_000)).toBe(false);
    expect(canApproveDevice(approver, request, 2_000)).toBe(false);
  });
});
