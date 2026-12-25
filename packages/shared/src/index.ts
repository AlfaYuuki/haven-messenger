export const HAVEN_PRODUCT_NAME = 'HAVEN' as const;
export const HAVEN_ACCOUNT_LIMIT = 2 as const;

export {
  ACCOUNT_SLOTS,
  canAccessAccount,
  canApproveDevice,
  isAccountSlot,
} from './identity';

export type {
  AccountIdentity,
  AccountSlot,
  AccountStatus,
  DeviceAuthorizationRequest,
  DeviceAuthorizationStatus,
  DeviceIdentity,
  DeviceStatus,
} from './identity';
