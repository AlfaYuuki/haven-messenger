-- HAVEN M1 security remediation.
-- Add explicit bootstrap completion, single-use device approvals, and one-device invitation claims.
-- Timestamps are Unix milliseconds.

ALTER TABLE accounts ADD COLUMN first_device_enrolled_at INTEGER;

ALTER TABLE first_device_invitations ADD COLUMN used_by_device_id TEXT;

ALTER TABLE device_authorization_requests
  ADD COLUMN consumed_at INTEGER;

ALTER TABLE device_authorization_requests
  ADD COLUMN verification_code_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_device_requests_approver_status
  ON device_authorization_requests(approved_by_device_id, status, expires_at);

