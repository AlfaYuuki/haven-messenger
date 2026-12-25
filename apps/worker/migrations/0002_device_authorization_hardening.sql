-- HAVEN M1 security remediation.
-- Add explicit bootstrap completion and single-use device approvals.
-- Timestamps are Unix milliseconds.

ALTER TABLE accounts ADD COLUMN first_device_enrolled_at INTEGER;

ALTER TABLE device_authorization_requests
  ADD COLUMN consumed_at INTEGER;

ALTER TABLE device_authorization_requests
  ADD COLUMN verification_code_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_device_requests_approver_status
  ON device_authorization_requests(approved_by_device_id, status, expires_at);

CREATE TABLE IF NOT EXISTS auth_rate_limits (
  bucket_key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  hits INTEGER NOT NULL CHECK (hits >= 0)
);

CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_window
  ON auth_rate_limits(window_start);
