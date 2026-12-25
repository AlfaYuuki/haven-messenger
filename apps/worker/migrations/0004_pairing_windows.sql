-- HAVEN M1: one-use pairing windows opened by an authorized device.
-- Tokens are stored only as SHA-256 digests; one window authorizes one request.
CREATE TABLE IF NOT EXISTS device_pairing_windows (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  opened_by_device_id TEXT NOT NULL REFERENCES devices(id),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_by_request_id TEXT UNIQUE,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pairing_windows_account_expiry
  ON device_pairing_windows(account_id, expires_at);
