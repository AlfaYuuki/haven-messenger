-- HAVEN M1 identity/authentication schema.
-- D1 / SQLite. Timestamps are Unix milliseconds.
-- This migration contains no credentials or invitation secrets.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY CHECK (id IN ('owner-a', 'owner-b')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO accounts (id, status, created_at)
VALUES ('owner-a', 'active', unixepoch() * 1000),
       ('owner-b', 'active', unixepoch() * 1000);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  label TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
  created_at INTEGER NOT NULL,
  activated_at INTEGER,
  revoked_at INTEGER,
  CHECK (
    (status = 'pending' AND activated_at IS NULL AND revoked_at IS NULL) OR
    (status = 'active' AND activated_at IS NOT NULL AND revoked_at IS NULL) OR
    (status = 'revoked' AND revoked_at IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_devices_account_status
  ON devices(account_id, status);

CREATE TABLE IF NOT EXISTS passkey_credentials (
  credential_id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL UNIQUE REFERENCES devices(id),
  public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
  transports_json TEXT NOT NULL DEFAULT '[]',
  backup_eligible INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligible IN (0, 1)),
  backup_state INTEGER NOT NULL DEFAULT 0 CHECK (backup_state IN (0, 1)),
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS auth_challenges (
  challenge_hash TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('registration', 'authentication', 'device-approval')),
  account_id TEXT REFERENCES accounts(id),
  device_id TEXT REFERENCES devices(id),
  context_id TEXT,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_challenges_expiry
  ON auth_challenges(expires_at);

CREATE TABLE IF NOT EXISTS first_device_invitations (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_invitations_account_expiry
  ON first_device_invitations(account_id, expires_at);

CREATE TABLE IF NOT EXISTS device_authorization_requests (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  pending_device_id TEXT NOT NULL UNIQUE REFERENCES devices(id),
  pairing_token_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
  approved_by_device_id TEXT REFERENCES devices(id),
  expires_at INTEGER NOT NULL,
  resolved_at INTEGER,
  created_at INTEGER NOT NULL,
  CHECK (
    (status = 'pending' AND approved_by_device_id IS NULL AND resolved_at IS NULL) OR
    (status = 'approved' AND approved_by_device_id IS NOT NULL AND resolved_at IS NOT NULL) OR
    (status IN ('denied', 'expired') AND resolved_at IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_device_requests_account_status
  ON device_authorization_requests(account_id, status, expires_at);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  device_id TEXT NOT NULL REFERENCES devices(id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sessions_account_active
  ON sessions(account_id, revoked_at, expires_at);

CREATE INDEX IF NOT EXISTS idx_sessions_device_active
  ON sessions(device_id, revoked_at, expires_at);
