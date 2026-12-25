#!/usr/bin/env node
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const accountId = process.argv[2];
if (accountId !== 'owner-a' && accountId !== 'owner-b') {
  console.error('Usage: HAVEN_CONFIRM_ACCOUNT_RECOVERY=owner-a node scripts/recover-account.mjs owner-a');
  process.exit(2);
}
if (process.env.HAVEN_CONFIRM_ACCOUNT_RECOVERY !== accountId) {
  console.error('Recovery refused. Set HAVEN_CONFIRM_ACCOUNT_RECOVERY to the exact account ID to confirm this destructive operation.');
  process.exit(2);
}

const token = randomBytes(32).toString('base64url');
const tokenHash = createHash('sha256').update(token, 'utf8').digest('hex');
const now = Date.now();
const expiresAt = now + 60 * 60 * 1000;
const sql = `
UPDATE device_authorization_requests
  SET status = 'denied', resolved_at = ${now}, consumed_at = COALESCE(consumed_at, ${now})
  WHERE account_id = '${accountId}' AND status IN ('pending', 'approved');
UPDATE sessions SET revoked_at = ${now}
  WHERE account_id = '${accountId}' AND revoked_at IS NULL;
UPDATE devices SET status = 'revoked', revoked_at = ${now}
  WHERE account_id = '${accountId}' AND status IN ('pending', 'active');
DELETE FROM passkey_credentials
  WHERE device_id IN (SELECT id FROM devices WHERE account_id = '${accountId}');
DELETE FROM auth_challenges WHERE account_id = '${accountId}';
DELETE FROM device_pairing_windows WHERE account_id = '${accountId}';
DELETE FROM first_device_invitations WHERE account_id = '${accountId}';
UPDATE accounts SET first_device_enrolled_at = NULL
  WHERE id = '${accountId}' AND status = 'active';
INSERT INTO first_device_invitations (token_hash, account_id, expires_at, created_at)
  SELECT '${tokenHash}', id, ${expiresAt}, ${now}
  FROM accounts WHERE id = '${accountId}' AND status = 'active';
`.trim();

const directory = mkdtempSync(join(tmpdir(), 'haven-recovery-'));
const sqlPath = join(directory, 'recovery.sql');
writeFileSync(sqlPath, sql, { encoding: 'utf8', mode: 0o600 });

try {
  const args = [
    '--filter', '@haven/worker', 'exec', 'wrangler',
    'd1', 'execute', 'haven-db', '--remote',
    '--config', 'wrangler.toml', '--file', sqlPath, '--yes',
  ];
  if (process.platform === 'win32') {
    const quote = (value) => `"${String(value).replaceAll('"', '""')}"`;
    const command = `pnpm ${args.map(quote).join(' ')}`;
    execFileSync(process.env.ComSpec ?? 'cmd.exe', ['/d', '/s', '/c', command], { stdio: 'inherit', windowsVerbatimArguments: true });
  } else {
    execFileSync('pnpm', args, { stdio: 'inherit' });
  }
  console.log('\nAccount recovery completed. All existing devices and sessions were revoked.');
  console.log('One-time first-device invitation (shown once; share through a private channel):');
  console.log(token);
  console.log('Expires in 60 minutes. The database stores only its SHA-256 digest.');
} catch {
  console.error('\nRecovery did not complete. Do not use the invitation. Check Wrangler authentication and the remote D1 migration state.');
  process.exitCode = 1;
} finally {
  rmSync(directory, { recursive: true, force: true });
}
