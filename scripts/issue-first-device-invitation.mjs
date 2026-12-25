#!/usr/bin/env node
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';

const accountId = process.argv[2];
if (accountId !== 'owner-a' && accountId !== 'owner-b') {
  console.error('Usage: node scripts/issue-first-device-invitation.mjs owner-a|owner-b');
  process.exit(2);
}

const token = randomBytes(32).toString('base64url');
const tokenHash = createHash('sha256').update(token, 'utf8').digest('hex');
const now = Date.now();
const expiresAt = now + 60 * 60 * 1000;
const sql = [
  'INSERT INTO first_device_invitations (token_hash, account_id, expires_at, created_at)',
  `VALUES ('${tokenHash}', '${accountId}', ${expiresAt}, ${now});`,
].join(' ');

try {
  if (process.platform === 'win32') {
    // cmd.exe is required to launch pnpm.cmd on Windows. The SQL is composed
    // only from a fixed table statement, an allowlisted account ID, hex digest,
    // and numeric timestamps; quote it as one argument for cmd.exe.
    const command = `pnpm exec wrangler d1 execute haven-db --remote --command="${sql}"`;
    execFileSync(process.env.ComSpec ?? 'cmd.exe', ['/d', '/s', '/c', command], { stdio: 'inherit' });
  } else {
    execFileSync('pnpm', [
      'exec', 'wrangler', 'd1', 'execute', 'haven-db', '--remote', '--command', sql,
    ], { stdio: 'inherit' });
  }
  console.log('\nOne-time invitation (shown once; share through a private channel):');
  console.log(token);
  console.log('Expires in 60 minutes. The database stores only its SHA-256 digest.');
} catch {
  console.error('\nInvitation was not issued. Check Wrangler installation, authentication, D1 configuration, and migration status.');
  process.exit(1);
}
