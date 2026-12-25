#!/usr/bin/env node
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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

const directory = mkdtempSync(join(tmpdir(), 'haven-invitation-'));
const sqlPath = join(directory, 'invitation.sql');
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
  console.log('\nOne-time invitation (shown once; share through a private channel):');
  console.log(token);
  console.log('Expires in 60 minutes. The database stores only its SHA-256 digest.');
} catch {
  console.error('\nInvitation was not issued. Check Wrangler installation, authentication, D1 configuration, and migration status.');
  process.exitCode = 1;
} finally {
  rmSync(directory, { recursive: true, force: true });
}
