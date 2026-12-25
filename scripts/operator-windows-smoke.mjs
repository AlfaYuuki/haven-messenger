import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { tmpdir } from 'node:os';

if (process.platform !== 'win32') {
  console.log('Windows operator smoke test skipped: this test must run on Windows.');
  process.exit(0);
}

const directory = mkdtempSync(join(tmpdir(), 'haven-windows-smoke-'));
try {
  const binDirectory = join(directory, 'bin');
  const tempWithSpaces = join(directory, 'temp path with spaces');
  const capturePath = join(directory, 'captured-args.txt');
  mkdirSync(binDirectory);
  mkdirSync(tempWithSpaces);
  writeFileSync(
    join(binDirectory, 'pnpm.cmd'),
    '@echo off\r\nsetlocal\r\n:loop\r\nif "%~1"=="" goto done\r\n>>"%HAVEN_TEST_CAPTURE%" echo(%~1\r\nshift\r\ngoto loop\r\n:done\r\nendlocal\r\nexit /b 0\r\n',
    'utf8',
  );

  const env = { ...process.env };
  const pathKey = Object.keys(env).find((key) => key.toLowerCase() === 'path') ?? 'PATH';
  env[pathKey] = `${binDirectory}${delimiter}${env[pathKey] ?? ''}`;
  env.HAVEN_TEST_CAPTURE = capturePath;
  env.HAVEN_CONFIRM_ACCOUNT_RECOVERY = 'owner-a';
  env.TEMP = tempWithSpaces;
  env.TMP = tempWithSpaces;

  for (const [script, account] of [
    ['issue-first-device-invitation.mjs', 'owner-a'],
    ['recover-account.mjs', 'owner-a'],
  ]) {
    const result = spawnSync(
      process.execPath,
      [join(process.cwd(), 'scripts', script), account],
      { cwd: process.cwd(), env, encoding: 'utf8' },
    );
    assert.equal(result.status, 0, `${script} failed on Windows (exit ${result.status}).`);
  }

  const captured = readFileSync(capturePath, 'utf8');
  assert.equal((captured.match(/--remote/gu) ?? []).length, 2, 'Both scripts must target the remote flag in the mocked CLI call.');
  assert.equal((captured.match(/--file/gu) ?? []).length, 2, 'Both scripts must pass their temporary SQL file.');
  assert.equal((captured.match(/--yes/gu) ?? []).length, 2, 'Both scripts must explicitly pass --yes.');
  assert.match(captured, /wrangler/gu);
  const sqlArguments = captured.split(/\r?\n/u).filter((argument) => argument.endsWith('.sql'));
  assert.equal(sqlArguments.length, 2, 'Each temporary SQL path must arrive as exactly one argument.');
  assert.ok(sqlArguments.every((argument) => argument.includes('temp path with spaces')), 'SQL paths with spaces must survive command-line parsing.');
  console.log('Windows operator smoke test passed; Wrangler was mocked and no Cloudflare account was contacted.');
} finally {
  rmSync(directory, { recursive: true, force: true });
}
