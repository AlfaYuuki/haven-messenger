import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mockedWebAuthn = vi.hoisted(() => ({
  generateRegistrationOptions: vi.fn(),
  generateAuthenticationOptions: vi.fn(),
  verifyRegistrationResponse: vi.fn(),
  verifyAuthenticationResponse: vi.fn(),
}));

vi.mock('@simplewebauthn/server', () => mockedWebAuthn);

import worker from './index.ts';

const pairingToken = 'pairing-token-for-integration-tests-1234567890';
const approverId = '11111111-1111-4111-8111-111111111111';
const pendingDeviceId = '22222222-2222-4222-8222-222222222222';
const requestId = '33333333-3333-4333-8333-333333333333';

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function makeD1(database) {
  const wrap = (sql, values = []) => ({
    bind(...nextValues) {
      return wrap(sql, nextValues);
    },
    first() {
      return database.prepare(sql).get(...values) ?? null;
    },
    all() {
      return { results: database.prepare(sql).all(...values) };
    },
    run() {
      const result = database.prepare(sql).run(...values);
      return { meta: { changes: Number(result.changes) } };
    },
  });

  return {
    prepare(sql) {
      return wrap(sql);
    },
    batch(statements) {
      database.exec('BEGIN');
      try {
        const results = statements.map((statement) => statement.run());
        database.exec('COMMIT');
        return results;
      } catch (error) {
        database.exec('ROLLBACK');
        throw error;
      }
    },
  };
}

function makeEnvironment(database) {
  return {
    DB: makeD1(database),
    ASSETS: { fetch: async () => new Response('asset') },
    RP_ID: 'localhost',
    APP_ORIGIN: 'http://localhost:8787',
  };
}

function makeRegistrationResponse(challenge) {
  return {
    id: 'credential-new',
    rawId: 'credential-new',
    type: 'public-key',
    response: {
      clientDataJSON: Buffer.from(JSON.stringify({ challenge, type: 'webauthn.create', origin: 'http://localhost:8787' })).toString('base64url'),
    },
  };
}

const sessionToken = 'integration-session-token-with-32-bytes-minimum';

function seedSession(database) {
  const now = Date.now();
  database.prepare(
    `INSERT INTO sessions (id, token_hash, account_id, device_id, created_at, expires_at, last_seen_at)
     VALUES ('55555555-5555-4555-8555-555555555555', ?, 'owner-a', ?, ?, ?, ?)`,
  ).run(sha256(sessionToken), approverId, now, now + 60 * 60 * 1000, now);
}

function makeAuthenticationResponse(challenge) {
  return {
    id: 'credential-approver',
    rawId: 'credential-approver',
    type: 'public-key',
    response: {
      clientDataJSON: Buffer.from(JSON.stringify({ challenge, type: 'webauthn.get', origin: 'http://localhost:8787' })).toString('base64url'),
      authenticatorData: '',
      signature: '',
      userHandle: null,
    },
  };
}

async function getStepUpAssertion(env, contextId) {
  const optionsRequest = new Request('http://localhost:8787/api/auth/step-up/options', {
    method: 'POST',
    headers: {
      Origin: 'http://localhost:8787',
      Cookie: `__Host-haven_session=${sessionToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ contextId }),
  });
  const optionsResponse = await worker.fetch(optionsRequest, env);
  expect(optionsResponse.status).toBe(200);
  return makeAuthenticationResponse('step-up-challenge');
}

describe('device enrollment transaction guarantees', () => {
  let database;
  let env;

  beforeEach(() => {
    database = new DatabaseSync(':memory:');
    database.exec(readFileSync(new URL('../migrations/0001_identity.sql', import.meta.url), 'utf8'));
    database.exec(readFileSync(new URL('../migrations/0002_auth_rate_limits.sql', import.meta.url), 'utf8'));
    database.exec(readFileSync(new URL('../migrations/0003_device_authorization_hardening.sql', import.meta.url), 'utf8'));
    database.exec(readFileSync(new URL('../migrations/0004_pairing_windows.sql', import.meta.url), 'utf8'));
    env = makeEnvironment(database);

    mockedWebAuthn.generateRegistrationOptions.mockResolvedValue({ challenge: 'pairing-registration-challenge' });
    mockedWebAuthn.generateAuthenticationOptions.mockResolvedValue({ challenge: 'step-up-challenge' });
    mockedWebAuthn.verifyRegistrationResponse.mockResolvedValue({
      verified: true,
      registrationInfo: {
        credentialDeviceType: 'singleDevice',
        credentialBackedUp: false,
        credential: {
          id: 'credential-new',
          publicKey: new Uint8Array([1, 2, 3]),
          counter: 0,
          transports: ['internal'],
        },
      },
    });
    mockedWebAuthn.verifyAuthenticationResponse.mockResolvedValue({
      verified: true,
      authenticationInfo: {
        newCounter: 1,
        credentialBackedUp: false,
      },
    });

    const now = Date.now();
    database.prepare(
      `INSERT INTO devices (id, account_id, label, status, created_at, activated_at)
       VALUES (?, 'owner-a', 'Approved laptop', 'active', ?, ?)`,
    ).run(approverId, now, now);
    database.prepare(
      `INSERT INTO passkey_credentials
       (credential_id, device_id, public_key, sign_count, transports_json, created_at)
       VALUES ('credential-approver', ?, ?, 0, '["internal"]', ?)`,
    ).run(approverId, new Uint8Array([9, 9, 9]), now);

    database.prepare(
      `INSERT INTO devices (id, account_id, label, status, created_at)
       VALUES (?, 'owner-a', 'New phone', 'pending', ?)`,
    ).run(pendingDeviceId, now);
    database.prepare(
      `INSERT INTO device_authorization_requests
       (id, account_id, pending_device_id, pairing_token_hash, verification_code_hash,
        status, approved_by_device_id, expires_at, resolved_at, created_at)
       VALUES (?, 'owner-a', ?, ?, ?, 'approved', ?, ?, ?, ?)`,
    ).run(requestId, pendingDeviceId, sha256(pairingToken), sha256('ABCD2345'), approverId, now + 60_000, now, now);
  });

  afterEach(() => {
    database?.close();
    vi.clearAllMocks();
  });

  async function beginRegistration() {
    const optionsRequest = new Request('http://localhost:8787/api/devices/requests/registration/options', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken }),
    });
    const optionsResponse = await worker.fetch(optionsRequest, env);
    expect(optionsResponse.status).toBe(200);
    return makeRegistrationResponse('pairing-registration-challenge');
  }

  it('rate-limits repeated passkey login challenge requests', async () => {
    let challengeNumber = 0;
    mockedWebAuthn.generateAuthenticationOptions.mockImplementation(async () => ({
      challenge: `login-rate-limit-${++challengeNumber}`,
    }));
    const requestLoginOptions = () => worker.fetch(new Request('http://localhost:8787/api/auth/login/options', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: '{}',
    }), env);

    for (let attempt = 0; attempt < 10; attempt += 1) {
      const result = await requestLoginOptions();
      expect(result.status).toBe(200);
    }
    const limited = await requestLoginOptions();
    expect(limited.status).toBe(429);
    expect(database.prepare('SELECT hits FROM auth_rate_limits').get().hits).toBe(11);
  });

  it('rejects an invalid WebAuthn relying-party configuration', async () => {
    const invalidEnv = { ...env, RP_ID: 'not-the-origin.example' };
    const result = await worker.fetch(new Request('http://localhost:8787/health'), invalidEnv);
    expect(result.status).toBe(503);
  });

  it('rejects state-changing requests from an untrusted origin', async () => {
    const request = new Request('http://localhost:8787/api/auth/login/options', {
      method: 'POST',
      headers: { Origin: 'https://attacker.example', 'Content-Type': 'application/json' },
      body: '{}',
    });
    const result = await worker.fetch(request, env);
    expect(result.status).toBe(403);
    expect(database.prepare('SELECT COUNT(*) AS total FROM auth_challenges').get().total).toBe(0);
  });

  it('rejects an expired session', async () => {
    const now = Date.now();
    database.prepare(
      `INSERT INTO sessions (id, token_hash, account_id, device_id, created_at, expires_at, last_seen_at)
       VALUES ('88888888-8888-4888-8888-888888888888', ?, 'owner-a', ?, ?, ?, ?)`,
    ).run(sha256(sessionToken), approverId, now - 10_000, now - 1, now - 10_000);
    const request = new Request('http://localhost:8787/api/me', {
      headers: { Cookie: `__Host-haven_session=${sessionToken}` },
    });
    const result = await worker.fetch(request, env);
    expect(result.status).toBe(401);
  });

  it('rejects cross-account device approval', async () => {
    const otherDeviceId = '99999999-9999-4999-8999-999999999999';
    const otherRequestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const now = Date.now();
    database.prepare(
      `INSERT INTO devices (id, account_id, label, status, created_at)
       VALUES (?, 'owner-b', 'Other account phone', 'pending', ?)`,
    ).run(otherDeviceId, now);
    database.prepare(
      `INSERT INTO device_authorization_requests
       (id, account_id, pending_device_id, pairing_token_hash, verification_code_hash, status, expires_at, created_at)
       VALUES (?, 'owner-b', ?, ?, ?, 'pending', ?, ?)`,
    ).run(otherRequestId, otherDeviceId, sha256('other-account-pairing-token'), sha256('ABCD2345'), now + 60_000, now);
    seedSession(database);
    const assertion = await getStepUpAssertion(env, `approve:${otherRequestId}`);
    const request = new Request('http://localhost:8787/api/devices/requests/approve', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:8787',
        Cookie: `__Host-haven_session=${sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ requestId: otherRequestId, pairingCode: 'ABCD2345', response: assertion }),
    });
    const result = await worker.fetch(request, env);
    expect(result.status).toBe(409);
    expect(database.prepare('SELECT status FROM device_authorization_requests WHERE id = ?').get(otherRequestId).status).toBe('pending');
    expect(database.prepare('SELECT revoked_at FROM sessions WHERE token_hash = ?').get(sha256(sessionToken)).revoked_at).toBeNull();
  });

  it('rejects oversized JSON bodies', async () => {
    const request = new Request('http://localhost:8787/api/auth/login/verify', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ response: { id: 'credential-unknown', padding: 'x'.repeat(70 * 1024) } }),
    });
    const result = await worker.fetch(request, env);
    expect(result.status).toBe(400);
  });

  it('requires a fresh passkey assertion and rotates the session when approving a device', async () => {
    database.prepare(
      `UPDATE device_authorization_requests
       SET status = 'pending', approved_by_device_id = NULL, resolved_at = NULL, consumed_at = NULL
       WHERE id = ?`,
    ).run(requestId);
    seedSession(database);
    const response = await getStepUpAssertion(env, `approve:${requestId}`);

    const approveRequest = new Request('http://localhost:8787/api/devices/requests/approve', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:8787',
        Cookie: `__Host-haven_session=${sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ requestId, pairingCode: 'ABCD2345', response }),
    });
    const result = await worker.fetch(approveRequest, env);

    expect(result.status).toBe(200);
    expect(result.headers.get('Set-Cookie')).toContain('__Host-haven_session=');
    expect(result.headers.get('Set-Cookie')).not.toContain(sessionToken);
    expect(database.prepare('SELECT status FROM device_authorization_requests WHERE id = ?').get(requestId).status).toBe('approved');
    expect(database.prepare('SELECT revoked_at FROM sessions WHERE token_hash = ?').get(sha256(sessionToken)).revoked_at).not.toBeNull();
    expect(database.prepare('SELECT COUNT(*) AS total FROM sessions WHERE account_id = ? AND revoked_at IS NULL').get('owner-a').total).toBe(1);
  });

  it('requires fresh passkey verification and rotates the session when revoking a device', async () => {
    const targetId = '66666666-6666-4666-8666-666666666666';
    const now = Date.now();
    database.prepare(
      `INSERT INTO devices (id, account_id, label, status, created_at, activated_at)
       VALUES (?, 'owner-a', 'Old tablet', 'active', ?, ?)`,
    ).run(targetId, now, now);
    database.prepare(
      'UPDATE device_authorization_requests SET approved_by_device_id = ? WHERE id = ?',
    ).run(targetId, requestId);
    seedSession(database);
    const response = await getStepUpAssertion(env, `revoke:${targetId}`);

    const revokeRequest = new Request(`http://localhost:8787/api/devices/${targetId}/revoke`, {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:8787',
        Cookie: `__Host-haven_session=${sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ response }),
    });
    const result = await worker.fetch(revokeRequest, env);

    expect(result.status).toBe(200);
    expect(result.headers.get('Set-Cookie')).toContain('__Host-haven_session=');
    expect(database.prepare('SELECT status FROM devices WHERE id = ?').get(targetId).status).toBe('revoked');
    expect(database.prepare('SELECT status FROM device_authorization_requests WHERE id = ?').get(requestId).status).toBe('denied');
    expect(database.prepare('SELECT status FROM devices WHERE id = ?').get(pendingDeviceId).status).toBe('revoked');
    expect(database.prepare('SELECT COUNT(*) AS total FROM device_pairing_windows WHERE account_id = ?').get('owner-a').total).toBe(0);
    expect(database.prepare('SELECT revoked_at FROM sessions WHERE token_hash = ?').get(sha256(sessionToken)).revoked_at).not.toBeNull();
    expect(database.prepare('SELECT COUNT(*) AS total FROM sessions WHERE account_id = ? AND revoked_at IS NULL').get('owner-a').total).toBe(1);
  });

  it('does not approve a request when the comparison code does not match', async () => {
    database.prepare(
      `UPDATE device_authorization_requests
       SET status = 'pending', approved_by_device_id = NULL, resolved_at = NULL, consumed_at = NULL
       WHERE id = ?`,
    ).run(requestId);
    seedSession(database);
    const response = await getStepUpAssertion(env, `approve:${requestId}`);

    const approveRequest = new Request('http://localhost:8787/api/devices/requests/approve', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:8787',
        Cookie: `__Host-haven_session=${sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ requestId, pairingCode: 'ZZZZZZZZ', response }),
    });
    const result = await worker.fetch(approveRequest, env);

    expect(result.status).toBe(409);
    expect(database.prepare('SELECT status FROM device_authorization_requests WHERE id = ?').get(requestId).status).toBe('pending');
    expect(database.prepare('SELECT revoked_at FROM sessions WHERE token_hash = ?').get(sha256(sessionToken)).revoked_at).toBeNull();
  });

  it('logout-all revokes sessions and invalidates outstanding approvals', async () => {
    seedSession(database);
    const now = Date.now();
    database.prepare(
      `INSERT INTO device_pairing_windows
       (id, account_id, opened_by_device_id, token_hash, expires_at, created_at)
       VALUES ('44444444-4444-4444-8444-444444444444', 'owner-a', ?, ?, ?, ?)`,
    ).run(approverId, sha256('unused-pairing-window-token'), now + 600_000, now);
    const response = await getStepUpAssertion(env, 'logout-all');

    const logoutRequest = new Request('http://localhost:8787/api/auth/logout-all', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:8787',
        Cookie: `__Host-haven_session=${sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ response }),
    });
    const result = await worker.fetch(logoutRequest, env);

    expect(result.status).toBe(200);
    expect(result.headers.get('Set-Cookie')).toContain('Max-Age=0');
    expect(database.prepare('SELECT revoked_at FROM sessions WHERE token_hash = ?').get(sha256(sessionToken)).revoked_at).not.toBeNull();
    expect(database.prepare('SELECT status FROM device_authorization_requests WHERE id = ?').get(requestId).status).toBe('denied');
    expect(database.prepare('SELECT status FROM devices WHERE id = ?').get(pendingDeviceId).status).toBe('revoked');
    expect(database.prepare('SELECT COUNT(*) AS total FROM device_pairing_windows WHERE account_id = ?').get('owner-a').total).toBe(0);
  });

  it('accepts a synced passkey and records its backup metadata', async () => {
    mockedWebAuthn.verifyRegistrationResponse.mockResolvedValueOnce({
      verified: true,
      registrationInfo: {
        credentialDeviceType: 'multiDevice',
        credentialBackedUp: true,
        credential: {
          id: 'credential-new',
          publicKey: new Uint8Array([1, 2, 3]),
          counter: 0,
          transports: ['internal'],
        },
      },
    });
    const response = await beginRegistration();
    const verifyRequest = new Request('http://localhost:8787/api/devices/requests/registration/verify', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken, response }),
    });
    const result = await worker.fetch(verifyRequest, env);

    expect(result.status).toBe(200);
    expect(database.prepare('SELECT backup_eligible, backup_state FROM passkey_credentials WHERE credential_id = ?').get('credential-new')).toMatchObject({
      backup_eligible: 1,
      backup_state: 1,
    });
  });

  it('requires an active device to open a one-use pairing window', async () => {
    seedSession(database);
    const assertion = await getStepUpAssertion(env, 'pairing-window');
    const openRequest = new Request('http://localhost:8787/api/devices/pairing-window', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:8787',
        Cookie: `__Host-haven_session=${sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ response: assertion }),
    });
    const opened = await worker.fetch(openRequest, env);
    expect(opened.status).toBe(201);
    const { pairingWindowToken } = await opened.json();

    const createRequest = () => new Request('http://localhost:8787/api/devices/requests', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingWindowToken, deviceLabel: 'New phone' }),
    });
    const first = await worker.fetch(createRequest(), env);
    expect(first.status).toBe(201);
    const second = await worker.fetch(createRequest(), env);
    expect(second.status).toBe(403);
  });

  it('does not consume a pairing window when pending-device creation fails', async () => {
    const token = 'pairing-window-token-for-transaction-test-1234567890';
    const now = Date.now();
    database.prepare(
      `INSERT INTO device_pairing_windows
       (id, account_id, opened_by_device_id, token_hash, expires_at, created_at)
       VALUES ('77777777-7777-4777-8777-777777777777', 'owner-a', ?, ?, ?, ?)`,
    ).run(approverId, sha256(token), now + 600_000, now);
    database.exec(`
      CREATE TRIGGER reject_new_pending_device
      BEFORE INSERT ON devices
      WHEN NEW.status = 'pending'
      BEGIN
        SELECT RAISE(ABORT, 'simulated device insert failure');
      END;
    `);

    const request = new Request('http://localhost:8787/api/devices/requests', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingWindowToken: token, deviceLabel: 'New phone' }),
    });
    const result = await worker.fetch(request, env);

    expect(result.status).toBe(500);
    expect(
      database.prepare('SELECT used_by_request_id FROM device_pairing_windows WHERE token_hash = ?').get(sha256(token)).used_by_request_id,
    ).toBeNull();
    expect(
      database.prepare('SELECT COUNT(*) AS total FROM device_authorization_requests WHERE pairing_token_hash != ?').get(sha256(pairingToken)).total,
    ).toBe(0);
  });

  it('excludes credentials from revoked devices when enrolling a new passkey', async () => {
    const now = Date.now();
    database.prepare(
      `INSERT INTO devices (id, account_id, label, status, created_at, revoked_at)
       VALUES ('66666666-6666-4666-8666-666666666666', 'owner-a', 'Old phone', 'revoked', ?, ?)`,
    ).run(now - 10_000, now);
    database.prepare(
      `INSERT INTO passkey_credentials
       (credential_id, device_id, public_key, sign_count, transports_json, created_at)
       VALUES ('credential-revoked', '66666666-6666-4666-8666-666666666666', ?, 0, '["internal"]', ?)`,
    ).run(new Uint8Array([7, 7, 7]), now - 10_000);

    await beginRegistration();

    const options = mockedWebAuthn.generateRegistrationOptions.mock.calls.at(-1)?.[0];
    expect(options.excludeCredentials).toEqual([
      expect.objectContaining({ id: 'credential-approver' }),
    ]);
    expect(options.excludeCredentials).not.toEqual(
      expect.arrayContaining([expect.objectContaining({ id: 'credential-revoked' })]),
    );
  });

  it('refuses enrollment if the approving device is revoked after registration options are issued', async () => {
    const response = await beginRegistration();
    database.prepare(`UPDATE devices SET status = 'revoked', revoked_at = ? WHERE id = ?`).run(Date.now(), approverId);

    const verifyRequest = new Request('http://localhost:8787/api/devices/requests/registration/verify', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken, response }),
    });
    const result = await worker.fetch(verifyRequest, env);

    expect(result.status).toBe(403);
    expect(database.prepare('SELECT consumed_at FROM device_authorization_requests WHERE id = ?').get(requestId).consumed_at).toBeNull();
    expect(database.prepare('SELECT status FROM devices WHERE id = ?').get(pendingDeviceId).status).toBe('pending');
    expect(database.prepare('SELECT COUNT(*) AS total FROM passkey_credentials WHERE device_id = ?').get(pendingDeviceId).total).toBe(0);
  });

  it('rolls back approval consumption when credential insertion fails', async () => {
    const now = Date.now();
    database.prepare(
      `INSERT INTO devices (id, account_id, label, status, created_at, activated_at)
       VALUES ('44444444-4444-4444-8444-444444444444', 'owner-b', 'Other account', 'active', ?, ?)`,
    ).run(now, now);
    database.prepare(
      `INSERT INTO passkey_credentials
       (credential_id, device_id, public_key, sign_count, transports_json, created_at)
       VALUES ('credential-new', '44444444-4444-4444-8444-444444444444', ?, 0, '[]', ?)`,
    ).run(new Uint8Array([4, 4, 4]), now);

    const response = await beginRegistration();
    const verifyRequest = new Request('http://localhost:8787/api/devices/requests/registration/verify', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken, response }),
    });
    const result = await worker.fetch(verifyRequest, env);

    expect(result.status).toBe(500);
    expect(database.prepare('SELECT consumed_at FROM device_authorization_requests WHERE id = ?').get(requestId).consumed_at).toBeNull();
    expect(database.prepare('SELECT status FROM devices WHERE id = ?').get(pendingDeviceId).status).toBe('pending');
    expect(database.prepare('SELECT COUNT(*) AS total FROM passkey_credentials WHERE device_id = ?').get(pendingDeviceId).total).toBe(0);
  });
});
