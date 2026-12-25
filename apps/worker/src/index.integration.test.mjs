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

describe('device enrollment transaction guarantees', () => {
  let database;
  let env;

  beforeEach(() => {
    database = new DatabaseSync(':memory:');
    database.exec(readFileSync(new URL('../migrations/0001_identity.sql', import.meta.url), 'utf8'));
    database.exec(readFileSync(new URL('../migrations/0002_device_authorization_hardening.sql', import.meta.url), 'utf8'));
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

  it('refuses enrollment if the approving device has been revoked', async () => {
    database.prepare(`UPDATE devices SET status = 'revoked', revoked_at = ? WHERE id = ?`).run(Date.now(), approverId);
    const response = await beginRegistration();

    const verifyRequest = new Request('http://localhost:8787/api/devices/requests/registration/verify', {
      method: 'POST',
      headers: { Origin: 'http://localhost:8787', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken, response }),
    });
    const result = await worker.fetch(verifyRequest, env);

    expect(result.status).toBe(409);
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
