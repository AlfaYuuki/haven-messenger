import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { consumeChallenge, createOpaqueToken, sha256Hex, type ChallengePurpose } from './auth-crypto';

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  RP_ID: string;
  APP_ORIGIN: string;
}

interface Session {
  id: string;
  account_id: 'owner-a' | 'owner-b';
  device_id: string;
  device_label: string;
}

interface CredentialRow {
  credential_id: string;
  device_id: string;
  account_id: 'owner-a' | 'owner-b';
  device_status: 'pending' | 'active' | 'revoked';
  public_key: ArrayBuffer;
  sign_count: number;
  transports_json: string;
  backup_eligible: number;
  backup_state: number;
}

const SESSION_COOKIE = '__Host-haven_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const PAIRING_TTL_MS = 10 * 60 * 1000;
const ACCOUNT_SLOTS = new Set(['owner-a', 'owner-b']);

function json(data: unknown, status = 200, headers: HeadersInit = {}): Response {
  const responseHeaders = new Headers({
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  });
  new Headers(headers).forEach((value, key) => responseHeaders.set(key, value));
  return Response.json(data, { status, headers: responseHeaders });
}

function parseCookie(request: Request, name: string): string | null {
  const cookie = request.headers.get('Cookie') ?? '';
  for (const part of cookie.split(';')) {
    const [key, ...value] = part.trim().split('=');
    if (key === name) return value.join('=') || null;
  }
  return null;
}

function cookieHeader(token: string, maxAge: number): string {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearCookie(): string {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function readBody(request: Request): Promise<Record<string, unknown> | null> {
  const declaredLength = request.headers.get('Content-Length');
  if (declaredLength !== null && (!/^\\d+$/u.test(declaredLength) || Number(declaredLength) > 64 * 1024)) {
    return null;
  }
  const reader = request.body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > 64 * 1024) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const value: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return isRecord(value) ? value : null;
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}

function validLabel(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length >= 1 && value.trim().length <= 48;
}

function createPairingCode(): string {
  const alphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, (byte) => alphabet[byte & 31]).join('');
}

function validAccount(value: unknown): value is 'owner-a' | 'owner-b' {
  return typeof value === 'string' && ACCOUNT_SLOTS.has(value);
}

function configurationIsValid(env: Env): boolean {
  try {
    const origin = new URL(env.APP_ORIGIN);
    const rpMatches = origin.hostname === env.RP_ID || origin.hostname.endsWith(`.${env.RP_ID}`);
    const secureOrigin = origin.protocol === 'https:' || origin.hostname === 'localhost';
    return origin.origin === env.APP_ORIGIN && rpMatches && secureOrigin && env.RP_ID.length > 0;
  } catch {
    return false;
  }
}

function originAllowed(request: Request, env: Env): boolean {
  return request.headers.get('Origin') === env.APP_ORIGIN;
}

function responseHeaders(request: Request, env: Env): Headers {
  const headers = new Headers({
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  });
  if (request.headers.get('Origin') === env.APP_ORIGIN) {
    headers.set('Access-Control-Allow-Origin', env.APP_ORIGIN);
    headers.set('Access-Control-Allow-Credentials', 'true');
    headers.set('Vary', 'Origin');
  }
  return headers;
}

function clientIp(request: Request): string {
  return request.headers.get('CF-Connecting-IP') ?? 'unknown';
}

async function rateLimit(
  env: Env,
  request: Request,
  action: string,
  limit: number,
  windowMs = 15 * 60 * 1000,
): Promise<boolean> {
  const now = Date.now();
  const windowStart = Math.floor(now / windowMs) * windowMs;
  const ipDigest = await sha256Hex(clientIp(request));
  const key = await sha256Hex(`${action}:${ipDigest}`);
  const result = await env.DB.prepare(
    `INSERT INTO auth_rate_limits (bucket_key, window_start, hits)
     VALUES (?, ?, 1)
     ON CONFLICT(bucket_key) DO UPDATE SET
       window_start = excluded.window_start,
       hits = CASE WHEN auth_rate_limits.window_start = excluded.window_start
                   THEN auth_rate_limits.hits + 1 ELSE 1 END
     RETURNING hits`,
  ).bind(key, windowStart).first<{ hits: number }>();
  return (result?.hits ?? limit + 1) <= limit;
}

async function saveChallenge(
  env: Env,
  challenge: string,
  purpose: 'registration' | 'authentication' | 'device-approval',
  accountId: string | null,
  deviceId: string | null,
  contextId: string | null,
): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO auth_challenges
      (challenge_hash, purpose, account_id, device_id, context_id, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    await sha256Hex(challenge), purpose, accountId, deviceId, contextId,
    now + CHALLENGE_TTL_MS, now,
  ).run();
}

async function claimChallenge(
  env: Env,
  challenge: string,
  purpose: ChallengePurpose,
  accountId: string | null,
  deviceId: string | null,
  contextId: string | null,
): Promise<string | null> {
  if (!challenge || challenge.length > 1024) return null;
  const now = Date.now();
  const digest = await sha256Hex(challenge);
  const consumed = await consumeChallenge(env.DB, challenge, purpose, now, {
    accountId,
    deviceId,
    contextId,
  });
  return consumed ? digest : null;
}

async function createSession(
  env: Env,
  accountId: 'owner-a' | 'owner-b',
  deviceId: string,
): Promise<{ token: string; expiresAt: number }> {
  const token = createOpaqueToken();
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  await env.DB.prepare(
    `INSERT INTO sessions (id, token_hash, account_id, device_id, created_at, expires_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).bind(crypto.randomUUID(), await sha256Hex(token), accountId, deviceId, now, expiresAt, now).run();
  return { token, expiresAt };
}

async function getSession(request: Request, env: Env): Promise<Session | null> {
  const token = parseCookie(request, SESSION_COOKIE);
  if (!token) return null;
  const row = await env.DB.prepare(
    `SELECT s.id, s.account_id, s.device_id, d.label AS device_label
     FROM sessions s
     JOIN devices d ON d.id = s.device_id
     JOIN accounts a ON a.id = s.account_id
     WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?
       AND d.status = 'active' AND a.status = 'active'`,
  ).bind(await sha256Hex(token), Date.now()).first<Session>();
  if (row) {
    const now = Date.now();
    await env.DB.prepare(
      'UPDATE sessions SET last_seen_at = ? WHERE id = ? AND last_seen_at < ?',
    ).bind(now, row.id, now - 5 * 60 * 1000).run();
  }
  return row ?? null;
}

async function issueSessionResponse(
  env: Env,
  accountId: 'owner-a' | 'owner-b',
  deviceId: string,
  request: Request,
  extra: Record<string, unknown> = {},
): Promise<Response> {
  const session = await createSession(env, accountId, deviceId);
  const headers = responseHeaders(request, env);
  headers.append('Set-Cookie', cookieHeader(session.token, Math.floor(SESSION_TTL_MS / 1000)));
  return json({ authenticated: true, accountId, expiresAt: session.expiresAt, ...extra }, 200, headers);
}

async function credentialForId(env: Env, credentialId: string): Promise<CredentialRow | null> {
  return env.DB.prepare(
    `SELECT pc.credential_id, pc.device_id, pc.public_key, pc.sign_count,
            pc.transports_json, pc.backup_eligible, pc.backup_state,
            d.status AS device_status, d.account_id
     FROM passkey_credentials pc
     JOIN devices d ON d.id = pc.device_id
     JOIN accounts a ON a.id = d.account_id
     WHERE pc.credential_id = ? AND a.status = 'active'`,
  ).bind(credentialId).first<CredentialRow>();
}

function parseTransports(value: string): AuthenticatorTransport[] {
  const allowed = new Set<AuthenticatorTransport>(['ble', 'hybrid', 'internal', 'nfc', 'usb']);
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is AuthenticatorTransport => typeof item === 'string' && allowed.has(item as AuthenticatorTransport))
      : [];
  } catch {
    return [];
  }
}

async function bootstrapOptions(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'bootstrap-options', 5, 60 * 60 * 1000)) {
    return json({ error: 'Too many attempts. Try again later.' }, 429);
  }
  const body = await readBody(request);
  if (!body || typeof body.invitation !== 'string' || !validLabel(body.deviceLabel)) {
    return json({ error: 'Invitation and device label are required.' }, 400);
  }
  const invitationHash = await sha256Hex(body.invitation);
  const invitation = await env.DB.prepare(
    `SELECT account_id FROM first_device_invitations
     WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
  ).bind(invitationHash, Date.now()).first<{ account_id: 'owner-a' | 'owner-b' }>();
  if (!invitation) return json({ error: 'Invitation is invalid or expired.' }, 400);

  const existing = await env.DB.prepare(
    `SELECT first_device_enrolled_at FROM accounts WHERE id = ? AND status = 'active'`,
  ).bind(invitation.account_id).first<{ first_device_enrolled_at: number | null }>();
  const activeDevice = await env.DB.prepare(
    `SELECT 1 AS present FROM devices WHERE account_id = ? AND status = 'active' LIMIT 1`,
  ).bind(invitation.account_id).first<{ present: number }>();
  if (!existing || existing.first_device_enrolled_at !== null || activeDevice) {
    return json({ error: 'This account already has an enrolled device.' }, 409);
  }

  const deviceId = crypto.randomUUID();
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO devices (id, account_id, label, status, created_at)
     VALUES (?, ?, ?, 'pending', ?)`,
  ).bind(deviceId, invitation.account_id, body.deviceLabel.trim(), now).run();

  const existingCredentials = await env.DB.prepare(
    `SELECT pc.credential_id, pc.transports_json
     FROM passkey_credentials pc
     JOIN devices d ON d.id = pc.device_id
     WHERE d.account_id = ? AND d.status = 'active'`,
  ).bind(invitation.account_id).all<{ credential_id: string; transports_json: string }>();
  const options = await generateRegistrationOptions({
    rpName: 'HAVEN',
    rpID: env.RP_ID,
    userName: invitation.account_id,
    userDisplayName: invitation.account_id === 'owner-a' ? 'HAVEN Account A' : 'HAVEN Account B',
    userID: new TextEncoder().encode(invitation.account_id),
    attestationType: 'none',
    excludeCredentials: existingCredentials.results.map((credential) => ({
      id: credential.credential_id,
      transports: parseTransports(credential.transports_json),
    })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  await saveChallenge(env, options.challenge, 'registration', invitation.account_id, deviceId, invitationHash);
  return json({ options, deviceId }, 200, responseHeaders(request, env));
}

async function bootstrapVerify(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'bootstrap-verify', 8)) {
    return json({ error: 'Too many attempts. Try again later.' }, 429);
  }
  const body = await readBody(request);
  if (!body || typeof body.invitation !== 'string' || typeof body.deviceId !== 'string' || !isRecord(body.response)) {
    return json({ error: 'Invalid registration request.' }, 400);
  }
  const invitationHash = await sha256Hex(body.invitation);
  const invitation = await env.DB.prepare(
    `SELECT account_id FROM first_device_invitations
     WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
  ).bind(invitationHash, Date.now()).first<{ account_id: 'owner-a' | 'owner-b' }>();
  if (!invitation) return json({ error: 'Invitation is invalid or expired.' }, 400);

  const response = body.response as unknown as RegistrationResponseJSON;
  const device = await env.DB.prepare(
    `SELECT id, label FROM devices WHERE id = ? AND account_id = ? AND status = 'pending'`,
  ).bind(body.deviceId, invitation.account_id).first<{ id: string; label: string }>();
  if (!device) return json({ error: 'Registration session expired. Start again.' }, 400);

  const challenge = await extractChallenge(response.response?.clientDataJSON ?? '');
  const challengeDigest = await claimChallenge(
    env, challenge, 'registration', invitation.account_id, device.id, invitationHash,
  );
  if (!challengeDigest) return json({ error: 'Registration challenge expired or already used.' }, 400);

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: async (challenge) => (await sha256Hex(challenge)) === challengeDigest,
      expectedOrigin: env.APP_ORIGIN,
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
    });
  } catch {
    return json({ error: 'Passkey registration could not be verified.' }, 400);
  }
  if (!verification.verified || !verification.registrationInfo) {
    return json({ error: 'Passkey registration was not verified.' }, 400);
  }

  const now = Date.now();
  const info = verification.registrationInfo;
  // M1 authorizes a passkey credential, not a physical device. Synced
  // passkeys are supported; cryptographic device identity is introduced in M2.
  const backupEligible = info.credentialDeviceType === 'multiDevice' ? 1 : 0;
  const backupState = info.credentialBackedUp ? 1 : 0;
  const enrollment = await env.DB.batch([
    env.DB.prepare(
      `UPDATE first_device_invitations SET used_at = ?, used_by_device_id = ?
       WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
         AND EXISTS (
           SELECT 1 FROM accounts
           WHERE id = ? AND status = 'active' AND first_device_enrolled_at IS NULL
         )
         AND NOT EXISTS (
           SELECT 1 FROM devices WHERE account_id = ? AND status = 'active'
         )`,
    ).bind(now, device.id, invitationHash, now, invitation.account_id, invitation.account_id),
    env.DB.prepare(
      `INSERT INTO passkey_credentials
        (credential_id, device_id, public_key, sign_count, transports_json, backup_eligible, backup_state, created_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?
       WHERE EXISTS (
         SELECT 1 FROM first_device_invitations
         WHERE token_hash = ? AND account_id = ? AND used_at = ? AND used_by_device_id = ?
       )
         AND EXISTS (
           SELECT 1 FROM devices
           WHERE id = ? AND account_id = ? AND status = 'pending'
         )`,
    ).bind(
      info.credential.id, device.id, info.credential.publicKey, info.credential.counter,
      JSON.stringify(info.credential.transports ?? []),
      backupEligible, backupState, now,
      invitationHash, invitation.account_id, now, device.id, invitation.account_id, device.id,
    ),
    env.DB.prepare(
      `UPDATE devices SET status = 'active', activated_at = ?
       WHERE id = ? AND account_id = ? AND status = 'pending'
         AND EXISTS (SELECT 1 FROM passkey_credentials WHERE device_id = ?)
         AND EXISTS (
           SELECT 1 FROM first_device_invitations
           WHERE token_hash = ? AND account_id = ? AND used_at = ? AND used_by_device_id = ?
         )`,
    ).bind(now, device.id, invitation.account_id, device.id, invitationHash, invitation.account_id, now, device.id),
    env.DB.prepare(
      `UPDATE accounts SET first_device_enrolled_at = ?
       WHERE id = ? AND first_device_enrolled_at IS NULL
         AND EXISTS (
           SELECT 1 FROM devices
           WHERE id = ? AND account_id = ? AND status = 'active'
         )`,
    ).bind(now, invitation.account_id, device.id, invitation.account_id),
  ]);
  if (enrollment.some((result) => result.meta.changes !== 1)) {
    return json({ error: 'First-device enrollment could not be completed. The invitation remains safe to retry if no enrollment committed.' }, 409);
  }
  return issueSessionResponse(env, invitation.account_id, device.id, request, { deviceLabel: device.label });
}

async function extractChallenge(clientDataJSON: string): Promise<string> {
  try {
    const base64 = clientDataJSON.replace(/-/gu, '+').replace(/_/gu, '/');
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as { challenge?: unknown };
    return typeof parsed.challenge === 'string' ? parsed.challenge : '';
  } catch {
    return '';
  }
}

async function loginOptions(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'login-options', 10)) {
    return json({ error: 'Too many attempts. Try again later.' }, 429);
  }
  const options = await generateAuthenticationOptions({
    rpID: env.RP_ID,
    userVerification: 'required',
    allowCredentials: [],
  });
  await saveChallenge(env, options.challenge, 'authentication', null, null, null);
  return json({ options }, 200, responseHeaders(request, env));
}

async function loginVerify(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'login-verify', 10)) {
    return json({ error: 'Too many attempts. Try again later.' }, 429);
  }
  const body = await readBody(request);
  if (!body || !isRecord(body.response) || typeof body.response.id !== 'string') {
    return json({ error: 'Invalid authentication response.' }, 400);
  }
  const response = body.response as unknown as AuthenticationResponseJSON;
  const credential = await credentialForId(env, response.id);
  if (!credential || credential.device_status !== 'active') {
    return json({ error: 'Passkey was not recognized.' }, 401);
  }
  const challenge = await extractChallenge(response.response?.clientDataJSON ?? '');
  const challengeDigest = await claimChallenge(env, challenge, 'authentication', null, null, null);
  if (!challengeDigest) return json({ error: 'Authentication challenge expired or already used.' }, 400);

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: async (value) => (await sha256Hex(value)) === challengeDigest,
      expectedOrigin: env.APP_ORIGIN,
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
      credential: {
        id: credential.credential_id,
        publicKey: new Uint8Array(credential.public_key),
        counter: credential.sign_count,
        transports: parseTransports(credential.transports_json),
      },
    });
  } catch {
    return json({ error: 'Passkey authentication could not be verified.' }, 401);
  }
  if (!verification.verified) return json({ error: 'Passkey authentication failed.' }, 401);

  const now = Date.now();
  await env.DB.prepare(
    `UPDATE passkey_credentials SET sign_count = ?, backup_state = ?, last_used_at = ?
     WHERE credential_id = ?`,
  ).bind(
    verification.authenticationInfo.newCounter,
    verification.authenticationInfo.credentialBackedUp ? 1 : 0,
    now, credential.credential_id,
  ).run();
  return issueSessionResponse(env, credential.account_id, credential.device_id, request);
}

async function createPairingWindow(request: Request, env: Env, session: Session): Promise<Response> {
  if (!await rateLimit(env, request, 'pairing-window-open', 5, 60 * 60 * 1000)) {
    return json({ error: 'Too many pairing windows. Try again later.' }, 429, responseHeaders(request, env));
  }
  const body = await readBody(request);
  if (!body || !isRecord(body.response)) {
    return json({ error: 'Fresh passkey verification is required.' }, 400, responseHeaders(request, env));
  }
  if (!await verifyStepUp(env, session, 'pairing-window', body.response)) {
    return json({ error: 'Fresh passkey verification failed. No pairing window was opened.' }, 401, responseHeaders(request, env));
  }
  const token = createOpaqueToken();
  const now = Date.now();
  const expiresAt = now + PAIRING_TTL_MS;
  await env.DB.prepare(
    `INSERT INTO device_pairing_windows
      (id, account_id, opened_by_device_id, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).bind(crypto.randomUUID(), session.account_id, session.device_id, await sha256Hex(token), expiresAt, now).run();
  return json({ pairingWindowToken: token, expiresAt }, 201, responseHeaders(request, env));
}

async function createDeviceRequest(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'device-request', 5, 60 * 60 * 1000)) {
    return json({ error: 'Too many pairing attempts. Try again later.' }, 429);
  }
  const body = await readBody(request);
  if (
    !body || typeof body.pairingWindowToken !== 'string' ||
    body.pairingWindowToken.length < 40 || body.pairingWindowToken.length > 256 ||
    !validLabel(body.deviceLabel)
  ) return json({ error: 'A valid pairing window token and device label are required.' }, 400);

  const now = Date.now();
  const window = await env.DB.prepare(
    `SELECT w.id, w.account_id
     FROM device_pairing_windows w
     JOIN devices opener ON opener.id = w.opened_by_device_id
       AND opener.account_id = w.account_id AND opener.status = 'active'
     JOIN accounts a ON a.id = w.account_id AND a.status = 'active'
     WHERE w.token_hash = ? AND w.used_by_request_id IS NULL AND w.expires_at > ?`,
  ).bind(await sha256Hex(body.pairingWindowToken), now).first<{ id: string; account_id: 'owner-a' | 'owner-b' }>();
  if (!window) return json({ error: 'Pairing window is invalid, expired, or already used.' }, 403, responseHeaders(request, env));

  const pendingCount = await env.DB.prepare(
    `SELECT COUNT(*) AS total FROM device_authorization_requests
     WHERE account_id = ? AND status = 'pending' AND expires_at > ?`,
  ).bind(window.account_id, now).first<{ total: number }>();
  if ((pendingCount?.total ?? 0) >= 3) {
    return json({ error: 'This account already has the maximum number of pending device requests.' }, 429, responseHeaders(request, env));
  }

  const deviceId = crypto.randomUUID();
  const requestId = crypto.randomUUID();
  const pairingToken = createOpaqueToken();
  const pairingCode = createPairingCode();
  const expiresAt = now + PAIRING_TTL_MS;
  const results = await env.DB.batch([
    env.DB.prepare(
      `UPDATE device_pairing_windows SET used_by_request_id = ?
       WHERE id = ? AND used_by_request_id IS NULL AND expires_at > ?
         AND EXISTS (
           SELECT 1 FROM devices opener
           WHERE opener.id = device_pairing_windows.opened_by_device_id
             AND opener.account_id = device_pairing_windows.account_id
             AND opener.status = 'active'
         )`,
    ).bind(requestId, window.id, now),
    env.DB.prepare(
      `INSERT INTO devices (id, account_id, label, status, created_at)
       SELECT ?, ?, ?, 'pending', ?
       WHERE EXISTS (
         SELECT 1 FROM device_pairing_windows
         WHERE id = ? AND used_by_request_id = ? AND expires_at > ?
       )`,
    ).bind(deviceId, window.account_id, body.deviceLabel.trim(), now, window.id, requestId, now),
    env.DB.prepare(
      `INSERT INTO device_authorization_requests
        (id, account_id, pending_device_id, pairing_token_hash, verification_code_hash, status, expires_at, created_at)
       SELECT ?, ?, ?, ?, ?, 'pending', ?, ?
       WHERE EXISTS (
         SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND status = 'pending'
       )
         AND EXISTS (
           SELECT 1 FROM device_pairing_windows
           WHERE id = ? AND used_by_request_id = ? AND expires_at > ?
         )`,
    ).bind(
      requestId, window.account_id, deviceId, await sha256Hex(pairingToken), await sha256Hex(pairingCode),
      expiresAt, now, deviceId, window.account_id, window.id, requestId, now,
    ),
  ]);
  if (results.some((result) => result.meta.changes !== 1)) {
    return json({ error: 'Pairing window was already used, revoked, or could not be consumed.' }, 409, responseHeaders(request, env));
  }
  return json({ requestId, pairingToken, pairingCode, expiresAt }, 201, responseHeaders(request, env));
}

async function pairingStatus(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'pairing-status', 30)) {
    return json({ error: 'Too many status checks. Try again shortly.' }, 429, responseHeaders(request, env));
  }
  const body = await readBody(request);
  const token = body?.pairingToken;
  if (typeof token !== 'string' || token.length < 40 || token.length > 256) {
    return json({ error: 'Pairing token is required.' }, 400, responseHeaders(request, env));
  }
  const row = await env.DB.prepare(
    `SELECT status, expires_at FROM device_authorization_requests
     WHERE pairing_token_hash = ?`,
  ).bind(await sha256Hex(token)).first<{ status: string; expires_at: number }>();
  if (!row || row.expires_at <= Date.now()) return json({ status: 'expired' }, 200, responseHeaders(request, env));
  return json({ status: row.status, expiresAt: row.expires_at }, 200, responseHeaders(request, env));
}

async function listDevices(request: Request, env: Env, session: Session): Promise<Response> {
  const devices = await env.DB.prepare(
    `SELECT d.id, d.label, d.status, d.created_at, d.activated_at, d.revoked_at,
            CASE WHEN d.id = ? THEN 1 ELSE 0 END AS current
     FROM devices d WHERE d.account_id = ? ORDER BY d.created_at DESC`,
  ).bind(session.device_id, session.account_id).all();
  return json({ devices: devices.results }, 200, responseHeaders(request, env));
}

async function listPendingRequests(request: Request, env: Env, session: Session): Promise<Response> {
  const rows = await env.DB.prepare(
    `SELECT r.id, r.pending_device_id, d.label AS device_label, r.created_at, r.expires_at
     FROM device_authorization_requests r
     JOIN devices d ON d.id = r.pending_device_id
     WHERE r.account_id = ? AND r.status = 'pending' AND r.expires_at > ?
     ORDER BY r.created_at DESC`,
  ).bind(session.account_id, Date.now()).all();
  return json({ requests: rows.results }, 200, responseHeaders(request, env));
}

async function stepUpOptions(request: Request, env: Env, session: Session): Promise<Response> {
  if (!await rateLimit(env, request, 'step-up-options', 10)) {
    return json({ error: 'Too many verification attempts. Try again later.' }, 429, responseHeaders(request, env));
  }
  const body = await readBody(request);
  const contextId = body?.contextId;
  if (
    typeof contextId !== 'string' || contextId.length > 128 ||
    !(contextId === 'logout-all' || contextId === 'pairing-window' || /^approve:[0-9a-f-]{36}$/u.test(contextId) || /^revoke:[0-9a-f-]{36}$/u.test(contextId))
  ) return json({ error: 'Invalid step-up action.' }, 400, responseHeaders(request, env));

  const credential = await env.DB.prepare(
    `SELECT pc.credential_id, pc.transports_json
     FROM passkey_credentials pc
     JOIN devices d ON d.id = pc.device_id
     WHERE pc.device_id = ? AND d.account_id = ? AND d.status = 'active'`,
  ).bind(session.device_id, session.account_id).first<{ credential_id: string; transports_json: string }>();
  if (!credential) return json({ error: 'This device has no active passkey.' }, 403, responseHeaders(request, env));

  const options = await generateAuthenticationOptions({
    rpID: env.RP_ID,
    userVerification: 'required',
    allowCredentials: [{ id: credential.credential_id, transports: parseTransports(credential.transports_json) }],
  });
  await saveChallenge(env, options.challenge, 'device-approval', session.account_id, session.device_id, contextId);
  return json({ options }, 200, responseHeaders(request, env));
}

async function verifyStepUp(
  env: Env,
  session: Session,
  contextId: string,
  responseValue: unknown,
): Promise<boolean> {
  if (!isRecord(responseValue) || typeof responseValue.id !== 'string') return false;
  const credential = await credentialForId(env, responseValue.id);
  if (!credential || credential.device_id !== session.device_id || credential.account_id !== session.account_id || credential.device_status !== 'active') {
    return false;
  }
  const response = responseValue as unknown as AuthenticationResponseJSON;
  const challenge = await extractChallenge(response.response?.clientDataJSON ?? '');
  const challengeDigest = await claimChallenge(
    env, challenge, 'device-approval', session.account_id, session.device_id, contextId,
  );
  if (!challengeDigest) return false;

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: async (value) => (await sha256Hex(value)) === challengeDigest,
      expectedOrigin: env.APP_ORIGIN,
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
      credential: {
        id: credential.credential_id,
        publicKey: new Uint8Array(credential.public_key),
        counter: credential.sign_count,
        transports: parseTransports(credential.transports_json),
      },
    });
  } catch {
    return false;
  }
  if (!verification.verified) return false;
  await env.DB.prepare(
    `UPDATE passkey_credentials SET sign_count = ?, backup_state = ?, last_used_at = ?
     WHERE credential_id = ? AND device_id = ?`,
  ).bind(
    verification.authenticationInfo.newCounter,
    verification.authenticationInfo.credentialBackedUp ? 1 : 0,
    Date.now(), credential.credential_id, session.device_id,
  ).run();
  return true;
}

async function approveDevice(request: Request, env: Env, session: Session): Promise<Response> {
  const body = await readBody(request);
  if (
    !body || typeof body.requestId !== 'string' ||
    typeof body.pairingCode !== 'string' || !/^[2-9A-HJ-NP-Z]{8}$/u.test(body.pairingCode) ||
    !isRecord(body.response)
  ) return json({ error: 'Request ID, matching pairing code, and fresh passkey verification are required.' }, 400, responseHeaders(request, env));

  if (!await verifyStepUp(env, session, `approve:${body.requestId}`, body.response)) {
    return json({ error: 'Fresh passkey verification failed. The request was not approved.' }, 401, responseHeaders(request, env));
  }

  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  const rotatedToken = createOpaqueToken();
  const rotatedSessionId = crypto.randomUUID();
  const rotatedTokenHash = await sha256Hex(rotatedToken);
  const results = await env.DB.batch([
    env.DB.prepare(
      `UPDATE device_authorization_requests
       SET status = 'approved', approved_by_device_id = ?, resolved_at = ?
       WHERE id = ? AND account_id = ? AND status = 'pending' AND expires_at > ?
         AND consumed_at IS NULL AND verification_code_hash = ?
         AND EXISTS (
           SELECT 1 FROM devices approver
           WHERE approver.id = ? AND approver.account_id = ? AND approver.status = 'active'
         )
         AND EXISTS (
           SELECT 1 FROM devices pending
           WHERE pending.id = device_authorization_requests.pending_device_id
             AND pending.account_id = device_authorization_requests.account_id
             AND pending.status = 'pending'
         )
         AND EXISTS (
           SELECT 1 FROM sessions
           WHERE id = ? AND account_id = ? AND device_id = ?
             AND revoked_at IS NULL AND expires_at > ?
         )`,
    ).bind(
      session.device_id, now, body.requestId, session.account_id, now,
      await sha256Hex(body.pairingCode), session.device_id, session.account_id,
      session.id, session.account_id, session.device_id, now,
    ),
    env.DB.prepare(
      `UPDATE sessions SET revoked_at = ?
       WHERE id = ? AND revoked_at IS NULL AND expires_at > ?
         AND EXISTS (
           SELECT 1 FROM device_authorization_requests
           WHERE id = ? AND status = 'approved' AND resolved_at = ? AND approved_by_device_id = ?
         )`,
    ).bind(now, session.id, now, body.requestId, now, session.device_id),
    env.DB.prepare(
      `INSERT INTO sessions
        (id, token_hash, account_id, device_id, created_at, expires_at, last_seen_at)
       SELECT ?, ?, ?, ?, ?, ?, ?
       WHERE EXISTS (SELECT 1 FROM sessions WHERE id = ? AND revoked_at = ?)
         AND EXISTS (
           SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND status = 'active'
         )
         AND EXISTS (
           SELECT 1 FROM device_authorization_requests
           WHERE id = ? AND status = 'approved' AND resolved_at = ? AND approved_by_device_id = ?
         )`,
    ).bind(
      rotatedSessionId, rotatedTokenHash, session.account_id, session.device_id, now, expiresAt, now,
      session.id, now, session.device_id, session.account_id, body.requestId, now, session.device_id,
    ),
  ]);
  if (results.some((result) => result.meta.changes !== 1)) {
    return json({ error: 'Approval or session rotation could not be completed.' }, 409, responseHeaders(request, env));
  }
  const headers = responseHeaders(request, env);
  headers.append('Set-Cookie', cookieHeader(rotatedToken, Math.floor(SESSION_TTL_MS / 1000)));
  return json({ approved: true, sessionRotated: true }, 200, headers);
}

async function denyDeviceRequest(request: Request, env: Env, session: Session): Promise<Response> {
  const body = await readBody(request);
  if (!body || typeof body.requestId !== 'string') return json({ error: 'Request ID is required.' }, 400, responseHeaders(request, env));
  const now = Date.now();
  const results = await env.DB.batch([
    env.DB.prepare(
      `UPDATE device_authorization_requests SET status = 'denied', resolved_at = ?
       WHERE id = ? AND account_id = ? AND status = 'pending' AND expires_at > ?`,
    ).bind(now, body.requestId, session.account_id, now),
    env.DB.prepare(
      `UPDATE devices SET status = 'revoked', revoked_at = ?
       WHERE id = (SELECT pending_device_id FROM device_authorization_requests WHERE id = ? AND status = 'denied')
         AND account_id = ? AND status = 'pending'`,
    ).bind(now, body.requestId, session.account_id),
  ]);
  if (results[0]?.meta.changes !== 1) return json({ error: 'Request is unavailable or already resolved.' }, 409, responseHeaders(request, env));
  return json({ denied: true }, 200, responseHeaders(request, env));
}

async function pairingRegistrationOptions(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'pairing-registration-options', 10)) {
    return json({ error: 'Too many registration attempts. Try again later.' }, 429, responseHeaders(request, env));
  }
  const body = await readBody(request);
  if (!body || typeof body.pairingToken !== 'string') return json({ error: 'Pairing token is required.' }, 400);
  const row = await env.DB.prepare(
    `SELECT r.id, r.account_id, r.pending_device_id, d.label
     FROM device_authorization_requests r
     JOIN devices d ON d.id = r.pending_device_id
     JOIN devices approver ON approver.id = r.approved_by_device_id
       AND approver.account_id = r.account_id AND approver.status = 'active'
     WHERE r.pairing_token_hash = ? AND r.status = 'approved'
       AND d.status = 'pending' AND r.expires_at > ? AND r.consumed_at IS NULL`,
  ).bind(await sha256Hex(body.pairingToken), Date.now()).first<{
    id: string; account_id: 'owner-a' | 'owner-b'; pending_device_id: string; label: string;
  }>();
  if (!row) return json({ error: 'Pairing has not been approved or has expired.' }, 403);

  const existingCredentials = await env.DB.prepare(
    `SELECT pc.credential_id, pc.transports_json
     FROM passkey_credentials pc
     JOIN devices d ON d.id = pc.device_id
     WHERE d.account_id = ? AND d.status = 'active'`,
  ).bind(row.account_id).all<{ credential_id: string; transports_json: string }>();
  const options = await generateRegistrationOptions({
    rpName: 'HAVEN',
    rpID: env.RP_ID,
    userName: row.account_id,
    userDisplayName: row.account_id === 'owner-a' ? 'HAVEN Account A' : 'HAVEN Account B',
    userID: new TextEncoder().encode(row.account_id),
    attestationType: 'none',
    excludeCredentials: existingCredentials.results.map((credential) => ({
      id: credential.credential_id,
      transports: parseTransports(credential.transports_json),
    })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  await saveChallenge(env, options.challenge, 'registration', row.account_id, row.pending_device_id, row.id);
  return json({ options }, 200, responseHeaders(request, env));
}

async function pairingRegistrationVerify(request: Request, env: Env): Promise<Response> {
  if (!await rateLimit(env, request, 'pairing-registration-verify', 10)) {
    return json({ error: 'Too many registration attempts. Try again later.' }, 429, responseHeaders(request, env));
  }
  const body = await readBody(request);
  if (!body || typeof body.pairingToken !== 'string' || !isRecord(body.response)) {
    return json({ error: 'Invalid pairing registration request.' }, 400);
  }
  const row = await env.DB.prepare(
    `SELECT r.id, r.account_id, r.pending_device_id, d.label
     FROM device_authorization_requests r
     JOIN devices d ON d.id = r.pending_device_id
     JOIN devices approver ON approver.id = r.approved_by_device_id
       AND approver.account_id = r.account_id AND approver.status = 'active'
     WHERE r.pairing_token_hash = ? AND r.status = 'approved'
       AND r.expires_at > ? AND d.status = 'pending' AND r.consumed_at IS NULL`,
  ).bind(await sha256Hex(body.pairingToken), Date.now()).first<{
    id: string; account_id: 'owner-a' | 'owner-b'; pending_device_id: string; label: string;
  }>();
  if (!row) return json({ error: 'Pairing request is unavailable or expired.' }, 403);

  const response = body.response as unknown as RegistrationResponseJSON;
  const challenge = await extractChallenge(response.response?.clientDataJSON ?? '');
  const challengeDigest = await claimChallenge(env, challenge, 'registration', row.account_id, row.pending_device_id, row.id);
  if (!challengeDigest) return json({ error: 'Registration challenge expired or already used.' }, 400);

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: async (value) => (await sha256Hex(value)) === challengeDigest,
      expectedOrigin: env.APP_ORIGIN,
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
    });
  } catch {
    return json({ error: 'Passkey registration could not be verified.' }, 400);
  }
  if (!verification.verified || !verification.registrationInfo) {
    return json({ error: 'Passkey registration was not verified.' }, 400);
  }

  const now = Date.now();
  const info = verification.registrationInfo;
  // M1 authorizes a passkey credential, not a physical device. Synced
  // passkeys are supported; cryptographic device identity is introduced in M2.
  const backupEligible = info.credentialDeviceType === 'multiDevice' ? 1 : 0;
  const backupState = info.credentialBackedUp ? 1 : 0;
  const enrollment = await env.DB.batch([
    env.DB.prepare(
      `UPDATE device_authorization_requests
       SET consumed_at = ?
       WHERE id = ? AND account_id = ? AND pending_device_id = ?
         AND status = 'approved' AND consumed_at IS NULL AND expires_at > ?
         AND EXISTS (
           SELECT 1 FROM devices approver
           WHERE approver.id = device_authorization_requests.approved_by_device_id
             AND approver.account_id = device_authorization_requests.account_id
             AND approver.status = 'active'
         )
         AND EXISTS (
           SELECT 1 FROM devices pending
           WHERE pending.id = device_authorization_requests.pending_device_id
             AND pending.account_id = device_authorization_requests.account_id
             AND pending.status = 'pending'
         )`,
    ).bind(now, row.id, row.account_id, row.pending_device_id, now),
    env.DB.prepare(
      `INSERT INTO passkey_credentials
        (credential_id, device_id, public_key, sign_count, transports_json, backup_eligible, backup_state, created_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?
       WHERE EXISTS (
         SELECT 1 FROM device_authorization_requests r
         JOIN devices approver ON approver.id = r.approved_by_device_id
         JOIN devices pending ON pending.id = r.pending_device_id
         WHERE r.id = ? AND r.account_id = ? AND r.pending_device_id = ?
           AND r.status = 'approved' AND r.consumed_at = ? AND r.expires_at > ?
           AND approver.status = 'active' AND approver.account_id = r.account_id
           AND pending.status = 'pending' AND pending.account_id = r.account_id
       )`,
    ).bind(
      info.credential.id, row.pending_device_id, info.credential.publicKey, info.credential.counter,
      JSON.stringify(info.credential.transports ?? []),
      backupEligible, backupState, now,
      row.id, row.account_id, row.pending_device_id, now, now,
    ),
    env.DB.prepare(
      `UPDATE devices SET status = 'active', activated_at = ?
       WHERE id = ? AND account_id = ? AND status = 'pending'
         AND EXISTS (SELECT 1 FROM passkey_credentials WHERE device_id = ?)
         AND EXISTS (
           SELECT 1 FROM device_authorization_requests
           WHERE id = ? AND account_id = ? AND pending_device_id = ?
             AND status = 'approved' AND consumed_at = ? AND expires_at > ?
         )`,
    ).bind(now, row.pending_device_id, row.account_id, row.pending_device_id, row.id, row.account_id, row.pending_device_id, now, now),
  ]);
  if (enrollment.some((result) => result.meta.changes !== 1)) {
    return json({ error: 'Device approval is no longer valid or enrollment could not be completed.' }, 409);
  }
  return issueSessionResponse(env, row.account_id, row.pending_device_id, request, { deviceLabel: row.label });
}

async function revokeDevice(request: Request, env: Env, session: Session, deviceId: string): Promise<Response> {
  if (deviceId === session.device_id) {
    return json({ error: 'Use sign out to end the current device session.' }, 409, responseHeaders(request, env));
  }
  const body = await readBody(request);
  if (!body || !isRecord(body.response)) return json({ error: 'Fresh passkey verification is required.' }, 400, responseHeaders(request, env));
  if (!await verifyStepUp(env, session, `revoke:${deviceId}`, body.response)) {
    return json({ error: 'Fresh passkey verification failed. The device was not revoked.' }, 401, responseHeaders(request, env));
  }

  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  const rotatedToken = createOpaqueToken();
  const rotatedSessionId = crypto.randomUUID();
  const rotatedTokenHash = await sha256Hex(rotatedToken);
  const revoked = await env.DB.batch([
    env.DB.prepare(
      `UPDATE devices SET status = 'revoked', revoked_at = ?
       WHERE id = ? AND account_id = ? AND status = 'active'
         AND (SELECT COUNT(*) FROM devices WHERE account_id = ? AND status = 'active') > 1
         AND EXISTS (
           SELECT 1 FROM sessions
           WHERE id = ? AND account_id = ? AND device_id = ?
             AND revoked_at IS NULL AND expires_at > ?
         )
         AND EXISTS (
           SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND status = 'active'
         )`,
    ).bind(
      now, deviceId, session.account_id, session.account_id,
      session.id, session.account_id, session.device_id, now,
      session.device_id, session.account_id,
    ),
    env.DB.prepare(
      `UPDATE sessions SET revoked_at = ?
       WHERE device_id = ? AND revoked_at IS NULL
         AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND status = 'revoked')`,
    ).bind(now, deviceId, deviceId),
    env.DB.prepare(
      `UPDATE device_authorization_requests
       SET status = 'denied', resolved_at = ?
       WHERE approved_by_device_id = ? AND status = 'approved' AND consumed_at IS NULL
         AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND status = 'revoked')`,
    ).bind(now, deviceId, deviceId),
    env.DB.prepare(
      `UPDATE device_authorization_requests
       SET status = 'denied', resolved_at = ?
       WHERE pending_device_id = ? AND status = 'pending'
         AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND status = 'revoked')`,
    ).bind(now, deviceId, deviceId),
    env.DB.prepare(
      `UPDATE devices SET status = 'revoked', revoked_at = ?
       WHERE status = 'pending' AND id IN (
         SELECT pending_device_id FROM device_authorization_requests
         WHERE approved_by_device_id = ? AND status = 'denied' AND consumed_at IS NULL
       )`,
    ).bind(now, deviceId),
    env.DB.prepare(
      `UPDATE sessions SET revoked_at = ?
       WHERE id = ? AND revoked_at IS NULL AND expires_at > ?
         AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND status = 'active')
         AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND status = 'revoked')`,
    ).bind(now, session.id, now, session.device_id, session.account_id, deviceId),
    env.DB.prepare(
      `INSERT INTO sessions
        (id, token_hash, account_id, device_id, created_at, expires_at, last_seen_at)
       SELECT ?, ?, ?, ?, ?, ?, ?
       WHERE EXISTS (SELECT 1 FROM sessions WHERE id = ? AND revoked_at = ?)
         AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND status = 'active')
         AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND status = 'revoked')`,
    ).bind(
      rotatedSessionId, rotatedTokenHash, session.account_id, session.device_id, now, expiresAt, now,
      session.id, now, session.device_id, session.account_id, deviceId,
    ),
  ]);
  if (revoked[0]?.meta.changes !== 1 || revoked[5]?.meta.changes !== 1 || revoked[6]?.meta.changes !== 1) {
    return json({ error: 'Device revocation or session rotation could not be completed.' }, 409, responseHeaders(request, env));
  }
  const headers = responseHeaders(request, env);
  headers.append('Set-Cookie', cookieHeader(rotatedToken, Math.floor(SESSION_TTL_MS / 1000)));
  return json({ revoked: true, sessionRotated: true }, 200, headers);
}

async function logout(request: Request, env: Env, session: Session): Promise<Response> {
  const now = Date.now();
  await env.DB.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
    .bind(now, session.id).run();
  const headers = responseHeaders(request, env);
  headers.append('Set-Cookie', clearCookie());
  return json({ loggedOut: true }, 200, headers);
}

async function logoutAll(request: Request, env: Env, session: Session): Promise<Response> {
  const body = await readBody(request);
  if (!body || !isRecord(body.response)) return json({ error: 'Fresh passkey verification is required.' }, 400, responseHeaders(request, env));
  if (!await verifyStepUp(env, session, 'logout-all', body.response)) {
    return json({ error: 'Fresh passkey verification failed. Other sessions were not revoked.' }, 401, responseHeaders(request, env));
  }
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE device_authorization_requests SET status = 'denied', resolved_at = ?
       WHERE account_id = ? AND status IN ('pending', 'approved') AND consumed_at IS NULL`,
    ).bind(now, session.account_id),
    env.DB.prepare(
      `UPDATE devices SET status = 'revoked', revoked_at = ?
       WHERE account_id = ? AND status = 'pending'`,
    ).bind(now, session.account_id),
    env.DB.prepare(
      'DELETE FROM device_pairing_windows WHERE account_id = ? AND used_by_request_id IS NULL',
    ).bind(session.account_id),
    env.DB.prepare(
      'UPDATE sessions SET revoked_at = ? WHERE account_id = ? AND revoked_at IS NULL',
    ).bind(now, session.account_id),
  ]);
  const headers = responseHeaders(request, env);
  headers.append('Set-Cookie', clearCookie());
  return json({ loggedOut: true, allSessionsRevoked: true }, 200, headers);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const headers = responseHeaders(request, env);
    if (!configurationIsValid(env)) {
      return json({ error: 'Authentication service configuration is incomplete or invalid.' }, 503, headers);
    }

    if (request.method === 'OPTIONS') {
      if (request.headers.get('Origin') !== env.APP_ORIGIN) return new Response(null, { status: 403 });
      headers.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      headers.set('Access-Control-Allow-Headers', 'Content-Type');
      headers.set('Access-Control-Max-Age', '600');
      return new Response(null, { status: 204, headers });
    }

    if (url.pathname === '/health' && request.method === 'GET') {
      return json({ service: 'haven-worker', status: 'ok', stage: 'm1-auth' }, 200, headers);
    }

    if (request.method === 'POST' && !originAllowed(request, env)) {
      return json({ error: 'Request origin is not allowed.' }, 403, headers);
    }

    try {
      if (url.pathname === '/api/auth/bootstrap/options' && request.method === 'POST') return await bootstrapOptions(request, env);
      if (url.pathname === '/api/auth/bootstrap/verify' && request.method === 'POST') return await bootstrapVerify(request, env);
      if (url.pathname === '/api/auth/login/options' && request.method === 'POST') return await loginOptions(request, env);
      if (url.pathname === '/api/auth/login/verify' && request.method === 'POST') return await loginVerify(request, env);
      if (url.pathname === '/api/devices/requests' && request.method === 'POST') return await createDeviceRequest(request, env);
      if (url.pathname === '/api/devices/requests/status' && request.method === 'POST') return await pairingStatus(request, env);
      if (url.pathname === '/api/devices/requests/registration/options' && request.method === 'POST') return await pairingRegistrationOptions(request, env);
      if (url.pathname === '/api/devices/requests/registration/verify' && request.method === 'POST') return await pairingRegistrationVerify(request, env);

      const session = await getSession(request, env);
      if (url.pathname === '/api/me' && request.method === 'GET') {
        return session ? json({ accountId: session.account_id, deviceId: session.device_id, deviceLabel: session.device_label }, 200, headers) : json({ error: 'Authentication required.' }, 401, headers);
      }
      if (!session) return json({ error: 'Authentication required.' }, 401, headers);
      if (url.pathname === '/api/auth/logout' && request.method === 'POST') return await logout(request, env, session);
      if (url.pathname === '/api/auth/logout-all' && request.method === 'POST') return await logoutAll(request, env, session);
      if (url.pathname === '/api/auth/step-up/options' && request.method === 'POST') return await stepUpOptions(request, env, session);
      if (url.pathname === '/api/devices' && request.method === 'GET') return await listDevices(request, env, session);
      if (url.pathname === '/api/devices/requests' && request.method === 'GET') return await listPendingRequests(request, env, session);
      if (url.pathname === '/api/devices/requests/approve' && request.method === 'POST') return await approveDevice(request, env, session);
      if (url.pathname === '/api/devices/requests/deny' && request.method === 'POST') return await denyDeviceRequest(request, env, session);
      if (url.pathname === '/api/devices/pairing-window' && request.method === 'POST') return await createPairingWindow(request, env, session);
      const revokeMatch = url.pathname.match(/^\/api\/devices\/([0-9a-f-]{36})\/revoke$/u);
      if (revokeMatch && request.method === 'POST') return await revokeDevice(request, env, session, revokeMatch[1]!);
      if ((request.method === 'GET' || request.method === 'HEAD') && !url.pathname.startsWith('/api/')) {
        return await env.ASSETS.fetch(request);
      }
      return json({ error: 'Not found.' }, 404, headers);
    } catch {
      return json({ error: 'The request could not be completed.' }, 500, headers);
    }
  },
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    const now = Date.now();
    const day = 24 * 60 * 60 * 1000;
    const month = 30 * day;
    await env.DB.batch([
      env.DB.prepare(
        `UPDATE device_authorization_requests SET status = 'expired', resolved_at = ?
         WHERE status IN ('pending', 'approved') AND consumed_at IS NULL AND expires_at <= ?`,
      ).bind(now, now),
      env.DB.prepare(
        `UPDATE devices SET status = 'revoked', revoked_at = ?
         WHERE status = 'pending' AND id IN (
           SELECT pending_device_id FROM device_authorization_requests WHERE status = 'expired'
         )`,
      ).bind(now),
      env.DB.prepare(
        `DELETE FROM auth_challenges
         WHERE expires_at <= ? OR (consumed_at IS NOT NULL AND consumed_at <= ?)`,
      ).bind(now, now - day),
      env.DB.prepare(
        `UPDATE devices SET status = 'revoked', revoked_at = ?
         WHERE status = 'pending' AND created_at <= ?
           AND NOT EXISTS (
             SELECT 1 FROM auth_challenges c
             WHERE c.device_id = devices.id AND c.purpose = 'registration'
               AND c.consumed_at IS NULL AND c.expires_at > ?
           )`,
      ).bind(now, now - PAIRING_TTL_MS, now),
      env.DB.prepare('DELETE FROM auth_rate_limits WHERE window_start < ?').bind(now - day),
      env.DB.prepare(
        `DELETE FROM first_device_invitations
         WHERE expires_at <= ? OR (used_at IS NOT NULL AND used_at <= ?)`,
      ).bind(now, now - month),
      env.DB.prepare(
        `DELETE FROM device_pairing_windows
         WHERE expires_at <= ? OR (used_by_request_id IS NOT NULL AND created_at <= ?)`,
      ).bind(now, now - month),
      env.DB.prepare(
        `DELETE FROM sessions
         WHERE (expires_at <= ? OR revoked_at IS NOT NULL) AND created_at <= ?`,
      ).bind(now, now - month),
      env.DB.prepare(
        `DELETE FROM device_authorization_requests
         WHERE status IN ('denied', 'expired') AND created_at <= ?`,
      ).bind(now - 3 * month),
    ]);
  },
};
