import { describe, expect, it, vi } from 'vitest';
import { consumeChallenge, createOpaqueToken, sha256Hex } from './auth-crypto';
describe('authentication crypto helpers', () => {
  it('hashes a value as lowercase SHA-256 hex', async () => {
    await expect(sha256Hex('abc')).resolves.toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
  it('creates URL-safe high-entropy tokens and enforces safe lengths', () => {
    const token = createOpaqueToken();
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/u);
    expect(token.length).toBeGreaterThanOrEqual(40);
    expect(() => createOpaqueToken(16)).toThrow(RangeError);
    expect(() => createOpaqueToken(129)).toThrow(RangeError);
  });
  it('atomically claims a matching, unexpired challenge', async () => {
    const run = vi.fn().mockResolvedValue({ meta: { changes: 1 } });
    const bind = vi.fn().mockReturnValue({ run });
    const prepare = vi.fn().mockReturnValue({ bind });
    const db = { prepare };
    await expect(consumeChallenge(db, 'challenge-value', 'registration', 1234)).resolves.toBe(true);
    expect(prepare.mock.calls[0]?.[0]).toContain('consumed_at IS NULL');
    expect(prepare.mock.calls[0]?.[0]).toContain('expires_at > ?');
    expect(bind).toHaveBeenCalledWith(1234, await sha256Hex('challenge-value'), 'registration', null, null, null, 1234);
  });
  it('binds challenge claims to the account, device, and ceremony context', async () => {
    const run = vi.fn().mockResolvedValue({ meta: { changes: 1 } });
    const bind = vi.fn().mockReturnValue({ run });
    const db = { prepare: vi.fn().mockReturnValue({ bind }) };
    await expect(consumeChallenge(
      db,
      'device-approval-challenge',
      'device-approval',
      4321,
      { accountId: 'owner-a', deviceId: 'device-1', contextId: 'approve:request-1' },
    )).resolves.toBe(true);
    expect(db.prepare.mock.calls[0]?.[0]).toContain('account_id IS ?');
    expect(db.prepare.mock.calls[0]?.[0]).toContain('device_id IS ?');
    expect(db.prepare.mock.calls[0]?.[0]).toContain('context_id IS ?');
    expect(bind).toHaveBeenCalledWith(
      4321,
      await sha256Hex('device-approval-challenge'),
      'device-approval',
      'owner-a',
      'device-1',
      'approve:request-1',
      4321,
    );
  });
  it('rejects replayed or expired challenges when D1 changes no row', async () => {
    const run = vi.fn().mockResolvedValue({ meta: { changes: 0 } });
    const bind = vi.fn().mockReturnValue({ run });
    const db = { prepare: vi.fn().mockReturnValue({ bind }) };
    await expect(consumeChallenge(db, 'challenge-value', 'authentication', 1234)).resolves.toBe(false);
    await expect(consumeChallenge(db, '', 'authentication', 1234)).resolves.toBe(false);
  });
});
