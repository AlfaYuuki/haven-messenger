import { describe, expect, it } from 'vitest';
import worker from './index';

function createEnv() {
  const db = {
    prepare(query: string) {
      return {
        bind(..._values: unknown[]) {
          return this;
        },
        async first<T>() {
          if (query.includes('INSERT INTO auth_rate_limits')) {
            return { hits: 1 } as T;
          }
          if (query.includes('SELECT status, expires_at FROM device_authorization_requests')) {
            return { status: 'approved', expires_at: Date.now() + 60_000 } as T;
          }
          return null;
        },
        async run() {
          return { meta: { changes: 1 } };
        },
      };
    },
    async batch() {
      return [];
    },
  };

  return {
    DB: db,
    ASSETS: { fetch: async () => new Response('asset') },
    RP_ID: 'localhost',
    APP_ORIGIN: 'http://localhost:8787',
  };
}

describe('pairing status route contract', () => {
  it('accepts POST with the pairing token in the JSON body', async () => {
    const request = new Request('http://localhost:8787/api/devices/requests/status', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:8787',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ pairingToken: 'p'.repeat(43) }),
    });

    const response = await worker.fetch(request, createEnv() as never);

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ status: 'approved' });
    expect(response.headers.get('Cache-Control')).toBe('no-store');
  });

  it('does not accept the old GET-with-query contract', async () => {
    const request = new Request(
      'http://localhost:8787/api/devices/requests/status?token=pppp',
      { method: 'GET' },
    );

    const response = await worker.fetch(request, createEnv() as never);

    expect(response.status).toBe(401);
  });
});
