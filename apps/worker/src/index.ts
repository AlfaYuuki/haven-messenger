export interface Env {
  // Add Cloudflare bindings after the account/resource architecture is validated.
}

export default {
  async fetch(request: Request, _env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/health' && request.method === 'GET') {
      return Response.json({ service: 'haven-worker', status: 'ok', stage: 'm0' });
    }
    return Response.json({ error: 'Not found' }, { status: 404 });
  },
};
