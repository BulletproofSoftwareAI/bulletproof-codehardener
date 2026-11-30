/**
 * The CLI's authentication header. A key passed with --api-key (or
 * CODEHARDENER_API_KEY) was sent as `Authorization: Bearer <key>`, but the
 * backend reads API keys only from `Authorization: ApiKey <key>`
 * (backend/src/middleware/auth.ts), so every keyed CLI call was a 401. Without a
 * key the CLI falls back to the X-User-Id development header, which the backend
 * now honours only with CODEHARDENER_DEV_HEADER_AUTH=1 outside production.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { apiRequest } from './api.js';

afterEach(() => { vi.unstubAllGlobals(); });

function captureFetch() {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return new Response(JSON.stringify({ success: true, data: [] }), { status: 200 });
  }));
  return calls;
}

describe('apiRequest auth header', () => {
  it('sends an API key as `Authorization: ApiKey <key>` and no X-User-Id', async () => {
    const calls = captureFetch();
    await apiRequest('GET', '/scans', { url: 'http://localhost:4000', apiKey: 'ah_a1b2c3d4_example' });
    const h = calls[0]!.init.headers as Record<string, string>;
    expect(h.Authorization).toBe('ApiKey ah_a1b2c3d4_example');
    expect(h['X-User-Id']).toBeUndefined();
    expect(calls[0]!.url).toBe('http://localhost:4000/api/v1/scans');
  });

  it('without a key, sends only the development header', async () => {
    const calls = captureFetch();
    await apiRequest('GET', '/scans', { url: 'http://localhost:4000' });
    const h = calls[0]!.init.headers as Record<string, string>;
    expect(h.Authorization).toBeUndefined();
    expect(h['X-User-Id']).toBe('dev@codehardener.local');
  });
});
