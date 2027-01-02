/**
 * The API address is read when the server starts and reaches the browser through
 * <html data-api-url>. The root layout is rendered to a string here, as the server does.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('next/font/google', () => ({ Inter: () => ({ variable: 'inter' }) }));
vi.mock('@/components/Providers', () => ({
  Providers: ({ children }: { children: React.ReactNode }) => children,
}));
vi.mock('@/components/DashboardLayout', () => ({
  DashboardLayout: ({ children }: { children: React.ReactNode }) => children,
}));

const NAME = 'DASHBOARD_API_URL';
const BUILD_NAME = 'NEXT_PUBLIC_API_URL';

beforeEach(() => {
  vi.resetModules();
  vi.stubEnv(NAME, undefined);
  vi.stubEnv(BUILD_NAME, undefined);
});

afterEach(() => {
  delete document.documentElement.dataset.apiUrl;
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function renderLayout(): Promise<string> {
  const { default: RootLayout } = await import('@/app/layout');
  return renderToStaticMarkup(<RootLayout>page</RootLayout>);
}

describe('the address in the page', () => {
  it('is the one in the environment after the modules are loaded, not the one at load time', async () => {
    await import('@/app/layout');
    vi.stubEnv(NAME, 'https://app.example.com/api/v1');
    expect(await renderLayout()).toContain('data-api-url="https://app.example.com/api/v1"');
  });

  it('is rendered per request', async () => {
    expect((await import('@/app/layout')).dynamic).toBe('force-dynamic');
  });

  it('is escaped', async () => {
    vi.stubEnv(NAME, 'https://app.example.com/a&b/v1');
    expect(await renderLayout()).toContain('data-api-url="https://app.example.com/a&amp;b/v1"');
  });

  it('defaults to the backend on localhost', async () => {
    expect(await renderLayout()).toContain('data-api-url="http://localhost:4000/api/v1"');
  });

  it('keeps an address that was given at build time', async () => {
    vi.stubEnv(BUILD_NAME, 'https://built.example.com/api/v1');
    await import('@/app/layout');
    vi.stubEnv(NAME, 'https://started.example.com/api/v1');
    expect(await renderLayout()).toContain('data-api-url="https://built.example.com/api/v1"');
  });
});

describe('the browser', () => {
  it('calls the address in the page', async () => {
    document.documentElement.dataset.apiUrl = 'https://app.example.com/api/v1';
    const fetchMock = vi.fn(async () => new Response('{"success":true,"data":{}}', {
      headers: { 'Content-Type': 'application/json' },
    }));
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('localStorage', { getItem: () => null });

    const { api, badgesApi } = await import('@/lib/api');
    await api('/projects');

    expect(fetchMock).toHaveBeenCalledWith('https://app.example.com/api/v1/projects', expect.anything());
    expect(badgesApi.getUrl('p1')).toBe('https://app.example.com/api/v1/badges/p1');
  });

  it('has no other place that reads the variable', () => {
    for (const file of ['app/reports/page.tsx', 'app/attestations/[id]/page.tsx', 'lib/api.ts']) {
      const source = readFileSync(path.join(__dirname, '..', 'src', file), 'utf8');
      expect(source, file).not.toContain(BUILD_NAME);
      expect(source, file).toContain('apiBaseUrl()');
    }
  });
});

describe('validation', () => {
  it.each([
    ['https://app.example.com/api/v1/', 'https://app.example.com/api/v1'],
    ['http://localhost:4100/api/v1', 'http://localhost:4100/api/v1'],
    ['http://[::1]:4000/api/v1', 'http://[::1]:4000/api/v1'],
    ['/api/v1', '/api/v1'],
  ])('accepts %s', async (value, expected) => {
    const { parseApiUrl } = await import('@/lib/api-url');
    expect(parseApiUrl(value)).toBe(expected);
  });

  it.each([
    'javascript:alert(1)',
    'data:text/html,x',
    'app.example.com/api/v1',
    '//other.example.com/api/v1',
    '/\\other.example.com/api/v1',
    '/.//other.example.com/api/v1',
    '/..//other.example.com/api/v1',
    '/%2e//other.example.com/api/v1',
    '/',
    '/.',
    'https://',
    'https://app.example.com/"><script>alert(1)</script>',
    "https://app.example.com/' onload='x",
    'https://app.example.com/api\n/v1',
    'https://app.example.com/api/v1?x=1',
    'https://app.example.com/api/v1#x',
  ])('refuses %j', async (value) => {
    const { parseApiUrl } = await import('@/lib/api-url');
    expect(() => parseApiUrl(value)).toThrow(/^The API address .* is not usable/);
  });

  it('refuses sign-in details and does not repeat them', async () => {
    const { parseApiUrl } = await import('@/lib/api-url');
    expect(() => parseApiUrl('https://someone:hunter2@app.example.com/api/v1'))
      .toThrow(/^(?!.*hunter2).*user name or a password/);
  });

  it('stops the start on an unusable address', async () => {
    vi.stubEnv('NEXT_RUNTIME', 'nodejs');
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const { register } = await import('@/instrumentation');

    await register();
    expect(exit).not.toHaveBeenCalled();

    vi.stubEnv(NAME, 'ftp://app.example.com');
    await register();
    expect(exit).toHaveBeenCalledWith(1);
    expect(error.mock.calls[0]?.[0]).toMatch(/^The API address .* is not usable/);
  });
});
