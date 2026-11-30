// list() throws on a non-2xx answer, exactly as the single-object calls do.
//
// requestPaginated() (projects.list, scans.list, findings.list) never checked
// response.ok: with a wrong or revoked key the backend's 401 error body came back
// as if it were a page ({ success: false, error: ... }, no data, no meta), so a
// caller saw an empty list instead of an authentication failure. request() threw
// ApiError. Now both throw ApiError, with the status and the backend's message.
//
// The local server answers like the backend: 401 {success:false, error:{code,
// message}} unless the header is `ApiKey <the right key>`; 403 for a key without
// the permission; 500 with a non-JSON body for one path.
//
// Run from sdks/node:  npm test
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { CodeHardener, ApiError } from '../dist/index.js';

const KEY = 'ah_0123abcd_' + '1'.repeat(48);
const NO_PERM_KEY = 'ah_89abcdef_' + '2'.repeat(48);
let server;
let baseUrl;

const PAGE = { success: true, data: [{ id: 'x1' }], meta: { total: 1, page: 1, limit: 20, pages: 1 } };

before(async () => {
  server = createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      const auth = req.headers.authorization;
      if (req.url.startsWith('/api/v1/broken')) {
        res.writeHead(502, { 'Content-Type': 'text/html' });
        res.end('<html>Bad Gateway</html>');
        return;
      }
      if (auth === `ApiKey ${NO_PERM_KEY}`) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: { code: 'FORBIDDEN', message: 'API key lacks permission' } }));
        return;
      }
      if (auth !== `ApiKey ${KEY}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: { code: 'UNAUTHORIZED', message: 'Authentication failed' } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(PAGE));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => new Promise((resolve) => server.close(resolve)));

const LISTS = [
  ['projects.list', (ch) => ch.projects.list()],
  ['scans.list', (ch) => ch.scans.list()],
  ['findings.list', (ch) => ch.findings.list({})],
];

for (const [name, call] of LISTS) {
  test(`${name} with a wrong key throws ApiError 401, the same type request() throws`, async () => {
    const ch = new CodeHardener({ apiKey: 'ah_deadbeef_' + '9'.repeat(48), baseUrl });
    await assert.rejects(call(ch), (e) => {
      assert.ok(e instanceof ApiError, `${name}: ${e && e.constructor && e.constructor.name}`);
      assert.equal(e.name, 'CodeHardenerApiError');
      assert.equal(e.status, 401);
      return true;
    });
    // request() on the same server, for the comparison the brief asks for.
    await assert.rejects(ch.projects.get('p1'), (e) => e instanceof ApiError && e.status === 401);
  });

  test(`${name} with a key that lacks the permission throws ApiError 403`, async () => {
    const ch = new CodeHardener({ apiKey: NO_PERM_KEY, baseUrl });
    await assert.rejects(call(ch), (e) => e instanceof ApiError && e.status === 403);
  });

  test(`${name} with the right key still returns the page`, async () => {
    const ch = new CodeHardener({ apiKey: KEY, baseUrl });
    assert.deepEqual(await call(ch), PAGE);
  });
}

test('a non-JSON error body still throws ApiError with the status', async () => {
  const ch = new CodeHardener({ apiKey: KEY, baseUrl });
  await assert.rejects(ch.requestPaginated('/api/v1/broken'), (e) => {
    assert.ok(e instanceof ApiError, String(e));
    assert.equal(e.status, 502);
    return true;
  });
});
