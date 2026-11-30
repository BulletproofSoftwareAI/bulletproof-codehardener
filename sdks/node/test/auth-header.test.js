// The SDK presents its API key the way the backend accepts one.
//
// The backend authenticates an API key only as `Authorization: ApiKey <key>`
// (backend/src/middleware/auth.ts). `Bearer` is the JWT scheme: a key sent as
// `Bearer` is verified as a JWT, fails, and every call answers 401. The SDK sent
// `Bearer`, so no SDK call could ever authenticate with an API key.
//
// Run from sdks/node:  npm test   (builds dist/ with tsc, then node --test test/*.test.js)
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { CodeHardener } from '../dist/index.js';

const KEY = 'ah_0123abcd_' + '0'.repeat(48);
const seen = [];
let server;
let baseUrl;

before(async () => {
  server = createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      seen.push({ method: req.method, path: req.url, auth: req.headers.authorization });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: true, data: { id: 's1' }, meta: { total: 0, page: 1, limit: 20, pages: 0 } }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => new Promise((resolve) => server.close(resolve)));

test('request() and requestPaginated() send the key with the ApiKey scheme', async () => {
  seen.length = 0;
  const ch = new CodeHardener({ apiKey: KEY, baseUrl });
  await ch.scans.get('s1'); // request()
  await ch.scans.create({ repositoryUrl: 'https://example.com/r.git' }); // request() with a body
  await ch.scans.list(); // requestPaginated()
  assert.equal(seen.length, 3);
  for (const s of seen) {
    assert.equal(s.auth, `ApiKey ${KEY}`, `${s.method} ${s.path}`);
  }
});

test('the key is never sent as a Bearer token', async () => {
  seen.length = 0;
  const ch = new CodeHardener({ apiKey: KEY, baseUrl });
  await ch.findings.list({});
  assert.equal(seen.length, 1);
  assert.ok(!String(seen[0].auth).startsWith('Bearer'), String(seen[0].auth));
});
