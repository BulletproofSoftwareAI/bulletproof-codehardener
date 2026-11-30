#!/usr/bin/env node
/**
 * In-image proof that a gated or neutralised scanner runs no repository code
 * by default (src/services/scanners/repo-code-classes.ts).
 *
 * Runs INSIDE a scanner image, as its scanner user, one fixture per container:
 *   node run-marker.cjs <fixtureDir> <optin 0|1>
 * The fixture (fixtures/<name>/) is copied into /scan-target; its repository
 * code, if anything runs it, writes /tmp/rcm-markers/<id> or requests
 * http://127.0.0.1:18111/rcm/<id> (a listener this script runs; every other
 * path just answers 200, so it doubles as a DAST target). Then the adapter
 * named in rcm.json runs from the image's own /app/dist, the way the worker
 * calls it, and this prints one line:
 *   RCM <name> optin=<0|1> markers=<n> [<ids>] result=<json>
 * markers counts every marker file, every /rcm/ request, and (rcm.json
 * `findingMarker` / `errorMarker`) a finding or an error that only the
 * repository's own code could have produced. Default mode must print
 * markers=0 for every fixture. With the opt-in, a gated scanner is expected
 * to run the code when its tool can run in the image offline.
 * tests/repo-code-markers/run-markers.sh starts one throwaway container per fixture.
 */
'use strict';
const fs = require('fs');
const http = require('http');
const path = require('path');
const { execFileSync } = require('child_process');

const DIST = '/app/dist/services/scanners';
const MARKERS = '/tmp/rcm-markers';
const [fixtureDir, optin] = process.argv.slice(2);
const name = path.basename(fixtureDir);
const spec = JSON.parse(fs.readFileSync(path.join(fixtureDir, 'rcm.json'), 'utf8'));

fs.mkdirSync(MARKERS, { recursive: true, mode: 0o777 });
fs.cpSync(fixtureDir, '/scan-target', { recursive: true, filter: (src) => path.basename(src) !== 'rcm.json' });
for (const rel of spec.executable || []) fs.chmodSync(path.join('/scan-target', rel), 0o755);
if (spec.git) {
  const files = execFileSync('find', ['/scan-target', '-type', 'f', '-not', '-path', '*/.git/*'], { encoding: 'utf8' })
    .trim().split('\n').map((f) => path.relative('/scan-target', f));
  const git = (...a) => execFileSync('git', ['-C', '/scan-target', '-c', 'user.email=rcm@example.invalid', '-c', 'user.name=rcm', ...a], { stdio: 'ignore' });
  git('init', '-q', '.');
  git('add', '--', ...files);
  git('commit', '-qm', 'fixture');
}
if (optin === '1') process.env.CODEHARDENER_RUN_REPO_CODE = '1';
else delete process.env.CODEHARDENER_RUN_REPO_CODE;

const hits = [];
const server = http.createServer((req, res) => {
  if (req.url.startsWith('/rcm/')) hits.push(req.url.slice(5).split(/[/?]/)[0]);
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<html><head><title>t</title></head><body><p>ok</p></body></html>');
});

server.listen(18111, '127.0.0.1', async () => {
  const job = { scanId: 'rcm', projectId: 'rcm', userId: 'rcm', profile: 'full', branch: 'main', scanners: [spec.module], ...spec.job };
  let r;
  try {
    r = await require(`${DIST}/${spec.module}.js`)[spec.fn](job);
  } catch (e) {
    r = { success: false, error: `THREW ${String(e && e.stack).slice(0, 300)}`, findings: [] };
  }
  await new Promise((ok) => setTimeout(ok, 1500));
  const files = fs.readdirSync(MARKERS);
  const extra = [];
  if (spec.findingMarker && (r.findings || []).some((f) => JSON.stringify(f).includes(spec.findingMarker))) extra.push(`finding:${spec.findingMarker}`);
  if (spec.errorMarker && `${r.error || ''} ${r.rawOutput || ''} ${r.skipHint || ''}`.includes(spec.errorMarker)) extra.push(`error:${spec.errorMarker}`);
  const ids = [...files, ...hits.map((h) => `http:${h}`), ...extra];
  const required = spec.findingRequired ? ` required=${(r.findings || []).some((f) => f.ruleId === spec.findingRequired) ? 'found' : 'MISSING'}:${spec.findingRequired}` : '';
  const summary = {
    success: r.success, skipped: !!r.skipped, skipReason: r.skipReason || null, findings: (r.findings || []).length,
    ids: [...new Set((r.findings || []).map((f) => f.ruleId))].slice(0, 6),
    error: r.error ? String(r.error).slice(0, 200) : null,
  };
  console.log(`RCM ${name} kind=${spec.kind} optin=${optin} markers=${ids.length} [${ids.join(',')}]${required} result=${JSON.stringify(summary)}`);
  server.close();
  process.exit(0);
});
