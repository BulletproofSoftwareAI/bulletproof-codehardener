/**
 * ─── REQ-SB-SEC-028 arm 4 — THE NON-LLM LIMB: `error` INTO `scanners_executed`
 *
 * `docs/BRD-scanner-blindness.md:614`: "`redactSecrets` MUST be applied to stdout,
 * stderr and retained raw output before persistence, reporting or logging."
 *
 * The arms in `req-sb-sec-028-rawoutput-surface.test.ts` drive LLM stages, whose
 * retained results are redacted at their own producers. `toExecutedEntry` is the
 * OTHER door into the database, and it was open: it is the sole mapper from
 * `ScannerResult` into `scans.scanners_executed`, and it projected
 * `error: r.error || null` verbatim.
 *
 * That field is built from RAW TOOL STDERR BY DESIGN — REQ-SB-074 deliberately
 * carries ZAP's stderr into `error` rather than /dev/null, and the other scanners
 * follow the same pattern. So any of ~70 tools that echoes a registry credential,
 * a bearer token or a connection string in its diagnostics wrote that value into
 * the database, which the dashboard coverage table, the SARIF generator and the
 * reports read. (Not the signed predicate: `toAttestedAnalyzers` reads `error` to
 * classify the row but does not emit it.) No LLM stage is involved, so none of the
 * existing arms covers it.
 *
 * WHY ITS OWN FILE: the sibling arms mock `config/env.js` without `REDIS_URL`, so
 * importing `scan.queue.js` there throws in `getRedisConnection` at module scope.
 * Adding the mock to that file would perturb mocks the existing arms depend on;
 * a separate file imports the REAL exported `toExecutedEntry` with no such mock.
 *
 * SYNTHETIC value: the canonical AWS documentation example key. No real credential.
 */
import { describe, it, expect, vi } from 'vitest';
import { toExecutedEntry } from '../queue/scan.queue.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn(),
  }),
  logger: { warn: vi.fn(), error: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));

const PLANTED = 'AKIAIOSFODNN7EXAMPLE';

/**
 * An ORDINARY password shape — no token prefix, no key-shaped neighbour; a
 * synthetic fixture, marked as one. This is the shape a DAST login actually
 * takes, and the shape round 8's AWS-key plant could not stand in for:
 * `redactSecrets` recognises `PLANTED` anywhere by shape and recognises this
 * nowhere (pinned below), so only an argv DROP removes it.
 */
const ORDINARY_PASSWORD = 'plainEXAMPLEpass9';

describe('REQ-SB-SEC-028 arm 4 — `error` is redacted by toExecutedEntry', () => {
  it('a scanner error carrying a credential does not reach scanners_executed verbatim', () => {
    const leaky = {
      scanner: 'zap',
      success: false,
      findings: [],
      duration: 1234,
      error: `zap.sh exited 1: registry login failed, key=${PLANTED}`,
    };

    const entry = toExecutedEntry(leaky as never);

    expect(leaky.error, 'the fixture lost the planted value — the arm would be vacuous')
      .toContain(PLANTED);
    expect(JSON.stringify(entry), 'the planted value reached the persisted coverage entry')
      .not.toContain(PLANTED);
    // Redacted, NOT dropped — the operator still needs the diagnosis.
    expect(entry.error).toContain('[REDACTED]');
    expect(entry.error).toContain('zap.sh exited 1');
  });

  it('a null error stays null rather than becoming the string "null"', () => {
    const clean = { scanner: 'zap', success: true, findings: [], duration: 5 };

    expect(toExecutedEntry(clean as never).error).toBeNull();
  });

  it('an error with nothing secret in it survives byte-for-byte', () => {
    // Redaction must not mangle ordinary diagnostics — the reason the field is
    // carried at all (REQ-SB-074) is that the operator reads it.
    const plain = 'nuclei was killed at its 300000ms wall clock after 300013ms (SIGTERM).';
    const entry = toExecutedEntry(
      { scanner: 'nuclei', success: false, findings: [], duration: 300014, error: plain } as never,
    );

    expect(entry.error).toBe(plain);
  });

  it('EVIDENCE prose is redacted too — it lands in the same column', () => {
    // Gate (e) round 7, MEDIUM. `evidence` sat one line below the redacted `error`
    // on the same projection, persisted verbatim into the same
    // `scans.scanners_executed` column that the dashboard, the SARIF export and the
    // reports read. `configuration` is free text that interpolates the DAST target
    // URL directly (zap.ts, artillery.ts, gatling.ts, locust.ts), and reaching a
    // staging app as `https://user:pass@host` is an ordinary way to configure DAST.
    // (Round 9 corrected an earlier claim that this reached the SIGNED predicate:
    // `toAttestedCoverage` and `toAttestedAnalyzers` project neither field.)
    const entry = toExecutedEntry({
      scanner: 'zap',
      success: true,
      findings: [],
      duration: 10,
      evidence: {
        configuration: 'target: https://admin:hunter2@staging.example.com/',
        scanScope: 'baseline scan of https://admin:hunter2@staging.example.com/',
      },
    } as never);

    expect(JSON.stringify(entry)).not.toContain('hunter2');
    expect(entry.evidence!.configuration).toContain('[REDACTED]');
    expect(entry.evidence!.scanScope).toContain('[REDACTED]');
    // The host is diagnostic and must survive; only the credential goes.
    expect(entry.evidence!.configuration).toContain('staging.example.com');
  });

  it('coverage-machinery evidence fields pass through UNTOUCHED', () => {
    // `filesAnalyzed`, `coverageSource` and `filesReadLog` carry invariants the
    // scorer depends on — REQ-SB-067 provenance, and `filesReadLog.length <
    // filesAnalyzed` meaning "the list was cut". Running a regex over a sanitized
    // path or a count could corrupt either, so redaction touches prose only.
    const evidence = {
      filesAnalyzed: 42,
      coverageSource: 'scanner' as const,
      filesReadLog: ['src/a.ts', 'src/b.ts'],
      configuration: 'target: https://example.com/',
    };

    const entry = toExecutedEntry(
      { scanner: 'bandit', success: true, findings: [], duration: 1, evidence } as never,
    );

    expect(entry.evidence!.filesAnalyzed).toBe(42);
    expect(entry.evidence!.coverageSource).toBe('scanner');
    expect(entry.evidence!.filesReadLog).toEqual(['src/a.ts', 'src/b.ts']);
  });

  it('null evidence stays null', () => {
    expect(toExecutedEntry(
      { scanner: 'zap', success: true, findings: [], duration: 1 } as never,
    ).evidence).toBeNull();
  });

  it('a very long error is capped, and capped AFTER redaction', () => {
    // Gate (e) round 7, LOW. No bound existed here, unlike every sibling site
    // (scan.queue.ts:196 and consent-gate.ts:393 both `.slice(0, 500)`). runTool
    // caps its own stderr, but a scanner's catch block can build an unbounded
    // `error` from raw exception text, and this value goes into a JSONB column.
    // Order matters: slicing BEFORE redaction could cut a secret and persist a
    // prefix of it.
    const long = `boom ${PLANTED} ` + 'x'.repeat(5000);

    const entry = toExecutedEntry(
      { scanner: 'zap', success: false, findings: [], duration: 1, error: long } as never,
    );

    // 2000 characters plus the truncation marker. The cut is RECORDED, never
    // silent (gate (e) round 8): the bare `.slice(0, 2000)` this replaced also
    // destroyed the `…` that `briefly()` had already added, leaving a persisted
    // value byte-indistinguishable from a complete diagnostic.
    expect(entry.error!.length).toBe(2001);
    expect(entry.error!.endsWith('…')).toBe(true);
    expect(entry.error).not.toContain(PLANTED);
    expect(entry.error).toContain('[REDACTED]');
  });

  it('SKIPHINT is redacted — it reaches the same column, SARIF and the reports', () => {
    // Gate (e) round 8, HIGH. `skipHint` is operator prose that interpolates the
    // TARGET URL: pa11y's target_unreachable hint carries the Puppeteer message
    // ("net::ERR_CONNECTION_REFUSED at <url>"), nuclei's names the abandoned
    // address. It was mapped as `r.skipHint || null` while `error` beside it was
    // being hardened, so a DAST context reached as `https://user:pass@host` wrote
    // the credential into `scanners_executed` by a different field. (Round 8 said
    // the SIGNED predicate; it does not carry `skipHint` — corrected in round 9.)
    const entry = toExecutedEntry({
      scanner: 'pa11y',
      success: true,
      skipped: true,
      skipReason: 'target_unreachable',
      skipHint: 'pa11y-ci could not load the target page '
        + '(net::ERR_CONNECTION_REFUSED at https://admin:hunter2@staging.example.com/)',
      findings: [],
      duration: 12,
    } as never);

    expect(JSON.stringify(entry)).not.toContain('hunter2');
    expect(entry.skipHint).toContain('[REDACTED]');
    // The diagnosis survives — the operator still learns which host was unreachable.
    expect(entry.skipHint).toContain('staging.example.com');
    expect(entry.skipHint).toContain('ERR_CONNECTION_REFUSED');
  });

  it('a short error is NOT given a truncation marker it did not earn', () => {
    const entry = toExecutedEntry(
      { scanner: 'zap', success: false, findings: [], duration: 1, error: 'brief failure' } as never,
    );

    expect(entry.error).toBe('brief failure');
  });

  it('a catch-block exec rejection does not persist the argv it carries (sqlmap shape)', () => {
    // Gate (e) round 9, MEDIUM. Not every `error` passes through run-tool.ts:
    // sqlmap.ts builds a shell string carrying `--data="<user>=…&<pass>=…"` and
    // returns `error.message` from the rejection, which reads
    // "Command failed: <that string>". The password is an ORDINARY one, which no
    // `redactSecrets` rule recognises — it is the argv DROP that removes it.
    const entry = toExecutedEntry({
      scanner: 'sqlmap',
      success: false,
      findings: [],
      duration: 1,
      error: `Command failed: sqlmap -u "http://t/login" --data="user=admin&pwd=${ORDINARY_PASSWORD}" --batch\n`
        + 'sqlmap: connection timed out',
    } as never);

    expect(entry.error).not.toContain(ORDINARY_PASSWORD);
    expect(entry.error).toContain('[argv dropped');
    // Only the argv LINE goes; the diagnostic Node appended after it survives.
    expect(entry.error).toContain('connection timed out');
  });

  it('EVIDENCE prose is capped, and the cut is marked', () => {
    // Gate (e) round 9, LOW. `scanScope` interpolates up to 20 `.pa11yci` URLs,
    // each attacker-authored with no length limit, into a JSONB column; the
    // count was bounded in round 8 but the length was not.
    const entry = toExecutedEntry({
      scanner: 'pa11y',
      success: true,
      findings: [],
      duration: 1,
      evidence: { scanScope: `1 of 2 pages assessed; unreachable: http://a/${'p'.repeat(9000)}` },
    } as never);

    expect(entry.evidence!.scanScope!.length).toBe(2001);
    expect(entry.evidence!.scanScope!.endsWith('…')).toBe(true);
  });
});

/**
 * ─── THE SHARED SCRUBBER — `scrub-diagnostic.ts`
 *
 * Exercised directly because its three rules are what every site above and below
 * relies on, and two of them exist precisely because the third (pattern
 * redaction) cannot be relied on alone.
 */
describe('scrubDiagnostic / redactUrlUserinfo — the rules redaction cannot provide', () => {
  it('NO PRE-SLICE: a PEM whose END marker lies past 16 000 chars is still redacted', async () => {
    // Gate (e) round 9, MEDIUM, both models, reproduced. Round 8 sliced input to
    // `limit * 8` (16 000) BEFORE redacting; the PEM rule needs its END marker, so
    // the cut stopped it matching and the key body shipped verbatim.
    const { scrubDiagnostic } = await import('./scrub-diagnostic.js');
    const body = 'MIIEvgIBADAN' + 'Q'.repeat(16100);

    const out = scrubDiagnostic(`-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----`);

    expect(out).not.toContain('MIIEvgIBADAN');
  });

  it('NO PRE-SLICE: earlier redactions shrinking the string cannot pull a cut secret into view', async () => {
    // Gate (e) round 9, MEDIUM (Claude's case A). Five PEMs collapse to
    // `[REDACTED]`, which moves text from near the old 16 000-char cut into the
    // emitted window; a URI credential straddling that cut had lost its `@` and
    // no longer matched.
    const { scrubDiagnostic } = await import('./scrub-diagnostic.js');
    const pem = `-----BEGIN RSA PRIVATE KEY-----\n${'K'.repeat(2900)}\n-----END RSA PRIVATE KEY-----\n`;
    const head = pem.repeat(5);
    // Places `Hunt` at chars 15996-15999, so the old 16 000-char pre-slice cut the
    // credential before its `@` — the exact straddle the round-8 docstring said
    // could never reach the output.
    const pad = 'x'.repeat(16000 - head.length - 'login https://admin:'.length - 4);
    const text = `${head}${pad}login https://admin:Hunter2Sec@host.example/`;
    expect(text.indexOf('Hunter2Sec'), 'fixture no longer straddles the old cut').toBe(15996);

    const out = scrubDiagnostic(text);

    // `admin:Hunt` is what the pre-slice version emitted; asserting on the FULL
    // value would pass against it and pin nothing.
    expect(out).not.toContain('admin:Hunt');
    expect(out).not.toContain('KKKKKKKK');
  });

  it('FAIL CLOSED above the sanitization budget — dropped whole, size named', async () => {
    const { scrubDiagnostic, SANITIZE_LIMIT } = await import('./scrub-diagnostic.js');
    const huge = `password=${ORDINARY_PASSWORD} ` + 'y'.repeat(SANITIZE_LIMIT);

    const out = scrubDiagnostic(huge);

    expect(out).not.toContain(ORDINARY_PASSWORD);
    expect(out).toMatch(/^\[DROPPED: \d+ chars exceeds the 65536-char sanitization budget\]$/);
  });

  it('URL userinfo is stripped in every shape, and nothing else is touched', async () => {
    const { redactUrlUserinfo } = await import('./scrub-diagnostic.js');

    expect(redactUrlUserinfo('https://admin:hunter2@staging.example.com/a?b=1'))
      .toBe('https://[REDACTED]@staging.example.com/a?b=1');
    // The credential as the USERNAME — a shape the redactSecrets URI rule (which
    // needs a `:`) leaves alone.
    expect(redactUrlUserinfo('https://ghp_abcdefTOKEN@github.com/o/r'))
      .toBe('https://[REDACTED]@github.com/o/r');
    // An unencoded `@` inside the password must not leave its tail behind.
    expect(redactUrlUserinfo('http://u:p@ss@host/')).toBe('http://[REDACTED]@host/');
    // Inside prose, every occurrence.
    expect(redactUrlUserinfo('at http://a:b@h1/ and https://c:d@h2/'))
      .toBe('at http://[REDACTED]@h1/ and https://[REDACTED]@h2/');
    // No userinfo, no change; an `@` in the PATH is not userinfo.
    expect(redactUrlUserinfo('https://host/path/@me')).toBe('https://host/path/@me');
    expect(redactUrlUserinfo('src/a@b.ts')).toBe('src/a@b.ts');
    // Non-strings pass through.
    expect(redactUrlUserinfo(null)).toBeNull();
    expect(redactUrlUserinfo(undefined)).toBeUndefined();
  });
});

/**
 * ─── THE PRODUCER — `briefly()` in run-tool.ts
 *
 * The projection above is defence in depth. Redacting only there left the same raw
 * bytes leaving by doors the projection cannot see: `POST /internal/scanners/execute`
 * returns `result.error` verbatim to n8n (which stores response bodies in its own
 * execution store), and the DefectDojo importer ships scanner output onward.
 * BRD-scanner-blindness.md:614 requires redaction before persistence, REPORTING and
 * LOGGING — a projection closes only the first (gate (e) round 7, MEDIUM).
 *
 * `briefly()` is where all nine `error` construction sites in run-tool.ts route
 * their stderr, so it covers every consumer at once.
 *
 * Drives a REAL subprocess through the real `runTool` — no mock stands between the
 * planted value and the assertion.
 */
describe('run-tool `briefly()` redacts at the producer, not just at persistence', () => {
  it('a tool that echoes a credential to stderr does not get it back in `error`', async () => {
    const { runTool } = await import('./run-tool.js');

    const run = await runTool('test-any',
      process.execPath,
      ['-e', `process.stderr.write('registry login failed key=${PLANTED}'); process.exit(3);`],
      { timeout: 20000, maxBuffer: 1024 * 1024 },
    );

    expect(run.success, 'the tool did not fail — the arm would be vacuous').toBe(false);
    expect(run.failureReason).toBe('nonzero_exit');
    expect(run.error, 'no error string was built — the arm would be vacuous').toBeTruthy();
    expect(run.error).not.toContain(PLANTED);
    expect(run.error).toContain('[REDACTED]');
    // The diagnosis survives: exit code and the surrounding prose are intact.
    expect(run.error).toContain('exited 3');
    expect(run.error).toContain('registry login failed');
  });

  it('the SPAWN-FAILURE arm redacts its exec message too', async () => {
    // Defence in depth, and SYNTHETIC BY CONSTRUCTION — said plainly rather than
    // dressed up. A spawn failure's message is "spawn <cmd> ENOENT", which carries
    // the command path and NOT argv, so the realistic credential leak lives on the
    // non-zero-exit and signal-kill arms below, not here (round 9: a signal-killed
    // process also arrives with `code: null`, and THAT message does carry argv — it
    // now takes its own branch). Planting the value in the command PATH is
    // the only way to exercise this arm, and no real scanner is invoked that way.
    // It is pinned anyway because the arm interpolated `result.error` raw, and an
    // unpinned redaction is one refactor away from being removed as dead code.
    const { runTool } = await import('./run-tool.js');

    const run = await runTool('test-any',
      `/nonexistent/${PLANTED}/binary`,
      [],
      { timeout: 20000, maxBuffer: 1024 * 1024 },
    );

    expect(run.success, 'the spawn did not fail — the arm would be vacuous').toBe(false);
    expect(run.failureReason).toBe('exec_error');
    expect(run.error, 'no error string was built — the arm would be vacuous').toBeTruthy();
    expect(run.error).toContain('[REDACTED]');
  });

  it('a value planted in ARGV does not survive a NON-ZERO EXIT with empty streams', async () => {
    // Gate (e) round 8, HIGH — and it falsifies the docstring I wrote one commit
    // earlier, which claimed `briefly()` is "the producer for every `error` string
    // this module builds". It is the producer for every STDERR string. It is NOT
    // the producer for `result.error`, which bypassed it at BOTH remaining sites:
    //   run-tool.ts spawn-failure path: `${result.error ?? 'unknown exec failure'}`
    //     — interpolated unconditionally
    //   run-tool.ts nonzero-exit path:  `briefly(stderr) || briefly(stdout) || result.error`
    //     — wins whenever the tool exits non-zero with BOTH streams empty
    // `execFileNoThrow` sets `error: execError.message`, and for execFile that
    // message is "Command failed: <full argv>". This matters because argv is where
    // credentials actually live: zap.ts:337 passes the DAST password as
    // `-config formhandler.fields.field(1).value="${password}"`. So a ZAP that
    // fails to spawn produced an UNREDACTED and UNCAPPED error string carrying the
    // password — and that string is returned verbatim by
    // POST /internal/scanners/execute and shipped by defectdojo/import.ts, the two
    // doors the producer-side fix was supposed to close.
    // The shape matters: a SPAWN failure (ENOENT) yields "spawn <cmd> ENOENT",
    // which carries no argv. The argv-bearing message is execFile's
    // "Command failed: <full argv>", produced when the tool RUNS and exits
    // non-zero — and it only reaches the error string when stdout and stderr are
    // BOTH empty, because it is last in the `||` chain. That is exactly the
    // "exits non-zero with no diagnostic output" case: a ZAP that dies silently
    // with the DAST password in its `-config …value="…"` argument.
    //
    // ROUND 9 (HIGH, both models, reproduced): THIS TEST WAS VACUOUS FOR ITS OWN
    // THREAT. It planted `AKIAIOSFODNN7EXAMPLE`, which redactSecrets catches by AWS
    // key SHAPE wherever it sits — so it passed while an ordinary DAST password in
    // the same `value="…"` slot survived verbatim, because neither the key `value`
    // nor a plain password has any shape a pattern list can recognise. It now plants
    // an ordinary password in zap.ts's REAL argv shape (with the dash, behind `--`
    // so node treats it as a script argument and stays silent), and the fix it pins
    // is the argv DROP, not redaction.
    const { runTool } = await import('./run-tool.js');

    const run = await runTool('test-any',
      process.execPath,
      ['-e', 'process.exit(3);', '--', '-config', `formhandler.fields.field(1).value="${ORDINARY_PASSWORD}"`],
      { timeout: 20000, maxBuffer: 1024 * 1024 },
    );

    expect(run.success, 'the tool did not fail — the arm would be vacuous').toBe(false);
    expect(run.failureReason).toBe('nonzero_exit');
    expect(run.error, 'no error string was built — the arm would be vacuous').toBeTruthy();
    expect(run.stderr, 'stderr was not empty — the arm would not reach result.error').toBe('');
    expect(run.stdout, 'stdout was not empty — the arm would not reach result.error').toBe('');
    expect(run.error).not.toContain(ORDINARY_PASSWORD);
    expect(run.error).toContain('[argv dropped');
  });

  it('an argv ELEMENT containing a newline is dropped whole, not just its first line', async () => {
    // Pins `dropExecMessage` over the line-scoped ARGV_BEARING regex alone, which
    // stops at the first `\n` and would leave the rest of a multi-line argv
    // element behind. Found by the round-9 mutation proof: replacing
    // `dropExecMessage` with `scrubDiagnostic` left every other test green.
    const { runTool } = await import('./run-tool.js');

    const run = await runTool('test-any',
      process.execPath,
      ['-e', 'process.exit(3);', '--', '-config', `first-line\nformhandler.fields.field(1).value="${ORDINARY_PASSWORD}"`],
      { timeout: 20000, maxBuffer: 1024 * 1024 },
    );

    expect(run.stderr, 'stderr was not empty — the arm would not reach result.error').toBe('');
    expect(run.error).not.toContain(ORDINARY_PASSWORD);
    expect(run.error).toContain('[argv dropped');
  });

  it('the fixture password really is invisible to redactSecrets — the drop is load-bearing', async () => {
    // Non-vacuity for the two argv arms: if a future redaction rule learned this
    // shape, those tests would pass for the wrong reason and stop pinning the drop.
    const { redactSecrets } = await import('./redact-secrets.js');
    const argvLine = `Command failed: zap.sh -config formhandler.fields.field(1).value="${ORDINARY_PASSWORD}"`;

    expect(redactSecrets(argvLine)).toContain(ORDINARY_PASSWORD);
  });

  it('a tool killed by an OUTSIDE signal is named as killed, and its argv is dropped', async () => {
    // Gate (e) round 9 (Claude MEDIUM, Gemini HIGH on debate, reproduced). The
    // `code === null` arm also receives a process killed by a signal this call
    // site did not send — the OOM killer, a container stop, or GNU `timeout`
    // re-raising its child's signal (zap.ts runs `timeout 300 python3 …`). Node
    // reports `killed: false, signal: 'SIGKILL'` and builds the message as
    // "Command failed: <full argv>". The arm called that "could not be executed"
    // — false, the tool ran — and interpolated the argv.
    const { runTool } = await import('./run-tool.js');

    const run = await runTool('test-any',
      process.execPath,
      ['-e', 'process.kill(process.pid, "SIGKILL")', '--', '-config', `formhandler.fields.field(1).value="${ORDINARY_PASSWORD}"`],
      { timeout: 20000, maxBuffer: 1024 * 1024 },
    );

    expect(run.signal, 'the child was not signal-killed — the arm would be vacuous').toBe('SIGKILL');
    expect(run.killed).toBe(false);
    expect(run.failureReason).toBe('exec_error');
    expect(run.error).toContain('terminated by SIGKILL');
    expect(run.error).not.toContain('could not be executed');
    expect(run.error).not.toContain(ORDINARY_PASSWORD);
  });
});
