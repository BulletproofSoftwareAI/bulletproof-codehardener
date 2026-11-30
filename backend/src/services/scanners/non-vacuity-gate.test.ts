import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  ABSENT_RAWOUTPUT_SCANNERS,
  DEGENERATE_CLEAN,
  DEGENERATE_FRAMES,
  VACUITY_EXEMPT,
  applyNonVacuityGate,
  isDegenerateFrame,
} from './non-vacuity-gate.js';
import type { ScannerResult } from '../../types/index.js';
import type { ToolRun } from './run-tool.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
// These tests exercise the TOOL path, i.e. the tool is installed (the opt-in
// scanner-extended image). The default image, where it is absent, is pinned by
// extended-image.test.ts.
vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

// Arm 6's second assertion needs the pa11y CLASSIFIER, which means a controlled
// `runTool`. The gate itself is a pure function and is unaffected by this mock.
const runToolMock = vi.hoisted(() => vi.fn());
vi.mock('./run-tool.js', () => ({ runTool: runToolMock }));

function toolRun(overrides: Partial<ToolRun> = {}): ToolRun {
  return {
    outcome: 'clean',
    success: true,
    stdout: '',
    stderr: '',
    code: 0,
    killed: false,
    signal: null,
    durationMs: 5,
    ...overrides,
  };
}

function result(overrides: Partial<ScannerResult> = {}): ScannerResult {
  return {
    scanner: 'some-scanner',
    success: true,
    findings: [],
    duration: 10,
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});

// ─── The base acceptance clause ──────────────────────────────────────────────

describe('REQ-SB-078 base acceptance — both gate directions', () => {
  it('FIRES on a vacuous success', () => {
    const gated = applyNonVacuityGate(result({ scanner: 'axe-core', rawOutput: '' }));

    expect(gated.success).toBe(false);
    expect(gated.skipped).toBe(true);
    expect(gated.skipReason).toBe('vacuous_success');
  });

  it('stays SILENT on a declared-silent clean scan', () => {
    // `skipped: true` is the fourth conjunct and it is load-bearing: this is
    // `spectral.ts:97`'s shape (`rawOutput: ''` riding `skipReason:
    // 'no_api_spec'`), a DECLARED skip that is already loud in the existing
    // vocabulary. Firing here would fail every project without an API spec.
    const declared = result({
      scanner: 'spectral',
      rawOutput: '',
      skipped: true,
      skipReason: 'no_api_spec',
    });

    expect(applyNonVacuityGate(declared)).toEqual(declared);
  });

  it('VACUITY_EXEMPT is empty — the emptiness is a ruling, not an unfinished list', () => {
    expect(VACUITY_EXEMPT.size).toBe(0);
  });

  it('never fires on a result that already failed, or that reported findings', () => {
    const failed = result({ success: false, rawOutput: '{}' });
    expect(applyNonVacuityGate(failed)).toEqual(failed);

    const withFindings = result({
      rawOutput: '{}',
      findings: [{ ruleId: 'X' } as ScannerResult['findings'][number]],
    });
    expect(applyNonVacuityGate(withFindings)).toEqual(withFindings);
  });
});

// ─── The degeneracy gate's own six arms (ruling Q35) ─────────────────────────

describe('Q35 arm 1 — fires on every member of the closed set', () => {
  // The set is CLOSED and enumerated. Iterating the constant rather than a
  // hand-written list means an unauthorised extension cannot slip past by simply
  // not being tested.
  const frames = [...DEGENERATE_FRAMES];

  it('the closed set is exactly the five ruled frames', () => {
    expect(frames.sort()).toEqual(['', '""', '[]', '{}', 'null'].sort());
  });

  for (const frame of frames) {
    it(`fires on ${JSON.stringify(frame)} in the Q29 record shape`, () => {
      const gated = applyNonVacuityGate(result({ rawOutput: frame }));

      expect(gated.success).toBe(false);
      expect(gated.skipped).toBe(true);
      expect(gated.skipReason).toBe('vacuous_success');
      // Loud, per mission law: the record must say what happened, not just fail.
      expect(gated.error).toBeTruthy();
      expect(gated.skipHint).toBeTruthy();
    });
  }

  it('fires on whitespace-only, which `.trim()` collapses to the empty member', () => {
    for (const whitespace of ['   ', '\n', '\t\n ', '\r\n']) {
      const gated = applyNonVacuityGate(result({ rawOutput: whitespace }));
      expect(gated.skipReason, `frame ${JSON.stringify(whitespace)}`).toBe('vacuous_success');
    }
  });

  it("`restler`'s measured frame is a NEWLINE, and it routes to the empty member", () => {
    // `|| echo ""` yields `\n`, not `""` — the shell strips the quotes before
    // `echo` ever sees them. Asserted so the enumeration cannot drift back.
    expect(isDegenerateFrame('\n')).toBe(true);
  });
});

describe('Q35 arm 2 — stays silent on a populated envelope', () => {
  // The regression test for "degenerate" creeping outward into "empty-ish". A
  // tool that returns {"results":[]} has told us it ran; a tool that returns {}
  // has told us nothing.
  const envelopes = ['{"results":[]}', '{"Results":null}', '[{"filePath":"x","messages":[]}]'];

  for (const envelope of envelopes) {
    it(`silent on ${envelope} with zero findings`, () => {
      const clean = result({ rawOutput: envelope });
      expect(applyNonVacuityGate(clean)).toEqual(clean);
      expect(isDegenerateFrame(envelope)).toBe(false);
    });
  }

  it('silent on a 63-byte nuclei warning line — neither predicate can fire on nuclei', () => {
    const warning = '[WRN] Loading 1 unsigned templates for scan. Use with caution.\n';
    expect(isDegenerateFrame(warning)).toBe(false);
  });

  it("silent on nuclei's 37-byte stdout fatal — a misrouted diagnostic is still invisible", () => {
    expect(isDegenerateFrame('flag provided but not defined: -json')).toBe(false);
  });
});

describe('Q35 arm 3 — silent for each MEASURED-clean scanner, asserted against its justification', () => {
  it('gitleaks with rawOutput `[]` passes clean', () => {
    const clean = result({ scanner: 'gitleaks', rawOutput: '[]' });
    expect(applyNonVacuityGate(clean)).toEqual(clean);
  });

  it('ruff with rawOutput `[]` passes clean', () => {
    const clean = result({ scanner: 'ruff', rawOutput: '[]' });
    expect(applyNonVacuityGate(clean)).toEqual(clean);
  });

  it('pa11y with rawOutput `[]` passes clean', () => {
    // Measured in `codehardener-scanner-1`, 2026-08-23, with the exact
    // `chromeLaunchConfig()` REQ-SB-076 writes: a clean page exits 0 with
    // stdout `[]` (2 B); a page with an H37 violation exits 2 with 290 B of
    // real findings. Without this, every clean accessibility scan would be
    // reported `vacuous_success`.
    const clean = result({ scanner: 'pa11y', rawOutput: '[]' });
    expect(applyNonVacuityGate(clean)).toEqual(clean);
  });

  it('DEGENERATE_CLEAN contains EXACTLY gitleaks, pa11y and ruff', () => {
    // A fourth entry added without a cited in-container measurement fails the
    // suite rather than sliding in. Each of the three carries its transcript
    // in the constant's comments; `pa11y` was added 2026-08-23 only because
    // the REQ-SB-076 conversion made it produce a clean frame at all — before
    // it, pa11y emitted nothing on any path.
    expect([...DEGENERATE_CLEAN.keys()].sort()).toEqual(['gitleaks', 'pa11y', 'ruff']);
    // FRAME-scoped: each exempts only the frame actually measured. `pa11y`'s
    // crash frame `{}` is NOT exempt and must still fire (arm 6 proves it).
    for (const frames of DEGENERATE_CLEAN.values()) {
      expect([...frames]).toEqual(['[]']);
    }
  });

  it('DEGENERATE_CLEAN and VACUITY_EXEMPT share no member', () => {
    // One records a MEASUREMENT (this frame is this tool's correct clean
    // output); the other records a RULING (we chose not to exempt a dead
    // scanner). Merging them would let a ruling pass for a measurement, which is
    // the one substitution the separation exists to prevent — so a merge must
    // fail this suite instead of passing it.
    const shared = [...DEGENERATE_CLEAN.keys()].filter((s) => VACUITY_EXEMPT.has(s));
    expect(shared).toEqual([]);
  });
});

describe('Q35 arm 4 — absent rawOutput does not fire; it is the D2 case', () => {
  it('`undefined` is not degenerate', () => {
    expect(isDegenerateFrame(undefined)).toBe(false);
  });

  it('the D2 list is exactly the five scanners that never populate rawOutput', () => {
    expect([...ABSENT_RAWOUTPUT_SCANNERS].sort())
      .toEqual(['falco', 'flyway', 'gatling', 'toxiproxy', 'wiremock']);
  });

  for (const scanner of ['falco', 'flyway', 'gatling', 'toxiproxy', 'wiremock']) {
    it(`${scanner} passes with no rawOutput at all`, () => {
      // Conflating absence with degeneracy would make "structurally emits
      // nothing" indistinguishable from "emitted nothing this run".
      const silent = result({ scanner });
      expect(silent.rawOutput).toBeUndefined();
      expect(applyNonVacuityGate(silent)).toEqual(silent);
    });
  }
});

describe('Q35 arm 5 — spectral still fires', () => {
  it("the dead-scanner path (`''`, exit 2, not skipped) is caught", () => {
    // Measured: `spectral lint --format json` over a clean OpenAPI 3.0 document
    // exits 2 with ZERO bytes stdout and 151 bytes stderr ("No ruleset has been
    // found"), all destroyed by `spectral.ts:110`'s `2>/dev/null || true`.
    // Ruling Q34 makes this the gate's one demonstrable true detection —
    // exempting spectral would have suppressed the only thing the new control
    // actually caught.
    const dead = result({ scanner: 'spectral', rawOutput: '' });
    const gated = applyNonVacuityGate(dead);

    expect(gated.success).toBe(false);
    expect(gated.skipReason).toBe('vacuous_success');
    expect(VACUITY_EXEMPT.has('spectral')).toBe(false);
    expect(DEGENERATE_CLEAN.has('spectral')).toBe(false);
  });
});

describe('Q35 arm 6 — the pa11y-ci crash path', () => {
  it('the frame WOULD fire the gate if it ever reached it', () => {
    const crashFrame = result({ scanner: 'pa11y', rawOutput: '{}' });
    const gated = applyNonVacuityGate(crashFrame);

    expect(gated.success).toBe(false);
    expect(gated.skipReason).toBe('vacuous_success');
  });

  it("REQ-SB-076's classifier catches it FIRST, so the frame never gets there", async () => {
    // The two fixes are INDEPENDENT: the classifier is the primary control and
    // acts at the scanner; the gate is the backstop and acts at the pipeline. A
    // backstop that happens to catch a defect is not a reason to leave the
    // defect in place — the gate cannot tell a fabricated `{}` from a legitimate
    // one, which is precisely why the scanner must stop producing it.
    vi.doMock('fs', async () => {
      const actual = await vi.importActual<typeof import('fs')>('fs');
      return { ...actual, existsSync: vi.fn(() => true) };
    });
    vi.doMock('fs/promises', async () => {
      const actual = await vi.importActual<typeof import('fs/promises')>('fs/promises');
      return {
        ...actual,
        readFile: vi.fn(async (p: string) =>
          String(p).includes('.pa11yci') ? '{"urls":["http://x/"]}' : actual.readFile(p, 'utf-8')),
        writeFile: vi.fn(async () => undefined),
        rm: vi.fn(async () => undefined),
      };
    });
    vi.resetModules();

    // pa11y-ci exits inside its declared codes but prints NOTHING — the crash
    // shape that leaves no report behind.
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr: 'pa11y-ci: Error: connect ECONNREFUSED 127.0.0.1:80',
    }));

    const { runPa11y } = await import('./pa11y.js');
    const scan = await runPa11y({ scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as never);

    expect(scan.success).toBe(false);
    // Names the missing path, so the operator is told WHAT is absent.
    expect(scan.error).toMatch(/pa11y-results-.*\.json/);
    // The literal-frame assertion, not a byte-count one: 2 bytes passes any
    // byte-count gate, which is exactly how this crash used to stay invisible.
    expect(scan.rawOutput).not.toBe('{}');
    expect(scan.rawOutput).toContain('ECONNREFUSED');
    // Because the classifier already failed it, the gate is a no-op here.
    expect(applyNonVacuityGate(scan)).toEqual(scan);

    vi.doUnmock('fs');
    vi.doUnmock('fs/promises');
    vi.resetModules();
  });
});

// ─── The scoped literal-rawOutput clause ─────────────────────────────────────

describe('REQ-SB-078 — no code path assigns a literal to rawOutput (scoped)', () => {
  /**
   * SCOPED, deliberately. Read against the whole tree this criterion is
   * UNSATISFIABLE after this increment: `c8.ts:185`
   * (`JSON.stringify(coverageSummary.total || {})`, which constructs a literal
   * `'{}'` in our own code) and `spectral.ts:97` (`rawOutput: ''`) both survive
   * it untouched and are INC-5 work. `c8:185` FIRES the gate and is reported,
   * not exempted — a builder must not add it to `DEGENERATE_CLEAN` to quiet it.
   * `spectral:97` cannot fire at all, because it rides a declared `skipped:
   * true`, so it is a literal assignment with no detection whatever.
   *
   * The scope is therefore what this increment writes or converts: the four
   * converted scanners, `runTool()`, and the gate.
   */
  const SCANNER_DIR = path.join(process.cwd(), 'src/services/scanners');
  const IN_SCOPE = ['zap.ts', 'nuclei.ts', 'pa11y.ts', 'axe-core.ts', 'run-tool.ts', 'non-vacuity-gate.ts'];

  /** `rawOutput: '...'` / `rawOutput = "..."` / `rawOutput: \`...\`` — a literal, not an expression. */
  const LITERAL_ASSIGNMENT = /rawOutput\s*[:=]\s*(['"`])/g;

  it('reads the in-scope sources (guards against a vacuous pass)', () => {
    for (const name of IN_SCOPE) {
      const source = readFileSync(path.join(SCANNER_DIR, name), 'utf-8');
      expect(source.length, name).toBeGreaterThan(500);
    }
  });

  it('none of the six in-scope files assigns a string literal to rawOutput', () => {
    const offenders: string[] = [];

    for (const name of IN_SCOPE) {
      const source = readFileSync(path.join(SCANNER_DIR, name), 'utf-8');
      // Comments quote the OLD fabrications on purpose (that is the record of
      // what was removed), so only code is scanned.
      const code = source
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|[^:])\/\/.*$/gm, '$1');

      for (const match of code.match(LITERAL_ASSIGNMENT) ?? []) {
        const line = code.slice(0, code.indexOf(match)).split('\n').length;
        offenders.push(`${name}:${line} ${match.trim()}`);
      }
    }

    // A fabricated `[]` or `{}` is structurally identical to `|| echo "[]"` —
    // the exact defect this increment removes. Re-introducing one inside the fix
    // would defeat the gate the fix installs.
    expect(offenders, `literal rawOutput assignments: ${offenders.join(', ')}`).toEqual([]);
  });
});
