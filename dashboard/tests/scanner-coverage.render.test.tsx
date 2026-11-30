/**
 * REQ-SB-065 / INT-005 — THE SCANNER COVERAGE RENDER GATE.
 *
 * ── The half the parity gate cannot reach ────────────────────────────────────
 * `backend/src/services/assurance/skip-reason-dashboard-parity.test.ts` reads
 * `page.tsx` AS TEXT. It proves the DECLARATIONS agree: every union member has a
 * label exactly once, and each label's `kind` matches the scorer's own
 * GAP_REASONS / NOT_APPLICABLE_REASONS tables — including, explicitly, that
 * `llm_no_files_read` and `llm_all_paths_fabricated` are both `'gap'`.
 *
 * It cannot prove any of the following, because they are runtime facts about a
 * React tree and not properties of the source text:
 *   - that `getScannerOutcome` actually consults `labelFor` at all;
 *   - that `OutcomeBadge` prints the gap wording rather than "Not Applicable";
 *   - that a hint reaches the DOM instead of rendering blank;
 *   - that `labelFor`'s fail-closed door is live on the render path;
 *   - that `ScoreGauge` states the coverage caveat beside the number.
 * A correct table wired to the wrong branch passes the parity gate and ships the
 * exact defect REQ-SB-065 forbids. This file is that missing arm.
 *
 * ── WHAT THIS PROVES, AND WHAT IT DOES NOT ──────────────────────────────────
 * STATED PLAINLY so this row is not read as fully closed. jsdom is not a
 * browser. There is NO CSS, NO LAYOUT, NO HYDRATION and NO REAL NETWORK here.
 * This suite proves WHAT TEXT AND STRUCTURE THE COMPONENT PRODUCES FROM A SERVED
 * PAYLOAD, and NOTHING about visual presentation. A gap rendered in the
 * not-applicable colour, a caveat pushed off-screen, or a badge invisible behind
 * an overlay would all pass here. Closing that needs a real browser; the
 * deviation from INT-005's literal "Playwright against the running dashboard" is
 * recorded in `vitest.config.ts` with the evidence that motivated it.
 *
 * ── How the page is driven ──────────────────────────────────────────────────
 * `page.tsx` is NOT modified for testability, deliberately: the backend parity
 * gate parses that file as text, so adding exports to it risks a green suite and
 * a broken gate. It does not need modifying — `ScanDetailPage` has no
 * react-query and no server-component boundary, it just calls `scansApi` inside
 * a `useEffect` (page.tsx:243-289). Mocking that module and `useParams` renders
 * the real tree: real `ScannerCoverageBar`, real `OutcomeBadge`, real
 * `getScannerOutcome`, real `labelFor`, real `SKIP_REASON_LABELS`, real
 * `ScoreGauge`.
 *
 * No browser, no server, no database, no network.
 */
import '@testing-library/jest-dom/vitest';

import { render, screen, fireEvent, within } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';

/**
 * Everything the `vi.mock` factories close over must live in here: `vi.mock` is
 * hoisted above the module body, so a plain `const` above would still be in its
 * temporal dead zone when the factory runs. That is not cosmetic — it fails
 * loudly with "Cannot access before initialization", which is how this was found.
 */
const fixture = vi.hoisted(() => {
  const SCAN_ID = 'scan-req-sb-065-fixture';

  /**
   * The served `skipHint` for the first INC-N row. The renderer prefers the
   * analyzer's OWN hint over the group summary (`result.skipHint || meta.hint`,
   * page.tsx:1820), so this string exercises the served branch while the second
   * INC-N row below carries NO hint and exercises the static-table fallback.
   * Both branches must reach the DOM non-empty; that is the anti-`_(no hint)_`
   * assertion.
   */
  const SERVED_HINT_VULN_SCAN =
    'llm-vuln-scan completed with an EMPTY read log: 0 files opened, 0 distinct paths. '
    + 'Its findings were discarded as unsourced rather than reported.';

  /**
   * A wire value that is NOT a member of the union.
   *
   * `scanners_executed` is JSONB written by whatever pipeline version produced
   * the row, and the backend and dashboard ship as independently-built images,
   * so this is a real state and not a contrived one. The field is typed as the
   * closed union — which is exactly why the compiler can never test this path.
   */
  const UNKNOWN_WIRE_REASON = 'llm_reason_from_a_newer_backend';

  /**
   * Five analyzers, chosen so every branch of the classification is exercised
   * AND so a suite that mislabelled everything one way could not pass:
   *   1. llm-vuln-scan  gap, INC-N, WITH a served skipHint
   *   2. llm-triage     gap, INC-N, WITHOUT one (static fallback)
   *   3. opengrep       gap, unknown wire reason (fail-closed control)
   *   4. bandit         NOT APPLICABLE (the control that makes this a gate)
   *   5. gitleaks       ran, measured coverage
   */
  const scan = {
    id: SCAN_ID,
    projectId: 'proj-fixture',
    projectName: 'fixture-project',
    status: 'completed',
    scanType: 'deep',
    score: 600,
    // The NOT-ASSESSED verdict. A score of 600 would otherwise derive to
    // "Medium Risk" — a graded verdict for a scan nothing looked at.
    qualityLevel: 'unknown',
    findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    toolsExecuted: 5,
    duration: 42_000,
    branch: 'main',
    startedAt: '2026-08-17T12:00:00.000Z',
    createdAt: '2026-08-17T12:00:00.000Z',
    coverage: {
      evaluated: true,
      totalScanners: 5,
      executedCount: 1,
      notApplicableCount: 1,
      gapCount: 3,
      gaps: [],
      ceiling: 600,
      ceilingApplied: true,
      scoreBeforeCeiling: 1000,
      explanation: '3 analyzers did not run.',
    },
    scannerResults: [
      {
        scanner: 'llm-vuln-scan',
        status: 'skipped',
        findingsCount: 0,
        duration: 1_000,
        skipReason: 'llm_no_files_read',
        skipHint: SERVED_HINT_VULN_SCAN,
      },
      {
        scanner: 'llm-triage',
        status: 'skipped',
        findingsCount: 0,
        duration: 1_000,
        skipReason: 'llm_all_paths_fabricated',
        // No skipHint: the static table hint must render instead.
      },
      {
        scanner: 'opengrep',
        status: 'skipped',
        findingsCount: 0,
        duration: 500,
        skipReason: UNKNOWN_WIRE_REASON,
      },
      {
        scanner: 'bandit',
        status: 'skipped',
        findingsCount: 0,
        duration: 500,
        skipReason: 'no_python_project',
      },
      {
        scanner: 'gitleaks',
        status: 'success',
        findingsCount: 0,
        duration: 2_000,
        coverageState: 'measured',
        filesScanned: 128,
      },
    ],
  };

  return { SCAN_ID, scan, SERVED_HINT_VULN_SCAN, UNKNOWN_WIRE_REASON };
});

const { SERVED_HINT_VULN_SCAN, UNKNOWN_WIRE_REASON } = fixture;

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: fixture.SCAN_ID }),
}));

// jspdf is irrelevant to what is asserted here and is the page's heaviest
// import. The PDF's own gap/N-A split is already pinned by the backend parity
// gate's REQ-SB-065 arms.
vi.mock('@/lib/generate-scan-pdf', () => ({
  generateComprehensivePDF: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  scansApi: {
    get: vi.fn(async () => fixture.scan),
    getFindings: vi.fn(async () => ({ data: [], total: 0, page: 1, limit: 500, totalPages: 0 })),
    getAttestation: vi.fn(async () => {
      throw new Error('no attestation for this fixture');
    }),
  },
}));

// Imported AFTER the mocks so the page picks them up.
const { default: ScanDetailPage } = await import('@/app/scans/[id]/page');

/** Render the page and wait for the mocked fetch to resolve. */
async function renderScanPage(): Promise<void> {
  render(<ScanDetailPage />);
  // The heading only exists once `isLoading` clears, so this awaits the fetch
  // without a fixed timeout.
  await screen.findByText(/Scan #/);
}

/** Switch to the Scanner Results tab, where the per-analyzer cards live. */
async function openScannersTab(): Promise<void> {
  await renderScanPage();
  fireEvent.click(screen.getByRole('button', { name: /Scanner Results/ }));
}

/**
 * Expand one analyzer card and return its skip panel's two paragraphs.
 *
 * MUST be awaited. `toggleScanner` fetches that analyzer's findings and the skip
 * panel is gated behind `!isLoading` (page.tsx:1797), so the panel does not
 * exist synchronously after the click — a `getByText` here finds nothing, which
 * is how the first draft of this helper failed all seven of its arms.
 */
async function expandScanner(name: string): Promise<{ headline: string; hint: string }> {
  const cards = screen.getAllByRole('button', { name: /^View/ });
  const card = cards.find(
    (b) => b.closest('div.rounded-lg')?.textContent?.includes(name),
  );
  expect(card, `no analyzer card found for ${name}`).toBeDefined();
  fireEvent.click(card as HTMLElement);

  // The skip panel renders the reason's headline and, directly beneath it, the
  // served hint or the static fallback (page.tsx:1813-1822). Only one card is
  // ever expanded, so the headline shape alone identifies it.
  const headlineNode = await screen.findByText(
    (_content, element) =>
      element?.tagName === 'P'
      && /^(Not scanned|Not applicable) — /.test(element.textContent ?? ''),
  );
  const container = headlineNode.parentElement as HTMLElement;
  const paragraphs = within(container).getAllByText(/\S/, { selector: 'p' });
  expect(paragraphs.length, 'skip panel should render a headline AND a hint').toBe(2);

  return {
    headline: paragraphs[0].textContent ?? '',
    hint: paragraphs[1].textContent ?? '',
  };
}

// ─── (1) The defect REQ-SB-065 names, on the badge an operator reads ─────────

describe('REQ-SB-065 — a coverage gap is never badged "Not Applicable"', () => {
  it('both INC-N refusal verdicts badge as NOT SCANNED, naming the reason', async () => {
    await openScannersTab();

    // The exact operator-facing strings, not a class name or a test id.
    expect(
      screen.getByText('Not Scanned — Refused: Review Read No Files'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Not Scanned — Refused: Findings Cited Files That Do Not Exist'),
    ).toBeInTheDocument();

    // And the inverse, stated directly: neither may wear the N/A wording.
    expect(
      screen.queryByText(/Not Applicable — Refused/),
    ).not.toBeInTheDocument();
  });

  it('exactly ONE analyzer is badged Not Applicable — the one that is', async () => {
    await openScannersTab();

    // A count, not an existence check. If a gap ever acquires the N/A badge this
    // goes to 2 and fails, which an existence check would not.
    const notApplicableBadges = screen.getAllByText(/^Not Applicable — /);
    expect(notApplicableBadges).toHaveLength(1);
    expect(notApplicableBadges[0]).toHaveTextContent('Not Applicable — No Python Project');
  });

  it('the forbidden legacy strings appear nowhere on the surface', async () => {
    await openScannersTab();

    // REQ-SB-065 names these two literally. Asserted against the whole rendered
    // document so they cannot reappear anywhere on this page.
    const rendered = document.body.textContent ?? '';
    expect(rendered).not.toContain('Not Applicable - Skipped');
    expect(rendered).not.toContain('no applicable targets found');
  });
});

// ─── (2) The anti-`_(no hint)_` arm — a hint must actually reach the DOM ─────

describe('REQ-SB-065 — every skip renders a real, non-empty hint', () => {
  it('the SERVED skipHint wins for the analyzer that has one', async () => {
    await openScannersTab();
    const { headline, hint } = await expandScanner('llm-vuln-scan');

    expect(headline).toBe('Not scanned — Refused: Review Read No Files');
    // Verbatim: the renderer must prefer the analyzer's own served hint over the
    // group summary, because the served one carries the per-scan specifics.
    expect(hint).toBe(SERVED_HINT_VULN_SCAN);
  });

  it('the STATIC table hint fills in for the analyzer that served none', async () => {
    await openScannersTab();
    const { headline, hint } = await expandScanner('llm-triage');

    expect(headline).toBe('Not scanned — Refused: Findings Cited Files That Do Not Exist');
    expect(hint).toContain('anchored at a file this project does not contain');
    // The point of the arm: a hint that rendered blank, whitespace, or a
    // placeholder would satisfy "an element exists" but not this.
    expect(hint.trim().length).toBeGreaterThan(60);
  });

  it('no placeholder hint text leaks onto this surface', async () => {
    await openScannersTab();
    await expandScanner('llm-vuln-scan');

    // The markdown report surface renders `_(no hint)_` when a hint table has no
    // entry. Nothing of that shape may appear here.
    const rendered = document.body.textContent ?? '';
    expect(rendered).not.toContain('(no hint)');
    expect(rendered).not.toContain('_(no hint)_');
  });

  it('a gap states that coverage is missing and the score is capped', async () => {
    await openScannersTab();
    await expandScanner('llm-vuln-scan');

    expect(
      screen.getByText(/This analyzer did not run, so its coverage is missing from this scan/),
    ).toBeInTheDocument();
  });
});

// ─── (3) THE CONTROL. Without this the suite passes if everything is a gap ───

describe('REQ-SB-065 — a genuine inapplicability is NOT alarmed as a gap', () => {
  it('the not-applicable analyzer badges and captions as not applicable', async () => {
    await openScannersTab();
    const { headline, hint } = await expandScanner('bandit');

    expect(headline).toBe('Not applicable — No Python Project');
    expect(hint).toContain('this project is not Python');
  });

  it('it does NOT carry the coverage-missing caveat', async () => {
    await openScannersTab();
    await expandScanner('bandit');

    // The inverse defect, and not merely cosmetic: manufacturing alarm about
    // coverage that was never missing trains operators to ignore the signal.
    expect(
      screen.queryByText(/its coverage is missing from this scan/),
    ).not.toBeInTheDocument();
  });

  it('the summary bar counts gaps and inapplicabilities SEPARATELY', async () => {
    await openScannersTab();

    // 3 gaps (two INC-N refusals + the unknown wire reason), 1 inapplicable.
    // One conflated "N skipped" number was the U10 defect.
    expect(screen.getByText(/3 not scanned/)).toBeInTheDocument();
    expect(screen.getByText(/1 not applicable/)).toBeInTheDocument();
  });
});

// ─── (4) The Coverage Bar's grouped view ────────────────────────────────────

describe('INT-005 — the Scanner Coverage bar groups by reason and kind', () => {
  it('gap groups are chipped "Coverage gap", the inapplicable one is not', async () => {
    await renderScanPage();

    // The grouped list is behind the "N skipped" toggle.
    fireEvent.click(screen.getByRole('button', { name: /4 skipped/ }));

    expect(screen.getAllByText('Coverage gap')).toHaveLength(3);
    expect(screen.getAllByText('Not applicable')).toHaveLength(1);

    expect(screen.getByText('Refused: Review Read No Files')).toBeInTheDocument();
    expect(
      screen.getByText('Refused: Findings Cited Files That Do Not Exist'),
    ).toBeInTheDocument();
  });

  it('the ran/total headline counts only analyzers that ran', async () => {
    await renderScanPage();
    expect(screen.getByText('1/5 scanners ran (20%)')).toBeInTheDocument();
  });
});

// ─── (6) The `filesScanned` half of INT-005's acceptance criterion ───────────

describe('INT-005 / REQ-SB-067 — per-analyzer coverage is rendered as served', () => {
  it('a measured analyzer shows its file count; the rest say NOT MEASURED', async () => {
    await openScannersTab();

    expect(screen.getByText('128 files scanned')).toBeInTheDocument();
    // Absent coverageState is NOT zero and must never render as "0 files
    // scanned" — the four skipped analyzers all take this branch.
    expect(screen.getAllByText('coverage not measured')).toHaveLength(4);
    expect(screen.queryByText('0 files scanned')).not.toBeInTheDocument();
  });
});

// ─── (7) The score gauge's coverage state ───────────────────────────────────

describe('INT-005 / REQ-SB-026 — the gauge states the coverage caveat', () => {
  it('names how many analyzers did not run and that the score was capped', async () => {
    await renderScanPage();

    expect(
      screen.getByText('3 of 5 analyzers did not run — score capped at 600.'),
    ).toBeInTheDocument();
  });

  it('a not-assessed scan is not given a graded verdict', async () => {
    await renderScanPage();

    // `qualityLevel: 'unknown'` beside a score of 600, which would otherwise
    // derive to "Medium Risk" — a graded verdict for a scan nothing assessed.
    expect(screen.getByText('Not Assessed')).toBeInTheDocument();
    expect(screen.queryByText('Medium Risk')).not.toBeInTheDocument();
  });
});

// ─── (8) THE FAIL-CLOSED DOOR, live on the render path ──────────────────────

describe('REQ-SB-065 — an unrecognised wire reason fails CLOSED to a gap', () => {
  it('an unknown skipReason renders as a gap, never as an inapplicability', async () => {
    await openScannersTab();

    // The Record type guarantees every UNION member has a label. It cannot
    // guarantee the WIRE value is a union member — `scanners_executed` is JSONB
    // from whatever pipeline version wrote the row. `labelFor` fails closed for
    // exactly this, mirroring the scorer's own rule, and no compile-time check
    // can reach the branch.
    expect(
      screen.getByText('Not Scanned — Skipped — Reason Not Reported'),
    ).toBeInTheDocument();

    const { headline, hint } = await expandScanner('opengrep');
    expect(headline).toBe('Not scanned — Skipped — Reason Not Reported');
    expect(hint).toContain('no recognised reason for skipping');
  });

  it('negative control — the fixture really does carry an off-union value', async () => {
    // Without this, a typo that accidentally made the reason a VALID union
    // member would leave the arm above passing on a path it never tested.
    const reasons = fixture.scan.scannerResults.map((r) => r.skipReason);
    expect(reasons).toContain(UNKNOWN_WIRE_REASON);
    expect(UNKNOWN_WIRE_REASON).not.toBe('unreported');
  });
});
