/**
 * "Nothing hidden" (2026-11-15) on the scan detail page.
 *
 * Measured by reading dashboard/src at c23d735: `evidence.leftOut` had no type
 * and no render anywhere, and a finding's `dismissedReason` was declared on the
 * `Finding` type and rendered nowhere (the scanner card, the findings list and
 * the finding page showed only the status label). GET /scans/:id/findings did
 * not even serve it (backend scans.controller.ts transformFinding).
 *
 * The fixture's strings carry markup on purpose: React renders text, so the
 * tags must arrive in the DOM as characters and never as elements.
 */
import '@testing-library/jest-dom/vitest';

import { render, screen, fireEvent, within } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';

const fixture = vi.hoisted(() => {
  const SCAN_ID = 'scan-left-out-fixture';
  const INJECTED = '<img src=x onerror="alert(1)"> node_modules';
  const scan = {
    id: SCAN_ID,
    projectId: 'proj-fixture',
    projectName: 'fixture-project',
    status: 'completed',
    scanType: 'standard',
    score: 900,
    qualityLevel: 'good',
    findingsCount: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
    toolsExecuted: 2,
    duration: 4_000,
    branch: 'main',
    startedAt: '2026-11-15T12:00:00.000Z',
    createdAt: '2026-11-15T12:00:00.000Z',
    coverage: {
      evaluated: true, totalScanners: 2, executedCount: 2, notApplicableCount: 0, gapCount: 0, gaps: [],
      ceiling: null, ceilingApplied: false, scoreBeforeCeiling: 900, explanation: 'Full coverage.',
    },
    fileInventory: { totalFiles: 40, breakdown: ['JavaScript/TypeScript: 40 files'], extensions: ['.ts: 40'] },
    pipelineLeftOut: [
      {
        scanner: '_file_inventory', rule: 'file-inventory.skip-dir-node-modules', what: `Every file under ${INJECTED}.`,
        why: 'Installed dependencies.', source: 'file-walk.ts DEFAULT_EXCLUDED_DIRS', count: 1200, unit: 'files',
        examples: ['node_modules', 'web/node_modules'],
      },
      {
        scanner: '_finding_intake', rule: 'finding-intake.in-scan-duplicate', what: 'Duplicate findings.',
        why: 'Counted once.', source: 'the pipeline', count: 0, unit: 'findings',
      },
    ],
    scannerResults: [
      {
        scanner: 'gosec', status: 'success', findingsCount: 0, duration: 1_000, coverageState: 'measured', filesScanned: 12,
        evidence: {
          scanScope: 'Go source',
          leftOut: [{
            rule: 'gosec.exclude-dir-vendor', what: 'Files under vendor/.', why: 'Third-party code.',
            source: '--exclude-dir=vendor', count: null, unit: 'files',
          }],
        },
      },
      {
        scanner: 'trivy', status: 'success', findingsCount: 1, duration: 3_000, coverageState: 'measured', filesScanned: 40,
        evidence: { configuration: 'fs', leftOut: [] },
      },
      // A partial run, as GET /scans/:id serves it (review claim 8): skipped as
      // analysis_incomplete, its findings kept, its left-out entries served.
      {
        scanner: 'kube-linter', status: 'skipped', skipReason: 'analysis_incomplete', skipHint: '2 manifests could not be parsed',
        findingsCount: 0, duration: 1_000, coverageState: 'not_measured',
        evidence: {
          leftOut: [{
            rule: 'kube-linter.default-checks', what: 'Checks outside the default set.', why: 'Opt-in checks.',
            source: 'kube-linter defaults', count: 14, countKind: 'lower-bound', unit: 'checks',
          }],
        },
      },
    ],
  };
  const trivyFinding = {
    id: 'f-1', title: 'Fake secret in test', severity: 'medium', scanner: 'trivy', filePath: 'src/a.test.ts', lineNumber: 3,
    status: 'ignored',
    dismissedReason: `[Auto] Default exclusion trivy.secret-allow-tests: ${INJECTED} (trivy built-in allow rule "tests")`,
  };
  return { SCAN_ID, scan, trivyFinding, INJECTED };
});

vi.mock('next/navigation', () => ({ useParams: () => ({ id: fixture.SCAN_ID }) }));
vi.mock('@/lib/generate-scan-pdf', () => ({ generateComprehensivePDF: vi.fn() }));
vi.mock('@/lib/api', () => ({
  scansApi: {
    get: vi.fn(async () => fixture.scan),
    getFindings: vi.fn(async (_id: string, params?: { scanner?: string }) => {
      const data = !params?.scanner || params.scanner === 'trivy' ? [fixture.trivyFinding] : [];
      return { data, total: data.length, page: 1, limit: 500, totalPages: 1 };
    }),
    getAttestation: vi.fn(async () => { throw new Error('none'); }),
  },
}));

vi.mock('@/hooks/useApi', () => ({
  useFindings: () => ({ data: { data: [fixture.trivyFinding], pagination: { totalPages: 1 } }, isLoading: false, error: null, refetch: vi.fn() }),
  useProjects: () => ({ data: { data: [] } }),
  useFinding: () => ({ data: fixture.trivyFinding, isLoading: false, error: null, refetch: vi.fn() }),
}));

const { default: ScanDetailPage } = await import('@/app/scans/[id]/page');
const { default: FindingsPage } = await import('@/app/findings/page');
const { default: FindingPage } = await import('@/app/findings/[id]/page');
const { DismissedReason, LeftOutList } = await import('@/components/LeftOutByDefault');

async function openScanner(name: string) {
  render(<ScanDetailPage />);
  await screen.findByText(/Scan #/);
  fireEvent.click(screen.getByRole('button', { name: /Scanner Results/ }));
  const card = screen.getAllByRole('button', { name: /^View/ })
    .find((b) => b.closest('div.rounded-lg')?.textContent?.includes(name));
  expect(card, `no card for ${name}`).toBeDefined();
  fireEvent.click(card as HTMLElement);
}

describe('scanner card: left out by default', () => {
  it('a clean run lists its leftOut entries: rule, what, count ("not counted"), why, source', async () => {
    await openScanner('gosec');
    const block = await screen.findByTestId('left-out-by-default');
    expect(within(block).getByText('Left out by default (1)')).toBeInTheDocument();
    expect(within(block).getByText('gosec.exclude-dir-vendor')).toBeInTheDocument();
    expect(within(block).getByText('Files under vendor/.')).toBeInTheDocument();
    expect(within(block).getByText('not counted')).toBeInTheDocument();
    expect(block).toHaveTextContent('Why: Third-party code.');
    expect(block).toHaveTextContent('Rule lives in: --exclude-dir=vendor');
  });

  it('a partial run (skipped as analysis_incomplete) lists its entries too, with what each count claims', async () => {
    await openScanner('kube-linter');
    const block = await screen.findByTestId('left-out-by-default');
    expect(within(block).getByText('kube-linter.default-checks')).toBeInTheDocument();
    expect(within(block).getByText('at least 14 checks')).toBeInTheDocument();
  });

  it('a run whose leftOut is empty shows no block', async () => {
    await openScanner('trivy');
    await screen.findByText(/Tests Run/);
    expect(screen.queryByTestId('left-out-by-default')).toBeNull();
  });
});

describe('Codebase Coverage tab: what the pipeline left out', () => {
  it('lists the inventory and intake entries with their stage', async () => {
    render(<ScanDetailPage />);
    await screen.findByText(/Scan #/);
    fireEvent.click(screen.getByRole('button', { name: /^Codebase Coverage/ }));
    const block = await screen.findByTestId('left-out-by-default');
    expect(within(block).getByText('Left out of this scan by the pipeline (2)')).toBeInTheDocument();
    expect(within(block).getByText('_file_inventory · file-inventory.skip-dir-node-modules')).toBeInTheDocument();
    expect(within(block).getByText('1,200 files')).toBeInTheDocument();
    expect(within(block).getByText('0 findings')).toBeInTheDocument();
    expect(block).toHaveTextContent('e.g. node_modules, web/node_modules');
    expect(block).toHaveTextContent(fixture.INJECTED);
    expect(block.querySelector('img')).toBeNull();
  });
});

describe('a dismissed finding shows why it is not open', () => {
  it('on the findings list, beside its status label, as text', () => {
    render(<FindingsPage />);
    const reason = screen.getByTestId('dismissed-reason');
    expect(reason).toHaveTextContent(`Set aside automatically: ${fixture.trivyFinding.dismissedReason}`);
    expect(document.querySelector('img')).toBeNull();
  });
  it('on the finding page, under its title', () => {
    render(<FindingPage />);
    expect(screen.getByTestId('dismissed-reason')).toHaveTextContent(fixture.trivyFinding.dismissedReason);
    expect(document.querySelector('img')).toBeNull();
  });
});

describe('DismissedReason', () => {
  it('nothing for an open finding; the absence said for a dismissed one without a reason', () => {
    const { container, rerender } = render(<DismissedReason status="open" reason="x" />);
    expect(container).toBeEmptyDOMElement();
    rerender(<DismissedReason status="false_positive" reason={null} />);
    expect(screen.getByTestId('dismissed-reason')).toHaveTextContent('Reason: No reason was recorded.');
    rerender(<DismissedReason status="ignored" reason="Accepted risk" />);
    expect(screen.getByTestId('dismissed-reason')).toHaveTextContent('Reason: Accepted risk');
  });
  it('LeftOutList renders nothing without entries', () => {
    const { container } = render(<LeftOutList entries={[]} />);
    expect(container).toBeEmptyDOMElement();
  });
});
