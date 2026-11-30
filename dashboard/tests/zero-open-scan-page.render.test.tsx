/**
 * "Zero open" on the scan page (operator ruling 2026-11-29, "Exclude info from
 * done"): an analyzer with only info findings passes, and a file with only info
 * findings is Clear. Mounts the real ScanDetailPage with the API mocked, as
 * scanner-coverage.render.test.tsx does; once info-only, once with one low
 * finding (the negative control).
 */
import '@testing-library/jest-dom/vitest';

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';

const state = vi.hoisted(() => {
  const SCAN_ID = 'scan-zero-open-fixture';
  /** `actionable` of vale's 3 open findings are low and above. */
  const scanWith = (actionable: number) => ({
    id: SCAN_ID,
    projectId: 'proj-fixture',
    projectName: 'fixture-project',
    status: 'completed',
    scanType: 'standard',
    score: 990,
    qualityLevel: 'excellent',
    findingsCount: { critical: 0, high: 0, medium: 0, low: actionable, info: 3 - actionable },
    toolsExecuted: 1,
    duration: 4_000,
    branch: 'main',
    startedAt: '2026-11-29T12:00:00.000Z',
    createdAt: '2026-11-29T12:00:00.000Z',
    coverage: {
      evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0, gapCount: 0, gaps: [],
      ceiling: null, ceilingApplied: false, scoreBeforeCeiling: 990, explanation: 'Full coverage.',
    },
    scannerResults: [
      { scanner: 'vale', status: 'success', findingsCount: 3, openActionable: actionable, duration: 1_000,
        coverageState: 'measured', filesScanned: 12 },
    ],
    filesScanned: [
      { path: 'README.md', findingsCount: 3, totalFindings: 3, openFindings: 3, openActionable: actionable,
        resolvedFindings: 0, scanners: ['vale'] },
    ],
  });
  return { SCAN_ID, scanWith, current: null as unknown };
});

vi.mock('next/navigation', () => ({ useParams: () => ({ id: state.SCAN_ID }) }));
vi.mock('@/lib/generate-scan-pdf', () => ({ generateComprehensivePDF: vi.fn() }));
vi.mock('@/lib/api', () => ({
  scansApi: {
    get: vi.fn(async () => state.current),
    getFindings: vi.fn(async () => ({ data: [], total: 0, page: 1, limit: 500, totalPages: 0 })),
    getAttestation: vi.fn(async () => { throw new Error('no attestation for this fixture'); }),
  },
}));

const { default: ScanDetailPage } = await import('@/app/scans/[id]/page');

async function renderWith(actionable: number) {
  state.current = state.scanWith(actionable);
  render(<ScanDetailPage />);
  await screen.findByText(/Scan #/);
}

describe('scan page: per-analyzer pass/fail', () => {
  it('info-only: vale passes', async () => {
    await renderWith(0);
    fireEvent.click(screen.getByRole('button', { name: /Scanner Results/ }));
    expect(screen.getByText('Pass')).toBeInTheDocument();
    expect(screen.queryByText('Fail')).not.toBeInTheDocument();
    // The coverage legend and the results summary both count it as passed.
    expect(screen.getAllByText('1 passed')).toHaveLength(2);
  });

  it('negative control: one low finding fails vale', async () => {
    await renderWith(1);
    fireEvent.click(screen.getByRole('button', { name: /Scanner Results/ }));
    expect(screen.getByText('Fail')).toBeInTheDocument();
    expect(screen.queryByText('Pass')).not.toBeInTheDocument();
    expect(screen.getAllByText('0 passed')).toHaveLength(2);
  });
});

describe('scan page: per-file Clear', () => {
  it('info-only: README.md is Clear', async () => {
    await renderWith(0);
    fireEvent.click(screen.getByRole('button', { name: /Codebase Coverage/ }));
    const row = screen.getByText('README.md').closest('tr')!;
    expect(row).toHaveTextContent('Clear');
    expect(row).not.toHaveTextContent(/\bOpen\b/);
  });

  it('negative control: one low finding makes README.md Open', async () => {
    await renderWith(1);
    fireEvent.click(screen.getByRole('button', { name: /Codebase Coverage/ }));
    const row = screen.getByText('README.md').closest('tr')!;
    expect(row).toHaveTextContent('Open');
    expect(row).not.toHaveTextContent('Clear');
  });
});
