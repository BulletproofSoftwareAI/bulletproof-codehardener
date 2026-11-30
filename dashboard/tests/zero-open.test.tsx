/**
 * "Zero open" counts open findings of severity low and above; open info findings
 * are listed and counted separately (operator ruling 2026-11-29, "Exclude info
 * from done"). The home headline, the scan PDF and the project PDF, each with
 * info-only open findings (zero open) and with one low finding added (the
 * negative control: it counts). jsPDF is replaced by a recorder of the text it is
 * asked to write, as in left-out-pdf.test.ts.
 */
import { render, screen } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';

const written = vi.hoisted(() => [] as string[]);

vi.mock('jspdf', () => {
  class FakePdf {
    internal = { pageSize: { getWidth: () => 210, getHeight: () => 297 } };
    text(t: string | string[]) { written.push(...(Array.isArray(t) ? t : [t])); return this; }
    splitTextToSize(t: string) { return [t]; }
    getNumberOfPages() { return 1; }
    getTextWidth(t: string) { return t.length; }
  }
  const proxied = function (this: unknown, ...args: unknown[]) {
    const doc = new FakePdf();
    void args;
    return new Proxy(doc, { get: (target, key) => (key in target ? (target as never)[key] : () => target) });
  } as unknown as new () => unknown;
  return { jsPDF: proxied };
});

const { splitOpenCounts, splitOpenFindings, isActionableSeverity } = await import('@/lib/open-findings');
const { OpenFindingsCard } = await import('@/components/OpenFindingsCard');
const { generateComprehensivePDF } = await import('@/lib/generate-scan-pdf');
const { generateProjectPDF } = await import('@/lib/generate-project-pdf');

const finding = (id: string, severity: string, status = 'open') => ({
  id, severity, status, scanner: 'vale', title: `t-${id}`, description: 'd', filePath: 'README.md', lineNumber: 1,
});
const INFO_ONLY = [finding('a', 'info'), finding('b', 'info'), finding('c', 'high', 'ignored')];
const WITH_LOW = [...INFO_ONLY, finding('d', 'low')];

describe('open-findings (dashboard copy)', () => {
  it('low and above need work; info does not', () => {
    for (const s of ['critical', 'high', 'medium', 'low']) expect(isActionableSeverity(s)).toBe(true);
    expect(isActionableSeverity('info')).toBe(false);
    expect(isActionableSeverity(undefined)).toBe(false);
  });

  it('counts: info-only is zero open; one low is one (negative control)', () => {
    expect(splitOpenCounts({ critical: 0, high: 0, medium: 0, low: 0, info: 3 })).toEqual({ actionable: 0, informational: 3 });
    expect(splitOpenCounts({ critical: 0, high: 0, medium: 0, low: 1, info: 3 })).toEqual({ actionable: 1, informational: 3 });
    expect(splitOpenCounts(undefined)).toEqual({ actionable: 0, informational: 0 });
  });

  it('lists: only open findings count, dismissed ones never', () => {
    expect(splitOpenFindings(INFO_ONLY)).toEqual({ actionable: 0, informational: 2 });
    expect(splitOpenFindings(WITH_LOW)).toEqual({ actionable: 1, informational: 2 });
  });
});

describe('home headline: Open Findings', () => {
  const headline = () => screen.getByText('Open Findings').parentElement!.parentElement!;

  it('info-only open findings: the headline reads 0 and the info is shown beside it', () => {
    render(<OpenFindingsCard openFindings={{ total: 3, critical: 0, high: 0, medium: 0, low: 0, info: 3 }} />);
    expect(headline()).toHaveTextContent(/^Open Findings0/);
    expect(screen.getByText('3 Informational')).toBeInTheDocument();
  });

  it('negative control: one low finding reads 1', () => {
    render(<OpenFindingsCard openFindings={{ total: 4, critical: 0, high: 0, medium: 0, low: 1, info: 3 }} />);
    expect(headline()).toHaveTextContent(/^Open Findings1/);
    expect(screen.getByText('1 Low')).toBeInTheDocument();
    expect(screen.getByText('3 Informational')).toBeInTheDocument();
  });
});

const scan = {
  id: 'scan-0123456789', projectName: 'demo', status: 'completed', score: 990, qualityLevel: 'excellent',
  findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 2 }, toolsExecuted: 1, duration: 1000,
  createdAt: '2026-11-29T12:00:00.000Z',
  scannerResults: [{ scanner: 'vale', status: 'success', findingsCount: 2, duration: 1 }],
};
/** The value written right after a "Label:" in the scan PDF's details block. */
const detail = (label: string) => written[written.indexOf(`${label}:`) + 1];

describe('scan PDF: Scan Details', () => {
  it('info-only: Open Findings 0, Informational 2, and the info findings are still listed', () => {
    written.length = 0;
    generateComprehensivePDF(scan as never, INFO_ONLY as never);
    expect(detail('Open Findings')).toBe('0');
    expect(detail('Informational')).toBe('2');
    expect(detail('Total Detected')).toBe('3');
    expect(written).toContain('Open Findings (0 + 2 informational)');
  });

  it('negative control: one low finding makes Open Findings 1', () => {
    written.length = 0;
    generateComprehensivePDF(scan as never, WITH_LOW as never);
    expect(detail('Open Findings')).toBe('1');
    expect(detail('Informational')).toBe('2');
    expect(written).toContain('Open Findings (1 + 2 informational)');
  });
});

describe('project PDF: Resolution Summary', () => {
  const project = (findings: typeof INFO_ONLY) => ({
    id: 'p1', name: 'demo', createdAt: '2026-11-29T12:00:00.000Z', lastScore: 990, scans: [], findings,
  });
  /** The value written right before a stat label. */
  const stat = (label: string) => written[written.indexOf(label) - 1];

  it('info-only: Open 0, Informational 2', () => {
    written.length = 0;
    generateProjectPDF(project(INFO_ONLY) as never);
    expect(stat('Open')).toBe('0');
    expect(stat('Informational')).toBe('2');
  });

  it('negative control: one low finding makes Open 1', () => {
    written.length = 0;
    generateProjectPDF(project(WITH_LOW) as never);
    expect(stat('Open')).toBe('1');
    expect(stat('Informational')).toBe('2');
  });
});

describe('scan PDF: ALL CLEAR banner and the analyzer table', () => {
  /** The outcome written right after the analyzer's name and category in the Scanner Results table. */
  const outcomeOf = (scanner: string) => {
    const i = written.findIndex((t, k) => t === scanner && ['PASS', 'FAIL', 'N/A', 'GAP', 'ERROR'].includes(written[k + 2]));
    return written[i + 2];
  };

  it('info-only: ALL CLEAR, with the informational count; vale is PASS', () => {
    written.length = 0;
    generateComprehensivePDF(scan as never, INFO_ONLY as never);
    expect(written).toContain('ALL CLEAR — Nothing Open at Low or Above');
    expect(written.some((t) => t.startsWith('2 informational finding(s) open and listed above'))).toBe(true);
    expect(outcomeOf('vale')).toBe('PASS');
  });

  it('negative control: one low finding, no ALL CLEAR; vale is FAIL', () => {
    written.length = 0;
    generateComprehensivePDF(scan as never, WITH_LOW as never);
    expect(written.some((t) => t.startsWith('ALL CLEAR'))).toBe(false);
    expect(outcomeOf('vale')).toBe('FAIL');
  });

  it('nothing open at all keeps the original banner', () => {
    written.length = 0;
    generateComprehensivePDF(scan as never, [finding('z', 'high', 'fixed')] as never);
    expect(written).toContain('ALL CLEAR — No Open Findings');
  });
});
