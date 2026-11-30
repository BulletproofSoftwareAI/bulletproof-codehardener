/**
 * The PDF's "Left out by default" section lists what GET /scans/:id serves.
 *
 * Review claim 8 (2026-11-15): the section kept only `status === 'success'`
 * results, so a partial run (gosec skipped as `analysis_incomplete`, its
 * findings kept, its entries served by the API) lost them here. jsPDF is
 * replaced by a recorder of the text it is asked to write; nothing else of the
 * generator is changed.
 */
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
  // Every other drawing call is a no-op that returns the document.
  const proxied = function (this: unknown, ...args: unknown[]) {
    const doc = new FakePdf();
    void args;
    return new Proxy(doc, { get: (target, key) => (key in target ? (target as never)[key] : () => target) });
  } as unknown as new () => unknown;
  return { jsPDF: proxied };
});

const { generateComprehensivePDF } = await import('@/lib/generate-scan-pdf');

const left = (rule: string, extra: Record<string, unknown> = {}) =>
  ({ rule, what: `what of ${rule}`, why: 'why', source: 'source', count: 2, unit: 'files', ...extra });

describe('PDF: left out by default', () => {
  it('lists the entries of a partial run (skipped as analysis_incomplete) with what each count claims', () => {
    written.length = 0;
    generateComprehensivePDF({
      id: 'scan-0123456789', projectName: 'demo', status: 'completed', score: 700, qualityLevel: 'moderate',
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, toolsExecuted: 2, duration: 1000,
      createdAt: '2026-11-15T12:00:00.000Z',
      scannerResults: [
        { scanner: 'semgrep', status: 'success', findingsCount: 0, duration: 1, evidence: { leftOut: [left('semgrep.x')] } },
        { scanner: 'gosec', status: 'skipped', skipReason: 'analysis_incomplete', findingsCount: 3, duration: 1,
          evidence: { leftOut: [left('gosec.exclude-dirs', { count: 0, countKind: 'partial' })] } },
      ],
    } as never, []);
    const text = written.join('\n');
    expect(text).toContain('Left out by default (2)');
    expect(text).toContain('semgrep · semgrep.x — 2 files');
    expect(text).toContain('gosec · gosec.exclude-dirs — at least 0 files (only part counted)');
  });
});
