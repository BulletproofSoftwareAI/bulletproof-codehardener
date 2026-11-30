/**
 * Every file scancode could not analyse is named, with what went wrong.
 *
 * Observed on real full scans (2026-11-14): "ScanCode reported 4 file scan
 * error(s) ... First error: scan-target/docs/scan/<name>-scan-report.pdf:
 * ERROR: for scanner: licenses: ERROR: Unknown error: Traceback (most recent
 * call last): File ".../scancode/interrupt.py", line 91 ...". One file was
 * named, the reason was cut off before it was reached, and the count was
 * twice the number of files (scancode's header repeats each file's error).
 *
 * Reproduced in the scanner image: scancode 32.0.2 closes a pdfminer
 * PDFParser that, in pdfminer.six 20260107, has no close(), so EVERY PDF
 * failed. The image build now changes that line (Dockerfile.scanner); the
 * entry below is the error as scancode printed it.
 */
import { describe, it, expect, vi } from 'vitest';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ScanJobData } from '../queue/scan.queue.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

let report = '';
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: string[], _opts: unknown, cb: Function) => {
    if (file === 'which') { cb(null, '/usr/local/bin/scancode\n', ''); return {}; }
    if (file === 'scancode') {
      const out = args[args.indexOf('--json-pp') + 1];
      mkdirSync(path.dirname(out), { recursive: true });
      writeFileSync(out, report);
      // scancode exits 1 when a file had a scan error.
      cb(Object.assign(new Error('Command failed'), { code: 1 }), '', '');
      return {};
    }
    cb(null, '', '');
    return {};
  }),
}));

vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ paths: ['/scan-target/LICENSE', '/scan-target/docs/a.pdf'], status: 'ok' }) }));

/** A scan error as scancode 32.0.2 printed it for a PDF in the scanner image. */
const PDF_ERROR = [
  'ERROR: for scanner: licenses:',
  'ERROR: Unknown error:',
  'Traceback (most recent call last):',
  '  File "/opt/scancode-venv/lib/python3.12/site-packages/scancode/interrupt.py", line 91, in interruptible',
  '    return NO_ERROR, func(*(args or ()), **(kwargs or {}))',
  '  File "/opt/scancode-venv/lib/python3.12/site-packages/textcode/pdf.py", line 31, in get_text_lines',
  '    with contextlib.closing(PDFParser(pdf_file)) as parser:',
  '  File "/usr/lib/python3.12/contextlib.py", line 363, in __exit__',
  '    self.thing.close()',
  '    ^^^^^^^^^^^^^^^^',
  "AttributeError: 'PDFParser' object has no attribute 'close'",
  '',
].join('\n');
const GPL = { license_expression: 'gpl-2.0-plus', matches: [{ license_expression: 'gpl-2.0-plus', license_expression_spdx: 'GPL-2.0-or-later', score: 100, start_line: 2, end_line: 4, matched_text: 'GNU General Public License' }] };

function scancodeReport(errorFiles: string[], error = PDF_ERROR): string {
  const files = [
    { path: 'scan-target/src/a.c', type: 'file', license_detections: [GPL], scan_errors: [] },
    { path: 'scan-target/docs', type: 'directory', scan_errors: [] },
    ...errorFiles.map((p) => ({ path: `scan-target/${p}`, type: 'file', license_detections: [], scan_errors: [error] })),
  ];
  // scancode's header repeats each file's error: `Path: <path>` and the same text.
  const errors = errorFiles.map((p) => `Path: scan-target/${p}\n${error}`);
  return JSON.stringify({ headers: [{ errors, extra_data: { files_count: files.length - 1 } }], files });
}

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;
const run = async (r: string) => { report = r; return (await import('./scancode.js')).runScancode(job); };

describe('scancode: files it could not analyse', () => {
  it('the measured result: each PDF is named, the reason is the error and not the start of a traceback, and each file is counted once', async () => {
    const pdfs = ['docs/scan/a-scan-report.pdf', 'docs/design/overview.pdf'];
    const r = await run(scancodeReport(pdfs));
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/^ScanCode reported 2 file scan error\(s\)/);
    expect(r.skipHint).toContain("First error: docs/scan/a-scan-report.pdf: licenses: AttributeError: 'PDFParser' object has no attribute 'close'");
    expect(r.skipHint).toContain('Files not analysed: docs/scan/a-scan-report.pdf, docs/design/overview.pdf.');
    expect(r.skipHint).not.toMatch(/Traceback|interrupt\.py|Unknown error/);
    // What was read still counts, and its finding stands.
    expect(r.findings.map((f) => f.title)).toEqual(['GPL license detected: GPL-2.0-or-later in src/a.c']);
    expect(r.evidence?.filesAnalyzed).toBe(3);
  });

  it('more than ten: ten are named and the rest are counted, none is dropped from the count', async () => {
    const many = Array.from({ length: 13 }, (_, i) => `docs/f${String(i).padStart(2, '0')}.pdf`);
    const r = await run(scancodeReport(many));
    expect(r.skipHint).toMatch(/^ScanCode reported 13 file scan error\(s\)/);
    expect(r.skipHint).toContain('docs/f09.pdf and 3 more.');
    expect(r.skipHint).not.toContain('docs/f10.pdf');
  });

  it('a one-line error (a timeout) keeps its text', async () => {
    const r = await run(scancodeReport(['big/blob.bin'], 'ERROR: for scanner: licenses:\nERROR: Processing interrupted: timeout after 120 seconds.\n'));
    expect(r.skipHint).toContain('First error: big/blob.bin: licenses: ERROR: Processing interrupted: timeout after 120 seconds.');
    expect(r.skipHint).toContain('Files not analysed: big/blob.bin.');
  });

  it('a run error that names no file is still an incomplete result', async () => {
    const rep = JSON.parse(scancodeReport([]));
    rep.headers[0].errors = ['ERROR: for scanner: licenses:\nMemoryError'];
    const r = await run(JSON.stringify(rep));
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('First error: licenses: MemoryError');
    expect(r.skipHint).not.toContain('Files not analysed');
  });

  it('no error: not incomplete (control)', async () => {
    const r = await run(scancodeReport([]));
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toHaveLength(1);
  });

  it('scancodeErrorReason: the scanner name and the last line', async () => {
    const { scancodeErrorReason } = await import('./scancode.js');
    expect(scancodeErrorReason(PDF_ERROR)).toBe("licenses: AttributeError: 'PDFParser' object has no attribute 'close'");
    expect(scancodeErrorReason('ERROR: for scanner: licenses: timeout')).toBe('licenses: timeout');
    expect(scancodeErrorReason('')).toBe('unknown error');
    expect(scancodeErrorReason(`ERROR: for scanner: licenses:\n${'x'.repeat(900)}`).length).toBeLessThanOrEqual(240);
  });
});

describe('the scanner image reads PDFs', () => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const dockerfile = readFileSync(path.resolve(HERE, '../../../Dockerfile.scanner'), 'utf8');

  it('the build changes the line that closes a parser with no close(), and fails when it can do neither', () => {
    const step = dockerfile.match(/\nRUN F="\$\(\/opt\/scancode-venv\/bin\/python -c 'import textcode\.pdf as p; print\(p\.__file__\)'\)"[^\n]*\n(?:[^\n]*\\\n)*[^\n]*\n/)?.[0] ?? '';
    expect(step).toContain(`sed -i 's/contextlib\\.closing(PDFParser(pdf_file))/contextlib.nullcontext(PDFParser(pdf_file))/' "$F"`);
    expect(step).toContain("assert hasattr(PDFParser, 'close') or 'closing(PDFParser(' not in inspect.getsource(p)");
    // After scancode is installed (from its hashed lock, scanner-python-locks.test.ts), in the same venv.
    const install = dockerfile.indexOf('/opt/scancode-venv/bin/pip install --no-cache-dir --require-hashes --no-build-isolation -r /app/scanner-requirements/scancode-venv.txt');
    expect(install).toBeGreaterThan(-1);
    expect(dockerfile.indexOf(step.trim())).toBeGreaterThan(install);
  });
});
