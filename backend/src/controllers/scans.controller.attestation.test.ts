/**
 * `GET /scans/:id/attestation` serves the stored predicate.
 *
 * It read `row.predicate`, the legacy column; `storeAttestation` and
 * `attestations.controller.ts` write the predicate to `attestation_json` and
 * leave `predicate` NULL, so the endpoint served `predicate: null` for every
 * attestation the product signed (an attestation captured on 0.2.0 shows
 * it). With v3 that hid the signed left-out list as well as the
 * rest of the statement. It now reads `attestation_json` first, the legacy
 * column second, as every other reader does.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

import { getScanAttestation } from './scans.controller.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');
const SCAN = '33333333-3333-3333-3333-333333333333';
const OWNER = '11111111-1111-1111-1111-111111111111';

const V3_PREDICATE = {
  type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3',
  score: 749,
  leftOut: {
    recorded: true,
    entries: [{ scanner: 'trivy', rule: 'trivy.secret-skip-node-modules', count: 7, unit: 'files', source: "trivy's own default" }],
    malformedDropped: [],
    dismissedByDefaultRule: [],
  },
};

function mockRows(attestationRow: Record<string, unknown>) {
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const t = sqlText(q);
    if (t.includes('SELECT s.id FROM scans s')) return Promise.resolve({ rows: [{ id: SCAN }] });
    if (t.includes('FROM attestations WHERE scan_id')) return Promise.resolve({ rows: [attestationRow] });
    return Promise.resolve({ rows: [] });
  });
}

async function call() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  await getScanAttestation({ params: { id: SCAN }, user: { id: OWNER } } as never, res as never);
  return JSON.parse(JSON.stringify(res.json.mock.calls[0][0].data));
}

beforeEach(() => vi.clearAllMocks());

describe('GET /scans/:id/attestation — the predicate', () => {
  it('serves the predicate from attestation_json, where it is stored', async () => {
    mockRows({ id: 'att-1', scan_id: SCAN, attestation_json: V3_PREDICATE, predicate: null, predicate_type: V3_PREDICATE.type });
    const data = await call();
    expect(data.predicate).toEqual(V3_PREDICATE);
    expect(data.predicate.leftOut.entries[0].rule).toBe('trivy.secret-skip-node-modules');
    expect(data.predicateType).toBe('https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3');
  });

  it('falls back to the legacy predicate column for a row that has only that', async () => {
    const legacy = { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1', score: 800 };
    mockRows({ id: 'att-2', scan_id: SCAN, attestation_json: null, predicate: legacy, predicate_type: null });
    const data = await call();
    expect(data.predicate).toEqual(legacy);
    expect(data.predicateType).toBeNull();
  });

  it('serves null, not undefined, when neither column holds one', async () => {
    mockRows({ id: 'att-3', scan_id: SCAN, attestation_json: null, predicate: null });
    const data = await call();
    expect('predicate' in data).toBe(true);
    expect(data.predicate).toBeNull();
  });
});
