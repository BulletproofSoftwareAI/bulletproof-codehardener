/**
 * PATCH /projects/:id and the project payload carry the project's test-run settings (owner ruling
 * 2026-11-29, scanner-failures decisions 2 and 6; migration 031). The values are checked here
 * before any SQL runs: PEP 508 extra names, at most 8; pytest's step limit 60-1800 s.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a), transaction: vi.fn() },
}));

vi.mock('drizzle-orm', () => {
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

vi.mock('../services/defectdojo/index.js', () => ({
  syncProjectToDefectDojo: vi.fn().mockResolvedValue(undefined),
}));

import { updateProject, getProject } from './projects.controller.js';

const OWNER = '11111111-1111-1111-1111-111111111111';
const PROJECT = '44444444-4444-4444-4444-444444444444';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

/** The UPDATE statement's text, and the value bound next to a column name. */
function updateCall(): { text: string; valueAfter: (col: string) => unknown } | null {
  const call = dbExecute.mock.calls.map((c) => c[0] as { strings: string[]; values: unknown[] }).find((q) => q.strings.join('?').includes('UPDATE projects'));
  if (!call) return null;
  return {
    text: call.strings.join('?'),
    valueAfter: (col: string) => {
      const i = call.strings.findIndex((s) => s.trimEnd().endsWith(`${col} =`));
      return i < 0 ? undefined : call.values[i];
    },
  };
}

async function patch(body: Record<string, unknown>) {
  dbExecute.mockImplementation(async (q: { strings: string[] }) => {
    const text = q.strings.join('?');
    if (text.includes('SELECT id FROM projects')) return { rows: [{ id: PROJECT }] };
    if (text.includes('UPDATE projects')) return { rows: [{ id: PROJECT, name: 'p', python_test_extras: 'server,mcp', pytest_timeout_seconds: 900 }] };
    return { rows: [] };
  });
  const res = mockRes();
  await updateProject({ params: { id: PROJECT }, user: { id: OWNER }, body } as any, res);
  return res;
}

beforeEach(() => { dbExecute.mockReset(); });

describe('PATCH /projects/:id — test-run settings', () => {
  it('valid values are stored: extras joined by commas, seconds as given; the payload serves them back', async () => {
    const res = await patch({ pythonTestExtras: ['server', 'mcp'], pytestTimeoutSeconds: 900 });
    expect(res.status).toHaveBeenCalledWith(200);
    const u = updateCall()!;
    expect(u.valueAfter('python_test_extras')).toBe('server,mcp');
    expect(u.valueAfter('pytest_timeout_seconds')).toBe(900);
    const body = res.json.mock.calls[0][0].data;
    expect(body.pythonTestExtras).toEqual(['server', 'mcp']);
    expect(body.pytestTimeoutSeconds).toBe(900);
  });

  it('null or [] restores the defaults (NULL in the database)', async () => {
    await patch({ pythonTestExtras: [], pytestTimeoutSeconds: null });
    expect(updateCall()!.valueAfter('python_test_extras')).toBeNull();
    expect(updateCall()!.valueAfter('pytest_timeout_seconds')).toBeNull();
    dbExecute.mockReset();
    await patch({ pythonTestExtras: null });
    expect(updateCall()!.valueAfter('python_test_extras')).toBeNull();
  });

  it('absent: the columns are left as they are (negative control)', async () => {
    await patch({ name: 'renamed' });
    const u = updateCall()!;
    // Not bound as a value: the column keeps its own (a nested sql fragment).
    expect(u.valueAfter('python_test_extras')).toMatchObject({ _tag: 'sql' });
    expect(u.valueAfter('pytest_timeout_seconds')).toMatchObject({ _tag: 'sql' });
  });

  it.each([
    ['a name with shell syntax', { pythonTestExtras: ['server];touch /tmp/x'] }],
    ['a name with a comma', { pythonTestExtras: ['server,mcp'] }],
    ['a name of 65 characters', { pythonTestExtras: ['a'.repeat(65)] }],
    ['nine names', { pythonTestExtras: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i'] }],
    ['a string instead of a list', { pythonTestExtras: 'server' }],
    ['1801 s', { pytestTimeoutSeconds: 1801 }],
    ['59 s', { pytestTimeoutSeconds: 59 }],
    ['a fraction of a second', { pytestTimeoutSeconds: 600.5 }],
    ['seconds as text', { pytestTimeoutSeconds: '900' }],
  ])('%s is refused with 422, before any SQL runs', async (_name, body) => {
    const res = await patch(body);
    expect(res.status).toHaveBeenCalledWith(422);
    expect(dbExecute).not.toHaveBeenCalled();
  });
});

describe('the project payload', () => {
  it('no settings: both null', async () => {
    dbExecute.mockResolvedValue({ rows: [{ id: PROJECT, name: 'p', python_test_extras: null, pytest_timeout_seconds: null }] });
    const res = mockRes();
    await getProject({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);
    const body = res.json.mock.calls[0][0].data;
    expect(body.pythonTestExtras).toBeNull();
    expect(body.pytestTimeoutSeconds).toBeNull();
  });
});
