/**
 * `POST /api/v1/test-generator/analyze-code`: path confinement and option mapping.
 *
 * THE DEFECT (CodeQL js/path-injection, 36 sinks). `repositoryPath` went from
 * the request body straight to the code analyzer, which walks the directory and
 * reads its files (languages, endpoints, auth patterns, secrets, dependency
 * manifests) and stores what it finds. Any authenticated caller could point it
 * at `/etc`, the application's own tree or another checkout on the host.
 *
 * THE FIX resolves the path with the same `resolveConfined` the prompt parser
 * and the LLM agent's file tools use, against HOST_CODE_DIR (the code mount the
 * `file://` mapping already targeted), before any analysis record is created.
 *
 * Also here: the request's `options` object is no longer handed to the
 * analyzer as is (CodeQL js/user-controlled-bypass); only the two documented
 * options are translated to the analyzer switches they name.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import { mkdtempSync, rmSync, mkdirSync, realpathSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const cfg = vi.hoisted(() => ({ root: '' }));
const analyzeSpy = vi.hoisted(() => vi.fn());

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
  logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

vi.mock('../db/client.js', () => ({
  db: {
    execute: vi.fn(async (query: { queryChunks?: unknown[] }) => {
      const text = JSON.stringify(query?.queryChunks ?? '');
      if (text.includes('FROM projects')) return { rows: [{ id: 'p', repo_url: null, default_branch: 'main' }] };
      return { rows: [{ id: 'a', status: 'completed' }] };
    }),
  },
}));

vi.mock('../services/test-generator/index.js', async (orig) => {
  const actual = await orig<typeof import('../services/test-generator/index.js')>();
  return {
    ...actual,
    analyzeCode: analyzeSpy,
  };
});

import { analyzeCode } from './test-generator.controller.js';
import { analyzerOptions } from '../services/test-generator/index.js';

let base: string;
let outside: string;
const savedRoot = process.env.HOST_CODE_DIR;

beforeAll(() => {
  base = mkdtempSync(path.join(tmpdir(), 'analyze-confine-'));
  cfg.root = path.join(base, 'repos');
  process.env.HOST_CODE_DIR = cfg.root;
  outside = path.join(base, 'secrets');
  mkdirSync(path.join(cfg.root, 'app'), { recursive: true });
  mkdirSync(outside, { recursive: true });
  mkdirSync(`${cfg.root}-evil`, { recursive: true });
  try { symlinkSync(outside, path.join(cfg.root, 'escape-link')); } catch { /* symlinks unsupported */ }
});

afterAll(() => {
  if (savedRoot === undefined) delete process.env.HOST_CODE_DIR;
  else process.env.HOST_CODE_DIR = savedRoot;
  rmSync(base, { recursive: true, force: true });
});

beforeEach(() => {
  analyzeSpy.mockReset();
  analyzeSpy.mockResolvedValue({ result: { languages: [], frameworks: [], endpoints: [], authPatterns: [], dataFlows: [], sensitiveData: [], dependencies: [], infrastructure: [], summary: {} } });
});

const PROJECT = '00000000-0000-4000-8000-000000000001';

function call(body: Record<string, unknown>) {
  const res = { status: vi.fn().mockReturnThis(), json: vi.fn().mockReturnThis() };
  const req = { body: { projectId: PROJECT, ...body }, user: { id: 'u' } };
  return analyzeCode(req as never, res as never);
}

describe('analyze-code path confinement', () => {
  it('analyzes a directory inside HOST_CODE_DIR (relative or absolute)', async () => {
    await call({ repositoryPath: 'app' });
    await call({ repositoryPath: path.join(cfg.root, 'app') });
    expect(analyzeSpy).toHaveBeenCalledTimes(2);
    const expected = realpathSync(path.join(cfg.root, 'app'));
    expect(analyzeSpy.mock.calls.map((c) => c[0])).toEqual([expected, expected]);
  });

  it.each([
    ['an absolute path outside the root', () => outside],
    ['a system directory', () => '/etc'],
    ['a traversal escape', () => '../secrets'],
    ['the sibling-prefix bypass', () => `${cfg.root}-evil`],
    ['a symlink inside the root that points out of it', () => 'escape-link'],
  ])('refuses %s before analyzing anything', async (_name, p) => {
    await expect(call({ repositoryPath: p() })).rejects.toThrow(/inside the configured code directory/);
    expect(analyzeSpy).not.toHaveBeenCalled();
  });

  it('confines a file:// repository URL the same way', async () => {
    await expect(call({ repositoryUrl: `file://${outside}` })).rejects.toThrow(/inside the configured code directory/);
    expect(analyzeSpy).not.toHaveBeenCalled();
  });
});

describe('analyzerOptions', () => {
  it('maps the documented options to the analyzer switches they name', () => {
    expect(analyzerOptions({ includeDataFlow: false, includeSensitiveData: false })).toEqual({
      skipDataFlowTracing: true,
      skipSensitiveDataDetection: true,
    });
    expect(analyzerOptions({})).toEqual({ skipDataFlowTracing: false, skipSensitiveDataDetection: false });
    expect(analyzerOptions(undefined)).toEqual({ skipDataFlowTracing: false, skipSensitiveDataDetection: false });
  });

  it('never passes a request-supplied analyzer flag through', () => {
    const hostile = { skipAuthDetection: true, skipLanguageDetection: true, forceFullAnalysis: true } as never;
    expect(analyzerOptions(hostile)).toEqual({ skipDataFlowTracing: false, skipSensitiveDataDetection: false });
  });
});
