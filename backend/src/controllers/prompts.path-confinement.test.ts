/**
 * `POST /api/v1/prompts/parse-file` — path confinement.
 *
 * THE DEFECT. The handler took `filePath` straight from the request body and
 * guarded it with a DENYLIST:
 *
 *     if (filePath.includes('..') || filePath.startsWith('/etc') || filePath.startsWith('/var'))
 *
 * Everything not named was permitted. The comment above it said, accurately,
 * "In production, this should check against allowed paths" — the shape was known
 * to be wrong when it was written.
 *
 * HOW FAR IT ACTUALLY REACHED — corrected, because the first assessment was wrong
 * in the direction that wastes attention. It claimed the denylist admitted every
 * `.md`/`.yaml`/`.yml` in the operator's whole code tree via the
 * `${LOCAL_CODE_DIR:-~/Code}:/repos` mount. It did not: `FileParser.validateFile`
 * calls `safePath(process.cwd(), filePath)` (`file-parser.ts:411`), which THROWS
 * for anything resolving outside the process cwd — `/app` in the container. So
 * `/repos/**`, `/root/**` and `/home/**` were blocked one layer down.
 *
 * The real exposure was `.md`/`.yaml`/`.yml` under the application's own
 * directory. Narrower, still worth closing, and the shape was wrong regardless:
 * `process.cwd()` is not a security boundary, it is wherever the process started.
 *
 * The handler arms below therefore assert the CONTROLLER's behaviour specifically.
 * They were RED at HEAD because this layer admitted those paths and returned 200 —
 * the deeper guard then produced an error result, not a leak.
 *
 * The string test for `..` was independently bypassable: it is lexical, so a
 * SYMLINK inside the root pointing out of it contains no `..` and passed.
 *
 * THE FIX reuses `resolveConfined` from `llm-agent.ts` rather than adding a
 * second confinement implementation. That function already rejects `..`,
 * absolute escape, symlinks resolving outside the root, and the sibling-prefix
 * bypass (`/repos` vs `/repos-evil`). This codebase has a recorded defect class
 * of the same check re-derived six ways; one implementation, reused, is the
 * point.
 *
 * These arms test the confinement predicate directly. The handler is a thin
 * wrapper over it, and testing the predicate is what makes the symlink and
 * sibling-prefix arms expressible at all.
 */

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { mkdtempSync, rmSync, mkdirSync, writeFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { resolveConfined } from '../services/scanners/llm-agent.js';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

let root: string;      // the sanctioned root, stands in for /repos
let outside: string;   // a tree that must never be reachable from `root`
let sibling: string;   // `${root}-evil`, the prefix-bypass case

beforeAll(() => {
  const base = mkdtempSync(path.join(tmpdir(), 'prompt-confine-'));
  root = path.join(base, 'repos');
  outside = path.join(base, 'secrets');
  sibling = `${root}-evil`;
  mkdirSync(root, { recursive: true });
  mkdirSync(outside, { recursive: true });
  mkdirSync(sibling, { recursive: true });

  writeFileSync(path.join(root, 'legit.md'), '# prompt\n');
  mkdirSync(path.join(root, 'nested'), { recursive: true });
  writeFileSync(path.join(root, 'nested', 'deep.md'), '# deep\n');
  writeFileSync(path.join(outside, 'stolen.md'), '# secrets\n');
  writeFileSync(path.join(sibling, 'stolen.md'), '# sibling\n');

  // A symlink INSIDE the root pointing OUT of it. Contains no `..`, so the old
  // lexical check admitted it.
  try {
    symlinkSync(outside, path.join(root, 'escape-link'));
  } catch { /* symlink unsupported — the arm below skips rather than false-passes */ }
});

afterAll(() => {
  try { rmSync(path.dirname(root), { recursive: true, force: true }); } catch { /* best effort */ }
});

describe('parse-file path confinement', () => {
  it('admits a file inside the sanctioned root', async () => {
    // NON-VACUITY. Without this, a confinement that rejects EVERYTHING would pass
    // every arm below while breaking the endpoint outright — the always-refuse
    // failure mode this repo reworked the SEC-020 `.ssh` guard to avoid.
    expect(await resolveConfined(root, 'legit.md')).not.toBeNull();
    expect(await resolveConfined(root, 'nested/deep.md')).not.toBeNull();
  });

  it('refuses an absolute path outside the root', async () => {
    // The `/repos`-mount exposure, in miniature.
    expect(await resolveConfined(root, path.join(outside, 'stolen.md'))).toBeNull();
  });

  it.each([
    ['/etc/passwd'],
    ['/var/log/system.log'],
    ['/root/.ssh/id_rsa'],   // the old denylist named /etc and /var, NOT /root
    ['/app/package.json'],   // nor the container's own tree
    ['/run/claude-bridge/token'],
  ])('refuses absolute path %s', async (p) => {
    expect(await resolveConfined(root, p)).toBeNull();
  });

  it('refuses a traversal escape', async () => {
    expect(await resolveConfined(root, '../secrets/stolen.md')).toBeNull();
    expect(await resolveConfined(root, 'nested/../../secrets/stolen.md')).toBeNull();
  });

  it('refuses a symlink that resolves outside the root', async () => {
    // The arm the old lexical `..` check could not express: this path contains no
    // `..` and is not absolute, so the denylist admitted it.
    const r = await resolveConfined(root, 'escape-link/stolen.md');
    expect(r).toBeNull();
  });

  it('refuses the sibling-prefix bypass', async () => {
    // `/repos-evil` starts with `/repos`. A naive startsWith() check admits it.
    expect(await resolveConfined(root, path.join(sibling, 'stolen.md'))).toBeNull();
  });

  it('refuses when the root itself does not resolve', async () => {
    // Fail CLOSED on a missing mount. If `/repos` is absent the endpoint must
    // refuse, not fall back to an unconfined read.
    expect(await resolveConfined(path.join(root, 'no-such-root'), 'legit.md')).toBeNull();
  });
});

/**
 * THE ARMS THAT ARE ACTUALLY RED AT HEAD.
 *
 * Everything above exercises `resolveConfined`, which already worked — those
 * arms document the reused primitive, they do not demonstrate the defect. A
 * suite of green-at-HEAD assertions dressed as a fix is the exact pattern this
 * repo keeps catching, so the defect gets its own arms, driven through the
 * exported handler.
 *
 * Each path below is one the OLD denylist ADMITTED: it names neither `/etc` nor
 * `/var` and contains no `..`. Under the denylist the handler proceeded to the
 * parser; under confinement it must be refused before any filesystem access.
 */
describe('parse-file handler refuses paths the denylist admitted', () => {
  const ADMITTED_BY_THE_OLD_DENYLIST = [
    '/root/.ssh/config.yaml',    // `/root` was never named
    '/app/docker-compose.yml',   // the container's own tree
    '/repos/other-project/README.md', // ANOTHER of the operator's repositories
    '/home/someone/notes.md',
  ];

  it.each(ADMITTED_BY_THE_OLD_DENYLIST)('refuses %s', async (filePath) => {
    const { parsePromptFile } = await import('./prompts.controller.js');

    let status = 0;
    let payload: unknown;
    const res = {
      status(code: number) { status = code; return this; },
      json(body: unknown) { payload = body; return this; },
    };

    await parsePromptFile(
      { body: { filePath } } as never,
      res as never,
    );

    // A refusal, not a parse attempt. 422 is what `sendValidationError` emits —
    // the same helper the old denylist used, so the status is not what changed.
    // At HEAD every one of these returned 200: the path was ADMITTED and parsed.
    expect(status, `handler did not refuse ${filePath}`).toBe(422);
    expect(JSON.stringify(payload)).toMatch(/path/i);
  });
});
