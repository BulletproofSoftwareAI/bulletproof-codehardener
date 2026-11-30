/**
 * NFR-SB-D004 — the acceptance fixture is pinned to an immutable revision.
 *
 * The BRD pin (`docs/BRD-scanner-blindness.md`, NFR-SB-D004 row) names
 * `bulletproof-agent-economics` at `2d8b192150086cd219b9085faa7ce625e9a2f27e`,
 * which until 2026-08-15 resolved only to a live checkout OUTSIDE this
 * repository (`<operator workspace>/codex-sec/...`) — completion-plan risk R9:
 * the acceptance suite was unrunnable from a clean checkout. Operator ruling Q9
 * (`docs/operator-decisions-2026-08-07.md`) ordered the tree vendored as a
 * tarball with a recorded digest. This suite is the "test asserts the HEAD
 * before running; fails loudly on drift" half of the row's acceptance:
 * the digest stands in for the HEAD because a tarball has no HEAD to ask.
 *
 * The tarball is deterministic (`git archive | gzip -n`), so a re-vendor of
 * the SAME commit reproduces the SAME digest — a digest mismatch therefore
 * means a different tree, not a packaging artifact.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';

const FIXTURE_DIR = path.join(__dirname, '__fixtures__', 'nfr-sb-d004');
const MANIFEST = JSON.parse(
  readFileSync(path.join(FIXTURE_DIR, 'manifest.json'), 'utf8'),
);

/** The BRD's own pin, asserted against the manifest so the two cannot drift
 *  apart silently — the manifest is the runnable artifact, the BRD row is the
 *  requirement; they must name the same revision. */
const BRD_PINNED_COMMIT = '2d8b192150086cd219b9085faa7ce625e9a2f27e';

describe('NFR-SB-D004 — vendored acceptance fixture integrity', () => {
  it('the manifest pins the exact commit the BRD row names', () => {
    expect(MANIFEST.pinnedCommit).toBe(BRD_PINNED_COMMIT);
    const brd = readFileSync(
      path.join(__dirname, '../../../..', 'docs/BRD-scanner-blindness.md'),
      'utf8',
    );
    expect(brd, 'BRD no longer names the vendored revision').toContain(BRD_PINNED_COMMIT);
  });

  it('the tarball exists, at the recorded size, with the recorded digest', () => {
    const tarPath = path.join(FIXTURE_DIR, MANIFEST.tarball);
    const bytes = statSync(tarPath).size;
    expect(bytes).toBe(MANIFEST.tarballBytes);

    const digest = createHash('sha256').update(readFileSync(tarPath)).digest('hex');
    expect(
      digest,
      'Fixture tarball digest drifted — the acceptance suite would scan a '
      + 'DIFFERENT tree than the one every recorded finding count was measured '
      + 'against. Re-vendor from the pinned commit or re-baseline explicitly.',
    ).toBe(MANIFEST.tarballSha256);
  });

  it('negative control: the digest check can actually fail', () => {
    // A hash comparison that would pass for any input is the vacuous-gate
    // failure mode Q9 was written against. One flipped byte must change the
    // digest — proven in memory, never against the fixture on disk.
    const tarPath = path.join(FIXTURE_DIR, MANIFEST.tarball);
    const buf = readFileSync(tarPath);
    const tampered = Buffer.from(buf);
    tampered[0] = tampered[0] ^ 0xff;
    const digest = createHash('sha256').update(tampered).digest('hex');
    expect(digest).not.toBe(MANIFEST.tarballSha256);
  });
});
