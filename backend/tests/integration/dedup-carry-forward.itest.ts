/**
 * Cross-scanner dedup must NEVER be inherited by the next scan.
 *
 * ── The defect this file reproduces ─────────────────────────────────────────
 * `batchGetPriorDismissedStatuses` carries a project's prior dismissals forward
 * onto the next scan's findings at INSERT time, keyed by
 * `(scanner, rule_id, file_path)` and matching `status IN ('ignored',
 * 'false_positive', 'fixed', 'deferred')`.
 *
 * Cross-scanner dedup demotes the losing copy of a duplicated SCA finding to
 * `false_positive`, which is inside that status set. Dedup runs AFTER the insert
 * loop, so on scan N+1 the loser is already dismissed before dedup gets a
 * chance to re-decide. Survivor selection breaks ties on lexicographic scanner
 * name, so `grype` always wins and `trivy` always loses — and the `quick`
 * profile (pipeline.ts) runs trivy but NOT grype. On the next quick scan the
 * trivy row is inserted pre-dismissed with no grype row present to survive in
 * its place, and the CVE disappears permanently behind a green score.
 *
 * ── Why this test is here and not in the unit suite ─────────────────────────
 * The unit suite mocks `db/client.js`, so the mock IS the database: the SQL
 * predicate under test would "pass" no matter what it said, including if it
 * named a column that does not exist. `dismissed_reason` has to be filtered by
 * the real planner against the real schema for this assertion to mean anything.
 *
 * ── Confirmed by execution, not by reading ──────────────────────────────────
 * Reverting the `dismissed_reason NOT LIKE '[Auto] duplicate of %'` predicate in
 * `batchGetPriorDismissedStatuses` turns the first test below red:
 *   AssertionError: expected 'false_positive' to be undefined
 * That is the CVE going missing.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

type QueueModule = typeof import('../../src/services/queue/scan.queue.js');
type DedupModule = typeof import('../../src/services/scanners/cross-scanner-dedup.js');

describe.skipIf(!pgFresh)(
  `dedup carry-forward against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let db: typeof import('../../src/db/client.js')['db'];
    let closeDb: () => Promise<void>;
    let queue: QueueModule;
    let dedup: DedupModule;

    let projectId: string;
    let scanN: string;
    let scanNext: string;

    beforeAll(async () => {
      process.env.NODE_ENV = 'test';
      process.env.DATABASE_URL = pgFresh as string;
      process.env.JWT_SECRET = 'integration-test-only-secret';
      process.env.LOG_LEVEL = 'fatal';

      const client = await import('../../src/db/client.js');
      db = client.db;
      closeDb = client.closeDbConnection;
      queue = await import('../../src/services/queue/scan.queue.js');
      dedup = await import('../../src/services/scanners/cross-scanner-dedup.js');

      const user = await db.execute(sql`
        INSERT INTO users (email, password_hash, name)
        VALUES (${`dedup-${randomUUID()}@example.test`}, 'x', 'Dedup Fixture')
        RETURNING id
      `);
      const userId = (user.rows[0] as { id: string }).id;

      const project = await db.execute(sql`
        INSERT INTO projects (user_id, name) VALUES (${userId}, ${`dedup-${randomUUID()}`})
        RETURNING id
      `);
      projectId = (project.rows[0] as { id: string }).id;

      const mkScan = async (profile: string) => {
        const r = await db.execute(sql`
          INSERT INTO scans (project_id, profile, status, branch)
          VALUES (${projectId}, ${profile}, 'completed', 'main')
          RETURNING id
        `);
        return (r.rows[0] as { id: string }).id;
      };
      // Scan N ran `deep` (grype + trivy). Scan N+1 runs `quick` — trivy, no grype.
      scanN = await mkScan('deep');
      scanNext = await mkScan('quick');
    });

    afterAll(async () => {
      // scan.queue.ts constructs a BullMQ Queue at module scope; leaving it open
      // holds the Redis socket and the vitest process with it.
      await queue?.scanQueue?.close().catch(() => undefined);
      await closeDb?.();
    });

    /**
     * Insert the exact row cross-scanner dedup would produce on scan N: trivy's
     * copy of a CVE, demoted to `false_positive` with the auto-dedup reason.
     */
    async function seedDedupLoserOnScanN(ruleId: string, filePath: string): Promise<void> {
      const reason = dedup.dedupReason({
        id: randomUUID(),
        scanner: 'grype',
        ruleId,
        severity: 'high',
        filePath,
        fixAvailable: true,
        purl: 'pkg:npm/postcss@8.4.31',
        scanSource: 'filesystem',
      });
      expect(dedup.isDedupReason(reason)).toBe(true);

      await db.execute(sql`
        INSERT INTO findings (
          scan_id, project_id, scanner, rule_id, severity, status,
          title, file_path, fix_available, dismissed_reason, dismissed_at, metadata
        ) VALUES (
          ${scanN}, ${projectId}, 'trivy', ${ruleId}, 'high', 'false_positive',
          ${`${ruleId}: postcss`}, ${filePath}, true, ${reason}, NOW(),
          ${JSON.stringify({ dedup: { verdict: 'duplicate' } })}::jsonb
        )
      `);
    }

    it('does NOT carry a dedup loser forward — the CVE stays open on the next scan', async () => {
      const ruleId = `CVE-DEDUP-${randomUUID().slice(0, 8)}`;
      const filePath = 'marketing/package-lock.json';
      await seedDedupLoserOnScanN(ruleId, filePath);

      const map = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      const fp = queue.findingFingerprint('trivy', ruleId, filePath);

      expect(fp).not.toBeNull();
      // WITHOUT the fix this is 'false_positive', the row is inserted dismissed on
      // a grype-less `quick` profile, and the vulnerability silently vanishes.
      expect(map.get(fp!)).toBeUndefined();

      // And the status the insert loop would actually apply is `open`.
      const matches = queue.matchPriorDismissals(map, [{ scanner: 'trivy', findings: [{
        ruleId, title: `${ruleId}: postcss`, description: '', severity: 'high', filePath, lineNumber: null,
        columnNumber: null, codeSnippet: null, cweId: null, owaspCategory: null, fixAvailable: true, fixDescription: null, metadata: {},
      }] }]);
      expect(matches.size).toBe(0);
      expect(queue.dispositionAtInsert({ metadata: {} }, null).status).toBe('open');
    });

    it('STILL carries a genuine dismissal forward (dismissed_reason IS NULL)', async () => {
      // The 1609 rows dismissed by framework/project suppression on the control
      // scan all have a NULL reason. `NULL NOT LIKE '...'` is NULL, not true, so
      // an `IS NULL` arm is required or the whole carry-forward silently breaks.
      const ruleId = `CVE-REAL-${randomUUID().slice(0, 8)}`;
      await db.execute(sql`
        INSERT INTO findings (
          scan_id, project_id, scanner, rule_id, severity, status,
          title, file_path, dismissed_reason, dismissed_at
        ) VALUES (
          ${scanN}, ${projectId}, 'trivy', ${ruleId}, 'high', 'false_positive',
          'suppressed by framework default', 'backend/src/app.ts', NULL, NOW()
        )
      `);

      const map = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      const fp = queue.findingFingerprint('trivy', ruleId, 'backend/src/app.ts');
      expect(map.get(fp!)?.[0]?.status).toBe('false_positive');
    });

    it('STILL carries a human dismissal forward (non-dedup reason text)', async () => {
      const ruleId = `CVE-HUMAN-${randomUUID().slice(0, 8)}`;
      await db.execute(sql`
        INSERT INTO findings (
          scan_id, project_id, scanner, rule_id, severity, status,
          title, file_path, dismissed_reason, dismissed_at
        ) VALUES (
          ${scanN}, ${projectId}, 'trivy', ${ruleId}, 'high', 'ignored',
          'accepted risk', 'backend/src/legacy.ts',
          'Accepted risk — internal tooling only', NOW()
        )
      `);

      const map = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      const fp = queue.findingFingerprint('trivy', ruleId, 'backend/src/legacy.ts');
      expect(map.get(fp!)?.[0]?.status).toBe('ignored');
      // The new columns of the query resolve against the real schema: the earlier
      // scan's id and creation time, and the reason, for the carried-forward reason.
      const prior = map.get(fp!)![0]!;
      expect(prior.scanId).toBe(scanN);
      expect(prior.reason).toBe('Accepted risk — internal tooling only');
      expect(prior.scanDate).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(queue.carriedForwardReason({ prior, matchedBy: 'no_line', toLine: null })).toContain(`from scan ${scanN} (`);
    });

    it('does NOT carry a default-exclusion dismissal forward (re-decided every scan)', async () => {
      const ruleId = `G-DEFAULT-${randomUUID().slice(0, 8)}`;
      await db.execute(sql`
        INSERT INTO findings (
          scan_id, project_id, scanner, rule_id, severity, status,
          title, file_path, dismissed_reason, dismissed_at
        ) VALUES (
          ${scanN}, ${projectId}, 'gosec', ${ruleId}, 'high', 'ignored',
          'set aside by default', 'vendor/x.go',
          ${'[Auto] Default exclusion gosec.exclude-dir-vendor: third-party code (--exclude-dir=vendor)'}, NOW()
        )
      `);
      const map = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      expect(map.get(queue.findingFingerprint('gosec', ruleId, 'vendor/x.go')!)).toBeUndefined();
    });

    it('a row carried forward points at the scan the decision was made in (metadata->carriedForward)', async () => {
      const ruleId = `CVE-CARRIED-${randomUUID().slice(0, 8)}`;
      const mark = { fromScanId: scanN, fromScanDate: '2026-11-01T09:00:00.000Z', status: 'deferred', reason: 'next sprint' };
      const scanMid = (await db.execute(sql`
        INSERT INTO scans (project_id, profile, status, branch) VALUES (${projectId}, 'quick', 'completed', 'main') RETURNING id
      `)).rows[0] as { id: string };
      await db.execute(sql`
        INSERT INTO findings (
          scan_id, project_id, scanner, rule_id, severity, status,
          title, file_path, dismissed_reason, dismissed_at, metadata
        ) VALUES (
          ${scanMid.id}, ${projectId}, 'trivy', ${ruleId}, 'high', 'deferred',
          'carried', 'pkg/lock.json', ${`[Auto] Carried forward from scan ${scanN} (2026-11-01): ...`}, NOW(),
          ${JSON.stringify({ carriedForward: mark })}::jsonb
        )
      `);
      const map = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      expect(map.get(queue.findingFingerprint('trivy', ruleId, 'pkg/lock.json')!)).toEqual([{
        status: 'deferred', reason: 'next sprint', scanId: scanN, scanDate: '2026-11-01T09:00:00.000Z',
        rowScanId: scanMid.id, lineNumber: null, codeSnippet: null,
      }]);
    });

    // ── The line-aware match (owner's ruling 2026-11-15) against the real planner ──

    const newScan = async (): Promise<string> => ((await db.execute(sql`
      INSERT INTO scans (project_id, profile, status, branch) VALUES (${projectId}, 'standard', 'completed', 'main') RETURNING id
    `)).rows[0] as { id: string }).id;

    /** bandit 1.9.2's measured `code` form: each line prefixed with its own number. */
    const banditCode = (first: number) => `${first} def f(x):\n${first + 1}     assert x\n${first + 2}     return x\n`;

    const bandit = (ruleId: string, lineNumber: number | null, codeSnippet: string | null, title = `t${lineNumber}`) => ({
      ruleId, title, description: '', severity: 'medium' as const, filePath: 'app.py', lineNumber,
      columnNumber: null, codeSnippet, cweId: null, owaspCategory: null, fixAvailable: false, fixDescription: null, metadata: {},
    });

    async function insertRow(scanId: string, ruleId: string, o: {
      line: number | null; snippet: string | null; status: string; reason: string | null;
      dismissedAgo?: string; metadata?: Record<string, unknown>; title?: string;
    }): Promise<void> {
      await db.execute(sql`
        INSERT INTO findings (
          scan_id, project_id, scanner, rule_id, severity, status, title, file_path,
          line_number, code_snippet, dismissed_reason, dismissed_at, metadata
        ) VALUES (
          ${scanId}, ${projectId}, 'bandit', ${ruleId}, 'medium', ${o.status}, ${o.title ?? `t${o.line}`}, 'app.py',
          ${o.line}, ${o.snippet}, ${o.reason}, NOW() - ${o.dismissedAgo ?? '0 seconds'}::interval,
          ${JSON.stringify(o.metadata ?? {})}::jsonb
        )
      `);
    }

    it('returns the most recent decision per line, with its line and snippet, several per file', async () => {
      const ruleId = `B-LINES-${randomUUID().slice(0, 8)}`;
      const [scanA, scanB] = [await newScan(), await newScan()];
      await insertRow(scanA, ruleId, { line: 10, snippet: 'old code', status: 'ignored', reason: 'older', dismissedAgo: '2 days' });
      await insertRow(scanB, ruleId, { line: 10, snippet: 'new code', status: 'false_positive', reason: 'newer', dismissedAgo: '1 day' });
      await insertRow(scanA, ruleId, { line: 20, snippet: banditCode(19), status: 'deferred', reason: 'later' });
      await insertRow(scanA, ruleId, { line: null, snippet: null, status: 'ignored', reason: 'no line' });

      const map = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      const list = map.get(queue.findingFingerprint('bandit', ruleId, 'app.py')!)!;
      expect(list.map((p) => [p.lineNumber, p.status, p.reason, p.codeSnippet])).toEqual([
        [10, 'false_positive', 'newer', 'new code'],
        [20, 'deferred', 'later', banditCode(19)],
        [null, 'ignored', 'no line', null],
      ]);
    });

    it('five findings of one rule in a file, one dismissed: only that one carries; moved code carries once', async () => {
      const ruleId = `B-FIVE-${randomUUID().slice(0, 8)}`;
      const scanA = await newScan();
      await insertRow(scanA, ruleId, { line: 30, snippet: banditCode(29), status: 'ignored', reason: 'accepted' });
      await insertRow(scanA, ruleId, { line: 100, snippet: banditCode(99), status: 'ignored', reason: 'moved one' });
      const map = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      const findings = [
        ...[10, 20, 30, 40, 50].map((l) => bandit(ruleId, l, banditCode(l - 1))),
        // The decision at 100: its code is now at 103 (and at 104 a different line).
        bandit(ruleId, 103, banditCode(102)),
      ];
      const matches = queue.matchPriorDismissals(map, [{ scanner: 'bandit', findings }]);
      const statuses = findings.map((f) => queue.dispositionAtInsert(f, matches.get(queue.inScanDedupKey('bandit', f)) ?? null).status);
      // The four open copies of the code at 10-50 are not reached by the decision at
      // 100 either: the copy at 103 is nearer, and that decision goes to one finding.
      expect(statuses).toEqual(['open', 'open', 'ignored', 'open', 'open', 'ignored']);
      expect(matches.get(queue.inScanDedupKey('bandit', findings[5]))?.matchedBy).toBe('same_code');
    });

    it('a moved decision does not stay behind at its old line, and a reopened carried row is not re-dismissed', async () => {
      // Scan A: a person ignores B101 at line 10. Scan B: three lines were added on
      // top, the code is at 13, and the decision is carried there by the snippet,
      // stored the way both insert loops store it. On the scan after, a NEW finding
      // of the same rule at line 10 must not inherit the decision that moved away.
      const ruleId = `B-MOVED-${randomUUID().slice(0, 8)}`;
      const [scanA, scanB] = [await newScan(), await newScan()];
      await insertRow(scanA, ruleId, { line: 10, snippet: banditCode(9), status: 'ignored', reason: 'internal tool', dismissedAgo: '1 day' });

      const atB = await queue.batchGetPriorDismissedStatuses(projectId, scanB);
      const moved = bandit(ruleId, 13, banditCode(12), 'moved');
      const match = queue.matchPriorDismissals(atB, [{ scanner: 'bandit', findings: [moved] }]).get(queue.inScanDedupKey('bandit', moved))!;
      expect(match.matchedBy).toBe('same_code');
      const d = queue.dispositionAtInsert(moved, match);
      expect(d.dismissedReason).toContain('(line 10 → line 13)');
      await insertRow(scanB, ruleId, { line: 13, snippet: banditCode(12), status: d.status, reason: d.dismissedReason, metadata: d.metadata, title: 'moved' });

      const fp = queue.findingFingerprint('bandit', ruleId, 'app.py')!;
      const after = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      // Only the row the decision lives in now; the line-10 row it came from is superseded.
      expect(after.get(fp)!.map((p) => [p.lineNumber, p.rowScanId, p.scanId])).toEqual([[13, scanB, scanA]]);
      const newAt10 = bandit(ruleId, 10, `9 def g(y):\n10     assert y\n11     return y\n`, 'new at 10');
      const stillMoved = bandit(ruleId, 13, banditCode(12), 'moved');
      const m = queue.matchPriorDismissals(after, [{ scanner: 'bandit', findings: [newAt10, stillMoved] }]);
      expect(m.get(queue.inScanDedupKey('bandit', newAt10))).toBeUndefined();
      expect(m.get(queue.inScanDedupKey('bandit', stillMoved))?.matchedBy).toBe('same_line');

      // A person reopens the carried row in scan B: the older row stays superseded.
      await db.execute(sql`UPDATE findings SET status = 'open' WHERE scan_id = ${scanB} AND rule_id = ${ruleId}`);
      const reopened = await queue.batchGetPriorDismissedStatuses(projectId, scanNext);
      expect(reopened.get(fp)).toBeUndefined();
    });

    /**
     * The write half of the contract: `applyCrossScannerDedup` runs against the
     * real schema. `status = 'false_positive'` must satisfy the findings CHECK
     * constraint, and the `metadata || jsonb` merge must be a legal update. The
     * unit suite cannot check either — it mocks the client.
     */
    it('applyCrossScannerDedup executes against the real schema and leaves one open row', async () => {
      const ruleId = `CVE-LIVE-${randomUUID().slice(0, 8)}`;
      const meta = JSON.stringify({ purl: 'pkg:npm/postcss@8.4.31', scanSource: 'filesystem' });

      await db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, fix_available, metadata)
        VALUES (${scanNext}, ${projectId}, 'grype', ${ruleId}, 'high', 'open',
                ${`${ruleId}: postcss`}, '/marketing/package-lock.json', true, ${meta}::jsonb)
      `);
      await db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, fix_available, metadata)
        VALUES (${scanNext}, ${projectId}, 'trivy', ${ruleId}, 'high', 'open',
                ${`${ruleId}: postcss`}, 'marketing/package-lock.json', true, ${meta}::jsonb)
      `);

      const result = await dedup.applyCrossScannerDedup(scanNext);
      expect(result.groups).toBeGreaterThanOrEqual(1);

      const rows = await db.execute(sql`
        SELECT scanner, status, dismissed_reason, metadata->'dedup'->>'verdict' AS verdict
        FROM findings WHERE scan_id = ${scanNext} AND rule_id = ${ruleId}
        ORDER BY scanner
      `);
      const byScanner = Object.fromEntries(
        (rows.rows as Array<Record<string, unknown>>).map((r) => [r.scanner as string, r]),
      );

      // Exactly one open + one dismissed.
      expect(byScanner.grype!.status).toBe('open');
      expect(byScanner.grype!.verdict).toBe('primary');
      expect(byScanner.trivy!.status).toBe('false_positive');
      expect(byScanner.trivy!.verdict).toBe('duplicate');
      expect(dedup.isDedupReason(byScanner.trivy!.dismissed_reason as string)).toBe(true);
    });

    it('leaves purl-less license findings completely untouched', async () => {
      // C3: trivy license findings carry no purl. If they ever gained one, 406
      // LICENSE-MIT rows would collapse to 1 and ~81 points of penalty would
      // silently disappear.
      const ids: string[] = [];
      for (let i = 0; i < 5; i++) {
        const r = await db.execute(sql`
          INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, metadata)
          VALUES (${scanNext}, ${projectId}, 'trivy', 'LICENSE-MIT', 'low', 'open',
                  ${`License Compliance: MIT in pkg-${i}`}, 'package-lock.json',
                  ${JSON.stringify({ scanSource: 'filesystem' })}::jsonb)
          RETURNING id
        `);
        ids.push((r.rows[0] as { id: string }).id);
      }

      await dedup.applyCrossScannerDedup(scanNext);

      const still = await db.execute(sql`
        SELECT count(*)::int AS n FROM findings
        WHERE scan_id = ${scanNext} AND rule_id = 'LICENSE-MIT' AND status = 'open'
      `);
      expect((still.rows[0] as { n: number }).n).toBe(ids.length);
    });
  },
);
