/**
 * A dismissal made by AI triage is not carried to the next scan.
 *
 * llm-triage.ts dismisses by majority vote (`[Auto] LLM triage: ...`) and by its test/fixture path
 * rule (`[Auto] test/fixture code`). Both are statements one scan's triage makes: the next scan
 * does not look them up, and it does not look up a row the 0.2.2 carry had already written from
 * one either (`[Auto] Carried forward ...` with the triage reason in `metadata.carriedForward.reason`).
 * The finding arrives open and is re-decided by each scan in which triage runs.
 *
 * A person's decision on the same finding is still carried: a dismissal with a reason of their own,
 * and a dismissal without one, which leaves triage's reason on the row and the person in
 * `dismissed_by`. The row carried from the second kind has no `dismissed_by`, so the carry records
 * `carriedForward.confirmedByUser`; the last test stores that row and looks it up again.
 *
 * Here and not in the unit suite because the unit suite mocks `db/client.js`: the predicate has to
 * be evaluated by PostgreSQL against the real schema. A carried row whose original decision had no
 * reason has no `carriedForward.reason`, and `NOT (... NULL LIKE ...)` would drop it (line 80).
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

type QueueModule = typeof import('../../src/services/queue/scan.queue.js');
type PriorDismissal = import('../../src/services/queue/scan.queue.js').PriorDismissal;

describe.skipIf(!pgFresh)(
  `AI triage dismissals against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let db: typeof import('../../src/db/client.js')['db'];
    let closeDb: () => Promise<void>;
    let queue: QueueModule;
    let projectId: string;
    let userId: string;
    let scan1: string;
    let scan2: string;
    let scan3: string;
    let scan4: string;
    let VOTE: string;
    let TEST_CODE: string;

    const RULE = 'sql-injection';
    const FILE = 'app/db.py';
    const SCANNER = 'llm-vuln-scan';

    interface Row {
      scanId: string; line: number; status?: string; reason: string | null;
      byUser?: boolean; metadata?: Record<string, unknown>;
    }
    const insertRow = (r: Row) => db.execute(sql`
      INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number,
        dismissed_reason, dismissed_at, dismissed_by, metadata)
      VALUES (${r.scanId}, ${projectId}, ${SCANNER}, ${RULE}, 'medium', ${r.status ?? 'false_positive'}, 'sql', ${FILE}, ${r.line},
        ${r.reason}, NOW(), ${r.byUser ? userId : null}, ${JSON.stringify(r.metadata ?? {})}::jsonb)
    `);
    /** A row as the 0.2.2 carry stores it: the carried reason, the mark, no `dismissed_by`. */
    const carriedFrom = (line: number, original: string | null, extra: Record<string, unknown> = {}): Row => ({
      scanId: scan2, line,
      reason: `[Auto] Carried forward from scan ${scan1} (2026-11-01): the same scanner, rule and file was marked `
        + `false_positive there, matched at the same line (line ${line})`
        + (original ? `; reason given there: ${original}` : '; no reason was recorded there'),
      metadata: { carriedForward: {
        fromScanId: scan1, fromScanDate: null, status: 'false_positive', reason: original,
        matchedBy: 'same_line', viaScanId: scan1, fromLine: line, toLine: line, ...extra,
      } },
    });
    const lookUp = async (currentScan: string): Promise<Map<number | null, PriorDismissal>> => {
      const map = await queue.batchGetPriorDismissedStatuses(projectId, currentScan);
      const list = map.get(queue.findingFingerprint(SCANNER, RULE, FILE)!) ?? [];
      return new Map(list.map((d) => [d.lineNumber, d]));
    };

    beforeAll(async () => {
      // A throwaway value for a throwaway database: the config refuses to load without one.
      const placeholder = `EXAMPLE-changeme-${randomUUID()}`;
      process.env.NODE_ENV = 'test';
      process.env.DATABASE_URL = pgFresh as string;
      process.env['JWT_SECRET'] = placeholder;
      process.env.LOG_LEVEL = 'fatal';

      const client = await import('../../src/db/client.js');
      db = client.db;
      closeDb = client.closeDbConnection;
      queue = await import('../../src/services/queue/scan.queue.js');
      const reasons = await import('../../src/services/assurance/dismissal-reasons.js');
      VOTE = `${reasons.LLM_TRIAGE_REASON_PREFIX}the query is parameterized two calls up`;
      TEST_CODE = reasons.TEST_CODE_REASON;

      const user = await db.execute(sql`
        INSERT INTO users (email, password_hash, name)
        VALUES (${`triage-${randomUUID()}@example.test`}, 'x', 'Triage Fixture')
        RETURNING id
      `);
      userId = (user.rows[0] as { id: string }).id;
      const project = await db.execute(sql`
        INSERT INTO projects (user_id, name) VALUES (${userId}, ${`triage-${randomUUID()}`})
        RETURNING id
      `);
      projectId = (project.rows[0] as { id: string }).id;

      const mkScan = async (minutesAgo: number) => {
        const r = await db.execute(sql`
          INSERT INTO scans (project_id, profile, status, branch, created_at)
          VALUES (${projectId}, 'deep', 'completed', 'main', NOW() - (${minutesAgo} || ' minutes')::interval)
          RETURNING id
        `);
        return (r.rows[0] as { id: string }).id;
      };
      scan1 = await mkScan(40);
      scan2 = await mkScan(30);
      scan3 = await mkScan(20);
      scan4 = await mkScan(10);

      // What triage itself wrote in scan 1.
      await insertRow({ scanId: scan1, line: 10, reason: VOTE });
      await insertRow({ scanId: scan1, line: 20, reason: TEST_CODE });
      // Scan 1 triage, then the 0.2.2 carry in scan 2.
      await insertRow({ scanId: scan1, line: 30, reason: VOTE });
      await insertRow(carriedFrom(30, VOTE));
      await insertRow({ scanId: scan1, line: 40, reason: TEST_CODE });
      await insertRow(carriedFrom(40, TEST_CODE));
      // Triage in scan 1; in scan 2 a person dismissed the finding with a reason of their own.
      await insertRow({ scanId: scan1, line: 50, reason: VOTE });
      await insertRow({ scanId: scan2, line: 50, status: 'ignored', reason: 'reviewed: internal admin tool', byUser: true });
      // A person dismissed the triaged finding again without a reason: triage's reason stays, with their id.
      await insertRow({ scanId: scan1, line: 60, reason: VOTE, byUser: true });
      // The row the carry wrote from such a decision: the mark says a user confirmed it.
      await insertRow({ scanId: scan1, line: 70, reason: VOTE, byUser: true });
      await insertRow(carriedFrom(70, VOTE, { confirmedByUser: true }));
      // Carried from a person's decision that had no reason: no carriedForward.reason at all.
      await insertRow({ scanId: scan1, line: 80, reason: null, byUser: true });
      await insertRow(carriedFrom(80, null));
      // Carried from triage, then a person changed the status without a reason: their decision now.
      await insertRow({ scanId: scan1, line: 90, reason: VOTE });
      await insertRow({ ...carriedFrom(90, VOTE), status: 'ignored', byUser: true });
      // An operator's suppression rule: its own reason, the rule owner's id.
      await insertRow({ scanId: scan2, line: 100, status: 'ignored', reason: 'generated code, not ours', byUser: true });
    });

    afterAll(async () => {
      await queue?.scanQueue?.close().catch(() => undefined);
      await closeDb?.();
    });

    it('does not look up a majority-vote dismissal or a test/fixture one', async () => {
      const seen = await lookUp(scan3);
      expect(seen.has(10)).toBe(false);
      expect(seen.has(20)).toBe(false);
    });

    it('does not look up a row 0.2.2 already carried from one, nor fall back to the row it came from', async () => {
      const seen = await lookUp(scan3);
      expect(seen.has(30)).toBe(false);
      expect(seen.has(40)).toBe(false);
    });

    it('still looks up a person\'s decision and a suppression rule\'s, and marks a confirmed triage reason', async () => {
      const seen = await lookUp(scan3);
      expect([...seen.keys()].sort((a, b) => (a ?? 0) - (b ?? 0))).toEqual([50, 60, 70, 80, 90, 100]);
      expect(seen.get(50)).toMatchObject({ status: 'ignored', reason: 'reviewed: internal admin tool', rowScanId: scan2 });
      expect(seen.get(60)).toMatchObject({ reason: VOTE, rowScanId: scan1, confirmedByUser: true });
      expect(seen.get(70)).toMatchObject({ reason: VOTE, scanId: scan1, rowScanId: scan2, confirmedByUser: true });
      expect(seen.get(80)).toMatchObject({ reason: null, scanId: scan1, rowScanId: scan2 });
      expect(seen.get(90)).toMatchObject({ status: 'ignored', scanId: scan2, rowScanId: scan2 });
      expect(seen.get(100)).toMatchObject({ reason: 'generated code, not ours' });
      for (const line of [50, 80, 90, 100]) expect(seen.get(line)).not.toHaveProperty('confirmedByUser');
    });

    it('scan 3 stores the triaged finding open and the confirmed one dismissed; scan 4 carries only the second', async () => {
      const found = (line: number) => ({
        ruleId: RULE, title: 'sql', description: 'd', severity: 'medium' as const, filePath: FILE, lineNumber: line,
        columnNumber: null, codeSnippet: null, cweId: null, owaspCategory: null, fixAvailable: false,
        fixDescription: null, metadata: {},
      });
      const results = [{ scanner: SCANNER, findings: [found(10), found(60)] }];
      const matches = queue.matchPriorDismissals(await queue.batchGetPriorDismissedStatuses(projectId, scan3), results);
      const open = queue.dispositionAtInsert(found(10), matches.get(queue.inScanDedupKey(SCANNER, found(10))) ?? null);
      const kept = queue.dispositionAtInsert(found(60), matches.get(queue.inScanDedupKey(SCANNER, found(60))) ?? null);
      expect(open).toMatchObject({ status: 'open', dismissedReason: null });
      expect(kept.status).toBe('false_positive');
      expect(kept.metadata.carriedForward).toMatchObject({ reason: VOTE, confirmedByUser: true });

      // Stored as the queue stores them (a carried row gets no dismissed_by), then the next scan looks.
      await insertRow({ scanId: scan3, line: 10, status: 'open', reason: null });
      await insertRow({ scanId: scan3, line: 60, status: kept.status, reason: kept.dismissedReason, metadata: kept.metadata });
      const next = await lookUp(scan4);
      expect(next.has(10)).toBe(false);
      expect(next.get(60)).toMatchObject({ reason: VOTE, scanId: scan1, rowScanId: scan3, confirmedByUser: true });
    });
  },
);
