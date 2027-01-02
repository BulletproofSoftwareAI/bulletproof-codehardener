-- Migration 026: durable, queryable scan coverage (REQ-SB-063, INT-002)
-- Required by: backend/src/services/queue/scan.queue.ts (write path),
--              backend/src/services/assurance/scan-coverage.ts (read path),
--              backend/src/controllers/scans.controller.ts (read path)
--
-- THE GAP THIS CLOSES. `calculateQualityScore` has returned a full
-- `CoverageAssessment` (evaluated / totalScanners / executedCount / gapCount /
-- gaps / ceiling / explanation) since REQ-SB-SEC-071, and the scan pipeline has
-- persisted the raw per-scanner entries it was built from into
-- `scans.scanners_executed` (JSONB) since migration 007. But the ASSESSMENT
-- itself — the thing every read path, the signed attestation, and the score
-- ceiling actually agree on — has never been written down anywhere a query can
-- reach without first parsing that JSON blob in application code. No column
-- named "coverage" or "gap_count" exists in this schema through migration 025.
-- REQ-SB-063 requires that gap to close: coverage must be persisted DURABLY
-- (survives the JSON shape drifting under `scanners_executed` across pipeline
-- versions) and QUERYABLY (a plain SQL predicate, not a JSON parse per row).
--
-- WHAT THIS ADDS, AND WHY BOTH FORMS.
--   coverage_assessment       JSONB   the full CoverageAssessment the pipeline
--                                     already computed for score + attestation
--                                     (scan.queue.ts:778) — persisted AS-IS, not
--                                     recomputed at write time or at read time.
--                                     Kept because gaps[] (which scanner, which
--                                     tier, which reason) is inspectable data an
--                                     operator or report may want without a second
--                                     round trip, and the top-level scalars below
--                                     would lose it.
--   coverage_evaluated        BOOLEAN plain columns for the fields REQ-SB-063
--   coverage_gap_count        INTEGER names explicitly as "what consumers filter
--   coverage_executed_count   INTEGER on" — pulled out of the JSONB so a caller
--   coverage_total_scanners   INTEGER never has to reach for ->> to write a WHERE
--                                     clause. Nullable: a NULL here (never a
--                                     zero/false) is how a row that predates this
--                                     migration, or whose write failed, is told
--                                     apart from a row that was actually assessed
--                                     and came back clean — the distinction
--                                     NFR-SB-C005 requires ("no coverage data"
--                                     must render as UNKNOWN, never as full
--                                     coverage; a false `coverage_evaluated`
--                                     would be a claim, not an absence).
--
-- IDEMPOTENCY (NFR-SB-C004). Every ALTER/CREATE below is IF NOT EXISTS; the
-- ledger insert is ON CONFLICT DO NOTHING. Re-running this file against an
-- already-migrated database is a no-op, and applying it after a fresh
-- `init.sql` (which already declares these columns — see below) is also a
-- no-op, matching the pattern migration 019/024 established for
-- `sso_sessions.updated_at`.
--
-- WHY init.sql ALSO GETS THESE COLUMNS DIRECTLY, NOT JUST THIS FILE. Migration
-- 025's header established the rule this repeats: editing only the migration
-- leaves a database bootstrapped straight from init.sql (fresh) permanently
-- different from one that ran init.sql-through-018 plus every migration
-- (migrated), until an operator remembers to run every migration by hand. Both
-- paths must describe the SAME `scans` table. That is also why migration 024
-- shipped without a self-record insert and the live ledger read 023 -> 025 for
-- days — an untracked migration cannot be audited, which is the second half of
-- what the INSERT below exists to prevent.

BEGIN;

ALTER TABLE scans ADD COLUMN IF NOT EXISTS coverage_assessment JSONB;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS coverage_evaluated BOOLEAN;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS coverage_gap_count INTEGER;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS coverage_executed_count INTEGER;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS coverage_total_scanners INTEGER;

COMMENT ON COLUMN scans.coverage_assessment IS
    'REQ-SB-063: the full CoverageAssessment (quality-score.ts) that ceilinged this scan''s score and that was signed into its attestation. Persisted verbatim from scan.queue.ts, never recomputed at write or read time (INC-E: the attested coverage and the scored coverage are one reading). NULL on rows that predate this migration.';
COMMENT ON COLUMN scans.coverage_evaluated IS
    'REQ-SB-063 / NFR-SB-C005: mirrors CoverageAssessment.evaluated. NULL (never FALSE) on a row with no recorded coverage — absence must render as unknown coverage, not as a graded failure.';
COMMENT ON COLUMN scans.coverage_gap_count IS
    'REQ-SB-063: mirrors CoverageAssessment.gapCount, pulled out of coverage_assessment for indexed/filtered queries.';
COMMENT ON COLUMN scans.coverage_executed_count IS
    'REQ-SB-063: mirrors CoverageAssessment.executedCount.';
COMMENT ON COLUMN scans.coverage_total_scanners IS
    'REQ-SB-063: mirrors CoverageAssessment.totalScanners.';

-- Partial index, not a plain one: the only real query this unlocks today is
-- "which of this project's scans currently show a coverage gap, most recent
-- first" (an ops/alerting surface, INT-002/INT-005) — gap rows are the minority
-- case, and the general "list scans for a project" path is already served by
-- existing indexes on project_id/created_at elsewhere in this schema. A
-- non-partial index on coverage_gap_count would index every row, including the
-- (expected to be common) gap_count = 0 rows no such query ever asks for.
CREATE INDEX IF NOT EXISTS idx_scans_coverage_gap
    ON scans (project_id, created_at DESC)
    WHERE coverage_gap_count > 0;

INSERT INTO schema_migrations (version, name) VALUES
    ('026', 'scan_coverage')
ON CONFLICT (version) DO NOTHING;

COMMIT;
