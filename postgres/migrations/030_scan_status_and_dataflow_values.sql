-- Migration 030: let the CHECK constraints accept the values the code writes.
--
-- 018 (and postgres/init.sql) declared two enum-like constraints that never matched
-- the application:
--
--   chk_findings_dataflow  allowed direct | indirect | sanitized | none, while
--                          finding-enrichment.ts writes confirmed | sanitized | no_match.
--                          Any scan whose findings carried `confirmed` or `no_match`
--                          failed at the findings INSERT and ended `failed` with no
--                          findings stored.
--   chk_scans_status       lacked `queued`, so the controller's update to `queued`
--                          was refused and a scan stayed `pending` until the worker
--                          set it `running`.
--
-- The legacy dataflow values (direct, indirect, none) stay allowed: nothing writes
-- them today, but a database that holds such rows must still pass validation when
-- the constraint is re-added.
--
-- Replayable: scripts/init-all.sh applies every migration on every start. Each
-- constraint is replaced only while its definition still lacks the new value, so a
-- re-run takes no table lock and re-validates nothing.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_findings_dataflow'
          AND conrelid = 'findings'::regclass
          AND pg_get_constraintdef(oid) LIKE '%no_match%'
    ) THEN
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_dataflow;
        ALTER TABLE findings ADD CONSTRAINT chk_findings_dataflow
            CHECK (dataflow_match IS NULL OR dataflow_match IN
                   ('confirmed', 'sanitized', 'no_match', 'direct', 'indirect', 'none'));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_scans_status'
          AND conrelid = 'scans'::regclass
          AND pg_get_constraintdef(oid) LIKE '%queued%'
    ) THEN
        ALTER TABLE scans DROP CONSTRAINT IF EXISTS chk_scans_status;
        ALTER TABLE scans ADD CONSTRAINT chk_scans_status
            CHECK (status IN ('pending', 'queued', 'running', 'completed', 'failed', 'cancelled'));
    END IF;
END
$$;
