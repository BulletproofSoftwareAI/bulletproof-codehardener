-- Migration 027: three-state egress consent, the consent ledger, and the
-- consent state at dispatch (REQ-SB-SEC-034, REQ-SB-SEC-036).
--
-- Required by: backend/src/services/consent/consent-events.ts (the only writer),
--              backend/src/services/consent/consent-gate.ts   (the only reader),
--              backend/src/controllers/projects.controller.ts (REST create),
--              backend/src/services/mcp/{server.ts,tools/*}   (MCP create).
--
-- ============================================================================
-- WHAT THIS CLOSES
-- ============================================================================
-- `projects.llm_analysis_enabled` has been a two-valued BOOLEAN NOT NULL
-- DEFAULT FALSE since 023:55. Two-valued is not enough to satisfy RULING
-- SB-CISO-001:
--
--   Part 2 forbids a server-side default at creation. A NOT NULL DEFAULT FALSE
--   column cannot express "no answer has been given" — the default IS an
--   answer, applied silently, which is exactly the silence mission law
--   prohibits.
--   Part 3 requires the existing projects to enter an explicit `consent_pending`
--   state that renders as `not_assessed` and caps the score below 1000, rather
--   than being auto-flipped in either direction.
--
-- `attestation.ts:193` already records the consequence in the signed predicate:
-- "'not_granted' covers BOTH 'explicitly declined' and 'never asked' … the two
-- are indistinguishable in the data". This migration is what makes them
-- distinguishable.
--
-- ============================================================================
-- THE DESIGN, AND WHY THIS ONE
-- ============================================================================
-- Two shapes were available. This file takes the second and the choice is
-- load-bearing, so it is defended here rather than in a commit message.
--
--   (A) IN-PLACE WIDENING — turn `llm_analysis_enabled` itself into TEXT.
--       REJECTED. `consent-gate.ts` is the ONE place the question "may this
--       project's source leave the machine?" is answered, and it answers it with
--       `row['llm_analysis_enabled'] === true` (`:228`) over a fragment spliced
--       from `CONSENT_SELECT` (`:114`). Widening the column to TEXT makes that
--       comparison silently false for a CONSENTED project — the classifier's own
--       table already routes a non-boolean to `not_granted` (`:200`). It would
--       also break the three co-fetch sites that read the raw column key, the
--       `AttestedConsent.source` literal, and ~150 unit-test mock rows. A
--       migration whose first effect is to make every consented project read as
--       declined is not a widening, it is an outage with a schema change
--       attached.
--
--   (B) ADDITIVE TEXT PRIMITIVE + THE BOOLEAN DEMOTED TO A GENERATED READ MODEL.
--       ADOPTED.
--
--           llm_analysis_consent TEXT NOT NULL DEFAULT 'consent_pending'
--             CHECK (llm_analysis_consent IN ('granted','denied','consent_pending'))
--           llm_analysis_enabled BOOLEAN NOT NULL
--             GENERATED ALWAYS AS (llm_analysis_consent = 'granted') STORED
--
-- Three properties earn it:
--
--   1. THE GATE'S READ PATH IS BYTE-IDENTICAL. A stored generated boolean is
--      read exactly like a plain one. `CONSENT_SELECT`, `CONSENT_ROW_KEY`, the
--      `=== true` comparison, all three co-fetch queries, the signed
--      `source: 'projects.llm_analysis_enabled'` literal and every mocked row
--      keep working unchanged. Invariant H1 ("the column name appears in a code
--      position in exactly one file") survives untouched, because no consumer
--      has to learn a new column to keep deciding correctly.
--
--   2. THE BOOLEAN BECOMES PHYSICALLY UNWRITABLE. PostgreSQL rejects any
--      INSERT or UPDATE that supplies a value for a generated column. Today the
--      protection against a write path that sets consent without recording a
--      consent event is that no such write path happens to exist — a snapshot,
--      which is the precise failure mode `consent-gate.ts`'s header was written
--      about. After this migration there is exactly ONE writable consent column,
--      and REQ-SB-SEC-036's ledger is enforceable rather than merely intended.
--      A future `UPDATE projects SET llm_analysis_enabled = true` is an ERROR,
--      not a silent bypass.
--
--   3. DIVERGENCE IS NOT EXPRESSIBLE. A trigger-synced boolean can drift the
--      moment someone writes to it with the trigger disabled, replaced, or
--      ordered after another BEFORE trigger. A generated column has no state of
--      its own to drift.
--
-- ============================================================================
-- THE BACKFILL, AND WHY IT CHANGES NO BEHAVIOUR ON DAY ONE
-- ============================================================================
--   llm_analysis_enabled = TRUE   ->  'granted'
--   llm_analysis_enabled = FALSE  ->  'consent_pending'
--
-- FALSE maps to `consent_pending`, not to `denied`, because a FALSE in this
-- column is indistinguishable from "never asked" — that is the exact defect
-- `attestation.ts:193` documents, and RULING SB-CISO-001 Part 3 rules that those
-- projects be made LOUD rather than assumed to have declined. `denied` is
-- reserved for a decision an actor actually made, which from this migration
-- forward is always accompanied by a `consent_events` row.
--
-- TRUE maps to `granted` rather than being reset to pending: TRUE is an
-- affirmative value that exists in the data, and downgrading it would revoke a
-- consent the operator recorded by hand and stop analysis that is running today.
-- Part 3 governs the projects for which the answer was never asked, which in
-- this schema are exactly the FALSE ones.
--
-- The consequence worth stating: under this mapping EVERY row's generated
-- boolean equals its pre-migration value. The gate decides identically the
-- instant this lands. The new state is purely additive information, and the
-- behaviour change (a pending project rendering `not_assessed` and capping the
-- score) arrives through the score/coverage path, not through a silent flip.
--
-- ============================================================================
-- ON `DEFAULT 'consent_pending'` — IT IS NOT THE FORBIDDEN SERVER-SIDE DEFAULT
-- ============================================================================
-- REQ-SB-SEC-034 says "no server-side default may be applied" at creation. That
-- prohibition is about supplying an ANSWER nobody gave. `consent_pending` is not
-- an answer; it is the schema's way of saying no answer exists, and it is the
-- state Part 3 requires. The API boundary is where the prohibition bites:
-- `projects.controller.ts` and the MCP create paths REJECT a create that omits
-- consent (`400 CONSENT_REQUIRED` / a named MCP error) and always write an
-- explicit `granted`/`denied`. The column default therefore only ever applies to
-- rows created outside those paths — direct SQL, a fixture, a future entry point
-- that forgot — and for those rows `consent_pending` is the fail-closed, loud,
-- honest value. Changing this default to `'granted'` turns every such row into
-- manufactured consent; `consent-gate.itest.ts` pins it for that reason.
--
-- ============================================================================
-- IDEMPOTENCY (NFR-SB-C004)
-- ============================================================================
-- The whole file is one transaction. Every ALTER/CREATE is IF NOT EXISTS or
-- guarded by a catalogue probe; the ledger insert is ON CONFLICT DO NOTHING.
-- Re-running against an already-migrated database is a no-op, and running it
-- over a fresh `init.sql` (which declares this shape directly — see below) is
-- also a no-op. The generated-column swap is guarded on `is_generated` rather
-- than on column existence, because the column exists in BOTH the pre- and
-- post-migration shapes and only its generation status tells them apart.
--
-- WHY init.sql ALSO GETS ALL OF THIS DIRECTLY. Migration 025's header set the
-- rule and 026's repeated it: editing only the migration leaves a database
-- bootstrapped from init.sql permanently different from one that ran init.sql
-- plus every migration. Both paths must describe the same tables.

BEGIN;

-- ============================================================================
-- 1. The three-state consent primitive
-- ============================================================================

-- Added nullable and defaultless FIRST, so the backfill below can tell a row it
-- has already converted (non-NULL) from one it has not (NULL). Adding the column
-- WITH the default in one step would stamp every legacy row 'consent_pending'
-- including the consented ones, and the backfill would then have nothing left to
-- read the boolean into.
ALTER TABLE projects ADD COLUMN IF NOT EXISTS llm_analysis_consent TEXT;

UPDATE projects
   SET llm_analysis_consent = CASE
         WHEN llm_analysis_enabled THEN 'granted'
         ELSE 'consent_pending'
       END
 WHERE llm_analysis_consent IS NULL;

ALTER TABLE projects ALTER COLUMN llm_analysis_consent SET DEFAULT 'consent_pending';
ALTER TABLE projects ALTER COLUMN llm_analysis_consent SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'projects'::regclass
           AND conname  = 'projects_llm_analysis_consent_check'
    ) THEN
        ALTER TABLE projects ADD CONSTRAINT projects_llm_analysis_consent_check
            CHECK (llm_analysis_consent IN ('granted', 'denied', 'consent_pending'));
    END IF;
END
$$;

-- ============================================================================
-- 2. Demote the boolean to a generated read model
-- ============================================================================
-- Guarded on is_generated, not on existence: the column is present in both
-- shapes. A plain BOOLEAN cannot be converted in place (there is no
-- `ALTER COLUMN … ADD GENERATED` for stored generated columns), so the swap is a
-- DROP and re-ADD inside this transaction. That is safe precisely BECAUSE the
-- value is derived: nothing is lost, the new column is recomputed from
-- llm_analysis_consent, which step 1 populated from the very values being
-- dropped.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_name   = 'projects'
           AND column_name  = 'llm_analysis_enabled'
           AND is_generated = 'ALWAYS'
    ) THEN
        ALTER TABLE projects DROP COLUMN IF EXISTS llm_analysis_enabled;
        ALTER TABLE projects ADD COLUMN llm_analysis_enabled BOOLEAN NOT NULL
            GENERATED ALWAYS AS (llm_analysis_consent = 'granted') STORED;
    END IF;
END
$$;

-- DROP COLUMN takes the column's COMMENT with it, so migration 025's corrected
-- REQ-SB-073 disclosure has to be re-issued here or a migrated database silently
-- loses the text `\d+ projects` shows an operator. Re-issued BYTE-IDENTICAL to
-- init.sql and to 025 — `llm-disclosure.test.ts` pins those two equal, and a
-- third spelling here would make the text an operator reads depend on how their
-- database was built.
COMMENT ON COLUMN projects.llm_analysis_enabled IS 'Privacy opt-in (REQ-SB-073): FALSE means no LLM assurance stage runs. TRUE permits them, and they transmit analysis prompts to Anthropic - file paths, line numbers, finding text and the code-analysis summary. File CONTENTS are transmitted only under the direct-API transport (operator-set ANTHROPIC_API_KEY, container-side path-confined tool loop); the shipped keyless bridge transport is single-shot with no file tools and so reads no files.';

COMMENT ON COLUMN projects.llm_analysis_consent IS 'REQ-SB-SEC-034 (RULING SB-CISO-001 Parts 2 and 3): the three-state egress-consent primitive. granted | denied | consent_pending. consent_pending means NO DECISION EXISTS - it is not a declination; it renders as not_assessed and caps the quality score below 1000. Every create path must write granted or denied explicitly (omission is a named 400 / MCP error); the DEFAULT applies only to rows created outside those paths and is deliberately the fail-closed, loud value. WRITE ONLY THROUGH backend/src/services/consent/consent-events.ts - every mutation must append a consent_events row. projects.llm_analysis_enabled is GENERATED from this column and is not writable.';

-- ============================================================================
-- 3. consent_events — the append-only consent ledger (REQ-SB-SEC-036)
-- ============================================================================
-- WHAT IT IS FOR. `AttestedConsent.mechanics` is pinned at 'pre-consent-record'
-- (attestation.ts:203) because until now a consent value carried no actor, no
-- timestamp and no disclosure version, so a signed predicate could say WHAT the
-- state was and nothing about who set it, when, or against which disclosure
-- text. This table is that record.
--
-- NO FOREIGN KEY ON actor_id, DELIBERATELY. The actor may be a user id, an MCP
-- principal, or the literal 'system' for the migration event below. A typed FK
-- would force the ledger to reject the actors it most needs to record.
--
-- project_id DOES carry an FK with ON DELETE CASCADE, matching oauth_audit_log
-- (008) and 017's FK conventions: deleting a project erases its consent history
-- along with the project the history is about, which is the erasure behaviour the
-- rest of this schema already commits to.
CREATE TABLE IF NOT EXISTS consent_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    -- Who decided. 'system' only for the migration event and for states the
    -- product assigned rather than an actor chose.
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('user', 'system')),
    actor_id TEXT NOT NULL,
    -- Which surface the decision was taken on. 'dashboard' is not distinguishable
    -- from 'rest' at the API boundary (the dashboard IS a REST client), so it is
    -- deliberately absent rather than guessed at.
    entry_point TEXT NOT NULL CHECK (entry_point IN ('rest', 'mcp', 'cli', 'system')),
    -- NULL means "there was no prior state" — the project did not exist. It is
    -- not the same fact as a prior 'consent_pending', which means the project
    -- existed and had not been asked.
    prior_state TEXT CHECK (prior_state IN ('granted', 'denied', 'consent_pending')),
    new_state TEXT NOT NULL CHECK (new_state IN ('granted', 'denied', 'consent_pending')),
    -- Which version of the four REQ-SB-SEC-035 disclosures the actor was shown.
    -- A consent recorded against text that has since changed is still auditable
    -- because this names the text that was actually presented.
    disclosure_version TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_consent_events_project
    ON consent_events (project_id, occurred_at DESC);

-- APPEND-ONLY, enforced on UPDATE and NOT on DELETE — the asymmetry is
-- deliberate.
--
-- Blocking UPDATE is what "immutable" means here: a recorded decision can never
-- be rewritten, so the ledger cannot be edited to say someone consented when
-- they did not. That is the property the audit exists for.
--
-- Blocking DELETE would break `deleteProject`: the FK above cascades, a raising
-- trigger would abort the cascade, and project deletion would fail permanently.
-- Turning an audit control into an availability failure inside the delete path
-- is a worse outcome than the row being removed along with its subject. The
-- remaining guarantee is carried by two checks outside the database: the code
-- issues no UPDATE and no DELETE against this table (grep arm in
-- consent-disclosures.test.ts), and a second decision appends a second row
-- rather than mutating the first (consent-events.itest.ts).
CREATE OR REPLACE FUNCTION consent_events_reject_update()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'consent_events is append-only (REQ-SB-SEC-036): row % may not be updated', OLD.id
        USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS consent_events_append_only ON consent_events;
CREATE TRIGGER consent_events_append_only BEFORE UPDATE ON consent_events
    FOR EACH ROW EXECUTE FUNCTION consent_events_reject_update();

COMMENT ON TABLE consent_events IS 'REQ-SB-SEC-036: append-only, timestamped, actor-attributed record of every egress-consent decision. Immutable by trigger on UPDATE; removed only by cascade when its project is deleted. Written exclusively by backend/src/services/consent/consent-events.ts.';
COMMENT ON COLUMN consent_events.prior_state IS 'NULL means no prior state existed (project creation). Distinct from a prior consent_pending, which means the project existed and had not been asked.';
COMMENT ON COLUMN consent_events.disclosure_version IS 'REQ-SB-SEC-035: the version of the four consent disclosures the actor was shown when this decision was taken. See CONSENT_DISCLOSURE_VERSION in backend/src/services/consent/consent-disclosures.ts.';

-- One ledger row for the conversion itself, so the state every pre-027 project
-- now carries has a provenance record instead of appearing from nowhere. Actor
-- is 'system' and the disclosure version is the sentinel below: these projects
-- were shown no disclosure, because no decision was taken on their behalf — that
-- is the whole point of consent_pending.
--
-- Guarded so a re-run does not append a second identical batch: idempotency of an
-- append-only table cannot come from ON CONFLICT (every row is distinct by id),
-- so it comes from asking whether this migration already wrote its event for the
-- project.
INSERT INTO consent_events
    (project_id, actor_kind, actor_id, entry_point, prior_state, new_state, disclosure_version)
SELECT p.id, 'system', 'migration:027', 'system', NULL, p.llm_analysis_consent, 'none:pre-consent-record'
  FROM projects p
 WHERE NOT EXISTS (
       SELECT 1 FROM consent_events e
        WHERE e.project_id = p.id AND e.actor_id = 'migration:027'
 );

-- ============================================================================
-- 4. scans.consent_at_dispatch (REQ-SB-SEC-036, second limb)
-- ============================================================================
-- "The consent state at dispatch MUST be recorded on the scan row." Today every
-- consumer re-derives it by joining `projects` at READ time — scan.queue.ts:1021
-- and attestations.controller.ts:158 both do. A join answers "what is the
-- consent NOW", which is a different question from "what was it when this scan
-- was dispatched", and the two diverge the moment a user changes their mind. A
-- signed attestation that answers the first while claiming the second is a false
-- statement under signature.
ALTER TABLE scans ADD COLUMN IF NOT EXISTS consent_at_dispatch TEXT;

-- WHY A TRIGGER RATHER THAN A WRITE AT EACH DISPATCH SITE. There are seven
-- places that INSERT a scan row (scans.controller.ts x2, github.controller.ts x2,
-- mcp/server.ts, mcp/tools/scan-project.ts, mcp/tools/scan-targeted.ts) and
-- nothing stops an eighth. INC-H's finding on the consent gate itself was that
-- "duplication fails by OMISSION first, and omission is invisible because there
-- is nothing to diff against" — D2 was a MISSING copy, not a wrong one. A
-- trigger cannot be omitted by a dispatch path that has not been written yet.
--
-- NULL when the project cannot be read (project_id is nullable on this table).
-- NULL is "not determinable", never a claim — the same rule migration 026 applies
-- to coverage_evaluated.
CREATE OR REPLACE FUNCTION scans_capture_consent_at_dispatch()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.consent_at_dispatch IS NULL AND NEW.project_id IS NOT NULL THEN
        SELECT p.llm_analysis_consent
          INTO NEW.consent_at_dispatch
          FROM projects p
         WHERE p.id = NEW.project_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS scans_consent_at_dispatch ON scans;
CREATE TRIGGER scans_consent_at_dispatch BEFORE INSERT ON scans
    FOR EACH ROW EXECUTE FUNCTION scans_capture_consent_at_dispatch();

-- "At dispatch" has to keep meaning at dispatch. Without this, a later
-- `UPDATE scans SET …` could move the recorded value and the column would decay
-- into a second copy of the live join it exists to replace. Only a CHANGE raises;
-- every existing UPDATE on this table leaves the column unmentioned, so NEW
-- equals OLD and nothing is affected.
CREATE OR REPLACE FUNCTION scans_freeze_consent_at_dispatch()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.consent_at_dispatch IS DISTINCT FROM OLD.consent_at_dispatch THEN
        RAISE EXCEPTION 'scans.consent_at_dispatch is fixed at dispatch (REQ-SB-SEC-036): scan % may not change it from % to %',
            OLD.id, OLD.consent_at_dispatch, NEW.consent_at_dispatch
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS scans_consent_at_dispatch_frozen ON scans;
CREATE TRIGGER scans_consent_at_dispatch_frozen BEFORE UPDATE ON scans
    FOR EACH ROW EXECUTE FUNCTION scans_freeze_consent_at_dispatch();

COMMENT ON COLUMN scans.consent_at_dispatch IS 'REQ-SB-SEC-036: projects.llm_analysis_consent as it stood when this scan was dispatched, captured by the scans_consent_at_dispatch BEFORE INSERT trigger and frozen thereafter. NULL (never a state) on rows that predate migration 027 or whose project could not be read - absence is not a claim.';

INSERT INTO schema_migrations (version, name) VALUES
    ('027', 'consent_three_state')
ON CONFLICT (version) DO NOTHING;

COMMIT;
