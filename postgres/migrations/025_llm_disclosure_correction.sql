-- Migration 025: correct the llm_analysis_enabled disclosure comment (REQ-SB-073)
-- Required by: REQ-SB-073 -- "Once the transport no longer transmits source from
--              the product (REQ-SB-001/002), the consent-gate semantics MUST be
--              re-described to match what actually happens. Documentation and the
--              migration comment MUST NOT assert a transmission that no longer
--              occurs."
--
-- DOCUMENTATION ONLY. This migration changes NO default, NO column type, and NO
-- row. REQ-SB-073 states explicitly that it owns no default change (BRD §7 owns
-- that decision). The only thing that moves is the text an operator reads from
-- `\d+ projects`.
--
-- WHY A NEW MIGRATION RATHER THAN AN EDIT TO 023. Migration 023 has been applied.
-- Editing its COMMENT statement in place would correct the text only for
-- databases built after the edit; every already-migrated database would keep the
-- superseded comment while the file claimed otherwise. Re-issuing the comment
-- here converges both paths, and `COMMENT ON` is idempotent, so re-running is
-- safe.
--
-- WHAT CHANGED IN THE PRODUCT, AND WHY THE OLD TEXT IS NOW WRONG. The old comment
-- read "project source may be transmitted to Anthropic for LLM assurance
-- scanning". Under the shipped configuration that over-states what happens:
-- `ANTHROPIC_API_KEY` is pinned to "" in docker-compose and the LLM stages route
-- over the host `claude` bridge (INC-Q reading (alpha), `llm-agent.ts:1658`). That
-- transport is SINGLE-SHOT and is given no file tools, so the model reads no files
-- and no file contents leave the container on it. What does leave is the prompt:
-- instructions plus metadata -- file paths, line numbers, CWE ids, scanner titles
-- and descriptions, and the CA-001..CA-010 code-analysis summary.
--
-- The old text was not merely imprecise, it pointed at the wrong transport. It is
-- also worth being exact about what the new text does NOT claim: it does not claim
-- nothing derived from source is transmitted. Scanner-authored descriptions can
-- quote fragments of the cited line, and the code-analysis summary carries
-- identifiers and source->sink locations. "No file contents are read or attached"
-- is the honest boundary; "no source-derived text" would be false.

BEGIN;

COMMENT ON COLUMN projects.llm_analysis_enabled IS 'Privacy opt-in (REQ-SB-073): FALSE means no LLM assurance stage runs. TRUE permits them, and they transmit analysis prompts to Anthropic - file paths, line numbers, finding text and the code-analysis summary. File CONTENTS are transmitted only under the direct-API transport (operator-set ANTHROPIC_API_KEY, container-side path-confined tool loop); the shipped keyless bridge transport is single-shot with no file tools and so reads no files.';

INSERT INTO schema_migrations (version, name) VALUES
    ('025', 'llm_disclosure_correction')
ON CONFLICT (version) DO NOTHING;

COMMIT;
