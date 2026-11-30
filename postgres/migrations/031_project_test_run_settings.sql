-- Migration 031: a project's own settings for the steps that run its Python tests.
--
-- Owner ruling 2026-11-29 (scanner failures of the 0.2.2 full scans, decisions 2 and 6):
--
--   python_test_extras      extras a test run (pytest, mutmut, hypothesis) installs in
--                           addition to test, tests, testing, dev. Stored as the names
--                           joined by commas: each name is PEP 508's identifier
--                           (letters, digits, and . _ - inside), 1-64 characters, at
--                           most 8 names, so no name can hold a comma. NULL: none.
--   pytest_timeout_seconds  pytest's step limit, 60-1800 s. NULL: the default, 600 s.
--                           The pipeline's limit for pytest is this plus 120 s.
--
-- The same bounds are checked by the API (projects.controller.ts) and where the values
-- are used (backend/src/services/scanners/test-run-settings.ts).
--
-- Replayable: scripts/init-all.sh applies every migration on every start. The columns
-- are added only when missing and each constraint only when it does not exist, so a
-- re-run changes nothing.

ALTER TABLE projects ADD COLUMN IF NOT EXISTS python_test_extras TEXT;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS pytest_timeout_seconds INTEGER;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_projects_python_test_extras' AND conrelid = 'projects'::regclass
    ) THEN
        ALTER TABLE projects ADD CONSTRAINT chk_projects_python_test_extras
            CHECK (python_test_extras IS NULL OR python_test_extras ~
                '^[A-Za-z0-9]([A-Za-z0-9._-]{0,62}[A-Za-z0-9])?(,[A-Za-z0-9]([A-Za-z0-9._-]{0,62}[A-Za-z0-9])?){0,7}$');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_projects_pytest_timeout_seconds' AND conrelid = 'projects'::regclass
    ) THEN
        ALTER TABLE projects ADD CONSTRAINT chk_projects_pytest_timeout_seconds
            CHECK (pytest_timeout_seconds IS NULL OR pytest_timeout_seconds BETWEEN 60 AND 1800);
    END IF;
END
$$;

COMMENT ON COLUMN projects.python_test_extras IS 'Extras a Python test run installs besides test,tests,testing,dev: PEP 508 names joined by commas, at most 8. NULL: none.';
COMMENT ON COLUMN projects.pytest_timeout_seconds IS 'pytest step limit in seconds (60-1800). NULL: the default, 600.';
