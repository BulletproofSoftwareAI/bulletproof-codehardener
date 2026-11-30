-- Migration 029: registry_credentials.name is optional
-- Required by: backend/src/controllers/registry-credentials.controller.ts
--              (createRegistryCredential's INSERT supplies no name).
--
-- 016 (and init.sql) declared `name TEXT NOT NULL` with no default, while the
-- only code that creates a registry credential has never had a name to write
-- (the API takes registry, username and password). Every
-- POST /api/v1/registry-credentials therefore failed with HTTP 500 (a NOT NULL
-- violation) on a fresh install. Nothing reads the column. Dropping the NOT
-- NULL keeps any name an existing row has and lets the API create credentials.
--
-- Idempotent: DROP NOT NULL on a nullable column is a no-op.

ALTER TABLE registry_credentials ALTER COLUMN name DROP NOT NULL;
