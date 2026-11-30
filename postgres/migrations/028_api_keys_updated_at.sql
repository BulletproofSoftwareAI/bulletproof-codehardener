-- Migration 028: api_keys.updated_at
-- Required by: backend/src/controllers/api-keys.controller.ts (getApiKey reads it;
--              updateApiKey and regenerateApiKey write it).
--
-- The controller has always read and written api_keys.updated_at, but no schema
-- ever created it (init.sql's api_keys has created_at only). Against the shipped
-- schema GET /api/v1/api-keys/:id, PATCH /api/v1/api-keys/:id and
-- POST /api/v1/api-keys/:id/regenerate therefore all failed with HTTP 500
-- ("column \"updated_at\" of relation \"api_keys\" does not exist").
--
-- Idempotent: init.sql now declares the column for fresh installs, and
-- scripts/init-all.sh applies every migration on every start, so each statement
-- is a no-op when the column and trigger already exist. Existing rows get
-- updated_at = created_at (the best value available), not the migration time.

ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE;
UPDATE api_keys SET updated_at = COALESCE(created_at, NOW()) WHERE updated_at IS NULL;
ALTER TABLE api_keys ALTER COLUMN updated_at SET DEFAULT NOW();
ALTER TABLE api_keys ALTER COLUMN updated_at SET NOT NULL;

DROP TRIGGER IF EXISTS update_api_keys_updated_at ON api_keys;
CREATE TRIGGER update_api_keys_updated_at BEFORE UPDATE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
