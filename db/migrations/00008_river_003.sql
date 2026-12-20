-- +goose Up
-- River queue schema, github.com/riverqueue/river v0.51.3 main migration 3 (goose migration 8).
-- River's tables are the named org_id exception after goose_db_version; job args carry org.
-- RIVER_SCHEMA_BEGIN
ALTER TABLE river_job ALTER COLUMN tags SET DEFAULT '{}';
UPDATE river_job SET tags = '{}' WHERE tags IS NULL;
ALTER TABLE river_job ALTER COLUMN tags SET NOT NULL;

-- RIVER_SCHEMA_END
INSERT INTO public.river_migration (version) VALUES (3);

-- +goose Down
SELECT 1;
