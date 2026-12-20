-- +goose Up
-- River queue schema, github.com/riverqueue/river v0.51.3 main migration 1 (goose migration 6).
-- River's tables are the named org_id exception after goose_db_version; job args carry org.
-- RIVER_SCHEMA_BEGIN
CREATE TABLE river_migration(
  id bigserial PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  version bigint NOT NULL,
  CONSTRAINT version CHECK (version >= 1)
);

CREATE UNIQUE INDEX ON river_migration USING btree(version);
-- RIVER_SCHEMA_END

INSERT INTO public.river_migration (version) VALUES (1);

-- +goose Down
SELECT 1;
