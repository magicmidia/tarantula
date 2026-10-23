-- Disposable OND-00 schema. No product migration is implied.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tarantula_ond00_runtime') THEN
    CREATE ROLE tarantula_ond00_runtime NOLOGIN NOBYPASSRLS;
  END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS tarantula_ond00;
GRANT USAGE ON SCHEMA tarantula_ond00 TO tarantula_ond00_runtime;

CREATE TABLE IF NOT EXISTS tarantula_ond00.records (
  organization_id text NOT NULL,
  event_id text NOT NULL,
  object_hash text NOT NULL,
  PRIMARY KEY (organization_id, event_id)
);
CREATE TABLE IF NOT EXISTS tarantula_ond00.outbox (
  organization_id text NOT NULL,
  event_id text NOT NULL,
  published boolean NOT NULL DEFAULT false,
  PRIMARY KEY (organization_id, event_id),
  FOREIGN KEY (organization_id, event_id)
    REFERENCES tarantula_ond00.records (organization_id, event_id)
);
CREATE TABLE IF NOT EXISTS tarantula_ond00.effects (
  organization_id text NOT NULL,
  event_id text NOT NULL,
  PRIMARY KEY (organization_id, event_id),
  FOREIGN KEY (organization_id, event_id)
    REFERENCES tarantula_ond00.records (organization_id, event_id)
);
CREATE TABLE IF NOT EXISTS tarantula_ond00.child_refs (
  organization_id text NOT NULL,
  event_id text NOT NULL,
  PRIMARY KEY (organization_id, event_id),
  FOREIGN KEY (organization_id, event_id)
    REFERENCES tarantula_ond00.records (organization_id, event_id)
);

ALTER TABLE tarantula_ond00.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula_ond00.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula_ond00.effects ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula_ond00.child_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula_ond00.records FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula_ond00.outbox FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula_ond00.effects FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula_ond00.child_refs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS organization_scope ON tarantula_ond00.records;
DROP POLICY IF EXISTS organization_scope ON tarantula_ond00.outbox;
DROP POLICY IF EXISTS organization_scope ON tarantula_ond00.effects;
DROP POLICY IF EXISTS organization_scope ON tarantula_ond00.child_refs;
CREATE POLICY organization_scope ON tarantula_ond00.records
  USING (organization_id = nullif(current_setting('tarantula.organization_id', true), ''))
  WITH CHECK (organization_id = nullif(current_setting('tarantula.organization_id', true), ''));
CREATE POLICY organization_scope ON tarantula_ond00.outbox
  USING (organization_id = nullif(current_setting('tarantula.organization_id', true), ''))
  WITH CHECK (organization_id = nullif(current_setting('tarantula.organization_id', true), ''));
CREATE POLICY organization_scope ON tarantula_ond00.effects
  USING (organization_id = nullif(current_setting('tarantula.organization_id', true), ''))
  WITH CHECK (organization_id = nullif(current_setting('tarantula.organization_id', true), ''));
CREATE POLICY organization_scope ON tarantula_ond00.child_refs
  USING (organization_id = nullif(current_setting('tarantula.organization_id', true), ''))
  WITH CHECK (organization_id = nullif(current_setting('tarantula.organization_id', true), ''));

GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA tarantula_ond00 TO tarantula_ond00_runtime;
