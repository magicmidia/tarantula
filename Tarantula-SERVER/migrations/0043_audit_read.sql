-- 01R-T9 (DEC-121): reading the audit trail.
--
-- * Three indexes for the keyset listings `ORDER BY occurred_at DESC, id DESC`: one organization,
--   the whole installation (global administrator) and one actor. The older
--   `audit_events_by_organization_time` is a prefix of the first and goes away.
-- * The trail is append-only for the runtime: it has SELECT and INSERT only (0001) and never
--   UPDATE, DELETE or TRUNCATE. Say so explicitly, so a later default privilege or a copy of an
--   old grant script cannot widen it unnoticed (`tests/audit_read.rs` proves it as the runtime).
-- Reads stay under the existing row-level security (`audit_events_read_scope`, forced): a global
-- administrator sees everything, anybody else only the organization of the transaction context.
CREATE INDEX audit_events_org_time
    ON tarantula.audit_events (organization_id, occurred_at DESC, id DESC);
CREATE INDEX audit_events_time
    ON tarantula.audit_events (occurred_at DESC, id DESC);
CREATE INDEX audit_events_actor_time
    ON tarantula.audit_events (actor_user_id, occurred_at DESC, id DESC);
DROP INDEX tarantula.audit_events_by_organization_time;

REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
    ON tarantula.audit_events FROM PUBLIC, tarantula_runtime;
