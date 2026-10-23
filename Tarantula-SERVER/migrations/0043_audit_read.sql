-- 01R-T9 (DEC-121): reading the audit trail.
--
-- * Three indexes for the keyset listings `ORDER BY occurred_at DESC, id DESC`: one organization,
--   the whole installation (global administrator) and one actor. The older
--   `audit_events_by_organization_time` is a prefix of the first and goes away.
-- * Reading is decided by the database, not only by the handler. The old read policy compared the
--   row with `current_organization_id()`, a setting the handler writes from the URL, so anyone able
--   to set it could read another organization's trail. Now a non-global reader needs an ACTIVE
--   vinculo as organization administrator in an ACTIVE organization (the shape of `assets_read_scope`).
-- * Writing: a non-global actor may only append events of an organization it has (or had) a vinculo
--   with; a stranger who names an organization in the context can no longer write into its trail.
--   Any vinculo status counts on purpose: a mutation that revokes the actor's OWN vinculo (an
--   administrator leaving) writes its event after the change, in the same transaction.
--   The events without an organization keep the closed action list of 0033; the separate
--   policies of the owner's routines (0029, 0030, 0047) are untouched.
-- * The runtime may append but never choose the instant or the id of an event: INSERT is granted by
--   column, without `occurred_at` and `id`, so an event cannot be back-dated. It has no UPDATE,
--   DELETE or TRUNCATE (0001 never granted them); the REVOKE below only removes what exists today,
--   it does not stop a FUTURE GRANT: what keeps that honest is `tests/audit_read.rs`, which proves
--   the privileges as the runtime role.

CREATE INDEX audit_events_org_time
    ON tarantula.audit_events (organization_id, occurred_at DESC, id DESC);
CREATE INDEX audit_events_time
    ON tarantula.audit_events (occurred_at DESC, id DESC);
CREATE INDEX audit_events_actor_time
    ON tarantula.audit_events (actor_user_id, occurred_at DESC, id DESC);
DROP INDEX tarantula.audit_events_by_organization_time;

DROP POLICY audit_events_read_scope ON tarantula.audit_events;
CREATE POLICY audit_events_read_scope ON tarantula.audit_events FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1
            FROM tarantula.memberships membership
            JOIN tarantula.organizations organization ON organization.id = membership.organization_id
            WHERE membership.organization_id = audit_events.organization_id
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
                AND organization.status = 'active'
        )
    )
);

DROP POLICY audit_events_insert_scope ON tarantula.audit_events;
CREATE POLICY audit_events_insert_scope ON tarantula.audit_events FOR INSERT WITH CHECK (
    actor_user_id = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1
                FROM tarantula.memberships membership
                WHERE membership.organization_id = audit_events.organization_id
                    AND membership.user_id = tarantula.current_user_id()
            )
        )
        OR (organization_id IS NULL AND action IN ('auth.login', 'auth.logout', 'auth.password_changed', 'auth.totp_rotated', 'password_change.denied_remote_unavailable'))
    )
);

REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
    ON tarantula.audit_events FROM PUBLIC, tarantula_runtime;
REVOKE INSERT ON tarantula.audit_events FROM tarantula_runtime;
GRANT INSERT (actor_user_id, organization_id, action, outcome, correlation_id, details)
    ON tarantula.audit_events TO tarantula_runtime;
