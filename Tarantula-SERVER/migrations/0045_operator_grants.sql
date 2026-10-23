-- 01R-T5 (DEC-074/075, P-10): explicit, scoped, time-boxed permissions of operators. Roles alone
-- never let an operator delete an asset or run collection, discovery, terminal or changes; an
-- administrator grants each one with a scope and a mandatory end. The SERVER evaluates them on every
-- request (`authorization::require`); nothing here is a cache of a decision.

-- Per-organization ceilings. The installation ceiling (90 days) is the CHECK below and
-- `operator_grants.rs`; an organization may only lower it, never raise it (P-10).
CREATE TABLE tarantula.operator_grant_limits (
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    capability text NOT NULL
        CHECK (capability IN ('asset.delete', 'collection.run', 'discovery.run', 'terminal.open', 'change.apply')),
    max_seconds bigint NOT NULL CHECK (max_seconds BETWEEN 60 AND 7776000),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_by text NOT NULL REFERENCES tarantula.users(id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, capability)
);

CREATE TABLE tarantula.operator_grants (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    user_id text NOT NULL REFERENCES tarantula.users(id),
    capability text NOT NULL
        CHECK (capability IN ('asset.delete', 'collection.run', 'discovery.run', 'terminal.open', 'change.apply')),
    scope_kind text NOT NULL CHECK (scope_kind IN ('organization', 'site', 'tag', 'asset')),
    -- scope_site_id gets its foreign key together with the sites table (0046).
    scope_site_id text,
    scope_tag text CHECK (scope_tag IS NULL OR char_length(scope_tag) BETWEEN 1 AND 64),
    scope_asset_id text,
    valid_from timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    granted_by text NOT NULL REFERENCES tarantula.users(id),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revoked_at timestamptz,
    revoked_by text REFERENCES tarantula.users(id),
    revoked_cause text CHECK (revoked_cause IN ('administrator', 'membership_changed')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- The validity is mandatory and bounded by the installation ceiling (P-10): 90 days.
    CHECK (valid_until > valid_from AND valid_until <= valid_from + interval '7776000 seconds'),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    CHECK ((status = 'revoked') = (revoked_cause IS NOT NULL)),
    CHECK (
        (scope_kind = 'organization' AND scope_site_id IS NULL AND scope_tag IS NULL AND scope_asset_id IS NULL)
        OR (scope_kind = 'site' AND scope_site_id IS NOT NULL AND scope_tag IS NULL AND scope_asset_id IS NULL)
        OR (scope_kind = 'tag' AND scope_tag IS NOT NULL AND scope_site_id IS NULL AND scope_asset_id IS NULL)
        OR (scope_kind = 'asset' AND scope_asset_id IS NOT NULL AND scope_site_id IS NULL AND scope_tag IS NULL)
    ),
    -- A grant belongs to a vinculo of the same organization, and an asset scope to an asset of it.
    -- Purging an asset removes the grants that pointed at it.
    FOREIGN KEY (organization_id, user_id)
        REFERENCES tarantula.memberships(organization_id, user_id),
    FOREIGN KEY (organization_id, scope_asset_id)
        REFERENCES tarantula.assets(organization_id, id) ON DELETE CASCADE
);

CREATE INDEX operator_grants_effective
    ON tarantula.operator_grants (organization_id, user_id, capability, valid_until)
    WHERE status = 'active';
CREATE INDEX operator_grants_by_organization
    ON tarantula.operator_grants (organization_id, created_at DESC, id DESC);
CREATE INDEX operator_grants_by_user
    ON tarantula.operator_grants (user_id, created_at DESC, id DESC);

ALTER TABLE tarantula.operator_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.operator_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.operator_grant_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.operator_grant_limits FORCE ROW LEVEL SECURITY;

-- Reading: the global administrator, the grantee (own grants, across organizations: "what may I
-- do?") and an active administrator of an active organization (its own context only).
CREATE POLICY operator_grants_read ON tarantula.operator_grants FOR SELECT USING (
    tarantula.is_global_administrator()
    OR user_id = tarantula.current_user_id()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = operator_grants.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);
-- Writing: only global administrators and active administrators of an active organization, and a
-- new grant always records the real session user as its grantor.
CREATE POLICY operator_grants_insert ON tarantula.operator_grants FOR INSERT WITH CHECK (
    granted_by = tarantula.current_user_id()
    -- Nobody grants to themself, not even a global administrator (segregation of duties).
    AND user_id <> tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = operator_grants.organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
            )
        )
    )
);
CREATE POLICY operator_grants_update ON tarantula.operator_grants FOR UPDATE USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = operator_grants.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
) WITH CHECK (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = operator_grants.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);

CREATE POLICY operator_grant_limits_read ON tarantula.operator_grant_limits FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = operator_grant_limits.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);
CREATE POLICY operator_grant_limits_insert ON tarantula.operator_grant_limits FOR INSERT WITH CHECK (
    updated_by = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = operator_grant_limits.organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
            )
        )
    )
);
CREATE POLICY operator_grant_limits_update ON tarantula.operator_grant_limits FOR UPDATE USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = operator_grant_limits.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
) WITH CHECK (
    updated_by = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = operator_grant_limits.organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
            )
        )
    )
);

-- The runtime role may change only what a grant legitimately changes after creation: its end, its
-- reason and its revocation. Holder, organization, capability, scope, start and grantor never move
-- (a trigger repeats the rule below).
GRANT SELECT, INSERT ON tarantula.operator_grants TO tarantula_runtime;
GRANT UPDATE (valid_until, reason, status, revoked_at, revoked_by, revoked_cause, revision, updated_at)
    ON tarantula.operator_grants TO tarantula_runtime;
GRANT SELECT, INSERT, UPDATE ON tarantula.operator_grant_limits TO tarantula_runtime;

-- "Does not survive": when an active operator vinculo is revoked or stops being an operator, every
-- grant it carried is revoked for good (cause `membership_changed`). Reactivating the vinculo later
-- is a new decision of an administrator and starts with no grants. Suspensions of the user or of the
-- organization are temporary and are handled on every request instead (the grant waits).
CREATE FUNCTION tarantula.revoke_operator_grants_of_lost_membership() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.operator_grants
    SET status = 'revoked',
        revoked_at = clock_timestamp(),
        revoked_cause = 'membership_changed',
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE organization_id = NEW.organization_id
        AND user_id = NEW.user_id
        AND status = 'active';
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.revoke_operator_grants_of_lost_membership() FROM PUBLIC;

CREATE TRIGGER memberships_revoke_operator_grants
    AFTER UPDATE OF role, status ON tarantula.memberships
    FOR EACH ROW
    WHEN (OLD.role = 'operator' AND OLD.status = 'active' AND (NEW.role <> 'operator' OR NEW.status <> 'active'))
    EXECUTE FUNCTION tarantula.revoke_operator_grants_of_lost_membership();

-- What identifies and scopes a grant is frozen for every login except the schema owner (the
-- migration/maintenance role, which the runtime never is). The column privileges above already
-- refuse the runtime role; this trigger keeps the rule if a privilege is ever widened by mistake.
CREATE FUNCTION tarantula.operator_grants_freeze() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operator_grants'::regclass) THEN
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
        OR NEW.user_id IS DISTINCT FROM OLD.user_id
        OR NEW.capability IS DISTINCT FROM OLD.capability
        OR NEW.scope_kind IS DISTINCT FROM OLD.scope_kind
        OR NEW.scope_site_id IS DISTINCT FROM OLD.scope_site_id
        OR NEW.scope_tag IS DISTINCT FROM OLD.scope_tag
        OR NEW.scope_asset_id IS DISTINCT FROM OLD.scope_asset_id
        OR NEW.valid_from IS DISTINCT FROM OLD.valid_from
        OR NEW.granted_by IS DISTINCT FROM OLD.granted_by
        OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'the holder, scope, capability and start of an operator grant are immutable'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operator_grants_freeze
    BEFORE UPDATE ON tarantula.operator_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.operator_grants_freeze();

-- A destructive action holds a share lock on the grant that authorized it until it commits, so a
-- concurrent revocation (an UPDATE) waits for the action instead of racing it. A function, because
-- a lock needs UPDATE visibility that an operator's own session does not have under RLS. Only the
-- caller's own active grants can be locked. It returns the locked row's capability, scope and window
-- (no row when it is not the caller's, or not active) so the caller decides again on what it holds,
-- with its own clock. Locking order of the whole system: the asset row first, the grant second.
CREATE FUNCTION tarantula.lock_operator_grant(target_grant_id text)
RETURNS TABLE(capability text, scope_kind text, scope_site_id text, scope_tag text, scope_asset_id text,
              valid_from_unix_seconds bigint, valid_until_unix_seconds bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
        SELECT grant_row.capability, grant_row.scope_kind, grant_row.scope_site_id, grant_row.scope_tag,
               grant_row.scope_asset_id,
               ceil(extract(epoch FROM grant_row.valid_from))::bigint,
               floor(extract(epoch FROM grant_row.valid_until))::bigint
        FROM tarantula.operator_grants grant_row
        WHERE grant_row.id = target_grant_id
            AND grant_row.user_id = tarantula.current_user_id()
            AND grant_row.status = 'active'
        FOR SHARE;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN;
END
$$;
REVOKE ALL ON FUNCTION tarantula.lock_operator_grant(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.lock_operator_grant(text) TO tarantula_runtime;
