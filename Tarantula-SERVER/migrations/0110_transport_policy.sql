-- 03-T6 (DEC-038): transport policy. Telnet (cleartext) is OFF by default and is usable only when
-- BOTH the organization and the asset have switched it on explicitly. This migration stores the two
-- switches; the decision lives in one place (`transport_policy::telnet_allowed`) and the signed
-- package/job to the AGENT carries both values (the AGENT checks them again).
--
--   * `organization_transport_policy`: one row per organization, created by the first write. No
--     row means "default": `telnet_enabled = false` at revision 1 (the revision a first write must
--     name in If-Match). A stored row therefore starts at revision 2.
--   * `asset_transport_policy`: the same per asset, with a composite reference (organization, id)
--     that never crosses organizations and goes with the asset when it is purged.
--
-- Anyone who can see the organization may READ the switches (an operator needs to know why a
-- collection was refused, and the dispatcher reads them in the requester's context); only the
-- global and the organization administrators WRITE. Enabling a transport grants NO permission to
-- operate on equipment (DEC-038/DEC-074): operations keep their own grants, scope and validity.

CREATE TABLE tarantula.organization_transport_policy (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations(id),
    telnet_enabled boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE tarantula.asset_transport_policy (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    telnet_enabled boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, asset_id),
    -- A purged asset takes its policy with it; the cascade is the database's, not a policy of ours.
    FOREIGN KEY (organization_id, asset_id)
        REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE
);

-- A revision only moves forward by one (the handlers rely on it for If-Match), and the policy of a
-- deleted asset cannot be created or changed: the share lock also makes a concurrent deletion wait.
CREATE FUNCTION tarantula.organization_transport_policy_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'the policy revision only advances by one' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER organization_transport_policy_guard BEFORE UPDATE ON tarantula.organization_transport_policy
    FOR EACH ROW EXECUTE FUNCTION tarantula.organization_transport_policy_guard();

CREATE FUNCTION tarantula.asset_transport_policy_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'the policy revision only advances by one' USING ERRCODE = '42501';
    END IF;
    PERFORM 1 FROM tarantula.assets asset
    WHERE asset.organization_id = NEW.organization_id AND asset.id = NEW.asset_id
        AND asset.deleted_at IS NULL
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the asset is not available' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_transport_policy_guard BEFORE INSERT OR UPDATE ON tarantula.asset_transport_policy
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_transport_policy_guard();

ALTER TABLE tarantula.organization_transport_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.organization_transport_policy FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_transport_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_transport_policy FORCE ROW LEVEL SECURITY;

-- Reading: global administrator, or an active member of an ACTIVE organization (as the sites).
CREATE POLICY organization_transport_policy_read ON tarantula.organization_transport_policy FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = organization_transport_policy.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
    )
);
CREATE POLICY asset_transport_policy_read ON tarantula.asset_transport_policy FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = asset_transport_policy.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
    )
);
-- Writing: administrators only (the function is the one 0080 defined).
CREATE POLICY organization_transport_policy_insert ON tarantula.organization_transport_policy FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY organization_transport_policy_update ON tarantula.organization_transport_policy FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY asset_transport_policy_insert ON tarantula.asset_transport_policy FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY asset_transport_policy_update ON tarantula.asset_transport_policy FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));

REVOKE ALL ON tarantula.organization_transport_policy, tarantula.asset_transport_policy
    FROM PUBLIC, tarantula_runtime;
-- No DELETE (a switch is turned off, never removed) and no UPDATE of identity columns.
GRANT SELECT, INSERT ON tarantula.organization_transport_policy, tarantula.asset_transport_policy
    TO tarantula_runtime;
GRANT UPDATE (telnet_enabled, revision, updated_at) ON tarantula.organization_transport_policy
    TO tarantula_runtime;
GRANT UPDATE (telnet_enabled, revision, updated_at) ON tarantula.asset_transport_policy
    TO tarantula_runtime;
