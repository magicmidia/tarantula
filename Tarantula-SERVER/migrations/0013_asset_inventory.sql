CREATE TABLE tarantula.assets (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    hostname text NOT NULL CHECK (length(hostname) BETWEEN 1 AND 253),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 120),
    management_ip text,
    vendor text,
    platform text,
    model text,
    serial_number text,
    os_version text,
    site text,
    rack text,
    tenant text,
    asset_role text,
    environment text,
    criticality text,
    status text NOT NULL DEFAULT 'planned'
        CHECK (status IN ('planned', 'active', 'maintenance', 'decommissioning', 'decommissioned')),
    tags jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(tags) = 'array'),
    custom_fields jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(custom_fields) = 'object'),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX assets_hostname_per_organization
    ON tarantula.assets (organization_id, lower(hostname));
CREATE INDEX assets_org_hostname_id
    ON tarantula.assets (organization_id, lower(hostname), id);

ALTER TABLE tarantula.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.assets FORCE ROW LEVEL SECURITY;
CREATE POLICY assets_read_scope ON tarantula.assets FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = assets.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
    )
);
CREATE POLICY assets_insert_scope ON tarantula.assets FOR INSERT WITH CHECK (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = assets.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role IN ('organization_administrator', 'operator')
        )
    )
);
CREATE POLICY assets_update_scope ON tarantula.assets FOR UPDATE USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = assets.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role IN ('organization_administrator', 'operator')
        )
    )
) WITH CHECK (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = assets.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role IN ('organization_administrator', 'operator')
        )
    )
);
GRANT SELECT, INSERT, UPDATE ON tarantula.assets TO tarantula_runtime;
