-- 01R-T6 (DEC-119 proposal in the roadmap): sites become an entity of the organization instead of
-- free text on every asset. Expand step: `assets.site_id` points at the new table; the legacy
-- `assets.site` text column stays untouched (no data is lost, a later contract migration may drop it
-- once nothing reads it) but the application no longer reads or writes it.

CREATE TABLE tarantula.sites (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    name text NOT NULL
        CHECK (char_length(name) BETWEEN 1 AND 160 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    description text CHECK (description IS NULL OR (char_length(description) <= 500 AND description !~ '[[:cntrl:]]')),
    -- Optional networks of the site (for discovery scopes later); canonical CIDR, no host bits.
    cidrs cidr[] NOT NULL DEFAULT '{}' CHECK (cardinality(cidrs) <= 32),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Composite reference target: assets and grants name a site only within their organization.
    UNIQUE (organization_id, id)
);

CREATE UNIQUE INDEX sites_name_per_organization ON tarantula.sites (organization_id, lower(name));
CREATE INDEX sites_org_name_id ON tarantula.sites (organization_id, lower(name), id);

ALTER TABLE tarantula.sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.sites FORCE ROW LEVEL SECURITY;

-- Reading follows the inventory: any active member of an active organization.
CREATE POLICY sites_read ON tarantula.sites FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = sites.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
    )
);
-- Writing is an administrator's: global, or an active organization administrator.
CREATE POLICY sites_insert ON tarantula.sites FOR INSERT WITH CHECK (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = sites.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);
CREATE POLICY sites_update ON tarantula.sites FOR UPDATE USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = sites.organization_id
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
            WHERE organization.id = sites.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);
CREATE POLICY sites_delete ON tarantula.sites FOR DELETE USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = sites.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);
GRANT SELECT, INSERT, UPDATE, DELETE ON tarantula.sites TO tarantula_runtime;

ALTER TABLE tarantula.assets ADD COLUMN site_id text;
ALTER TABLE tarantula.assets
    ADD CONSTRAINT assets_site_in_organization
    FOREIGN KEY (organization_id, site_id) REFERENCES tarantula.sites (organization_id, id);
CREATE INDEX assets_by_site ON tarantula.assets (organization_id, site_id) WHERE site_id IS NOT NULL;

-- The site scope of an operator grant (0045 left the column without its reference). Deleting a site
-- takes its ended or revoked grants with it (the audit trail keeps their events); the application
-- refuses the deletion while a grant that is still usable points at it.
ALTER TABLE tarantula.operator_grants
    ADD CONSTRAINT operator_grants_site_in_organization
    FOREIGN KEY (organization_id, scope_site_id) REFERENCES tarantula.sites (organization_id, id)
    ON DELETE CASCADE;

-- BACKFILL (idempotent: sites are created with ON CONFLICT DO NOTHING and assets are linked only
-- while they have no site yet, so running it again changes nothing). One site per organization and
-- per distinct text compared without case or surrounding blanks; the spelling kept is the most
-- used one, ties broken alphabetically. Blank texts create nothing. The migration owner is bound by
-- the FORCE RLS policies, so it raises the global context for this transaction.
SELECT set_config('tarantula.global_administrator', 'true', true);

WITH spellings AS (
    SELECT organization_id, btrim(site) AS name, count(*) AS uses
    FROM tarantula.assets
    WHERE site IS NOT NULL AND btrim(site) <> ''
    GROUP BY organization_id, btrim(site)
), ranked AS (
    SELECT organization_id, name,
           row_number() OVER (PARTITION BY organization_id, lower(name) ORDER BY uses DESC, name) AS position
    FROM spellings
)
INSERT INTO tarantula.sites (organization_id, name)
SELECT organization_id, name FROM ranked WHERE position = 1
ON CONFLICT DO NOTHING;

UPDATE tarantula.assets AS asset
SET site_id = site.id
FROM tarantula.sites AS site
WHERE asset.site_id IS NULL
    AND asset.site IS NOT NULL
    AND btrim(asset.site) <> ''
    AND site.organization_id = asset.organization_id
    AND lower(site.name) = lower(btrim(asset.site));
