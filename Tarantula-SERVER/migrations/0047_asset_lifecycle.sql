-- 01R-T7 (DEC-075, P-11): logical deletion of assets, restore, listing filters and the physical
-- purge. A deleted asset keeps its row (history, schedules, grants) but disappears from every
-- listing, summary and lookup; its hostname becomes free; after the configured retention
-- (90 days by default) `purge_deleted_assets()` removes it for good.

ALTER TABLE tarantula.assets
    ADD COLUMN deleted_at timestamptz,
    ADD COLUMN deleted_by text REFERENCES tarantula.users(id),
    ADD CONSTRAINT assets_deleted_pair CHECK ((deleted_at IS NULL) = (deleted_by IS NULL)),
    -- DEC-075: only a decommissioned asset can be deleted, and a deleted one cannot be reactivated
    -- without first being restored.
    ADD CONSTRAINT assets_deleted_only_if_decommissioned CHECK (deleted_at IS NULL OR status = 'decommissioned');

-- The hostname is unique among LIVE assets only, so a deleted asset's name can be reused; a restore
-- that would collide with a live asset is refused by this same index.
DROP INDEX tarantula.assets_hostname_per_organization;
CREATE UNIQUE INDEX assets_hostname_per_organization
    ON tarantula.assets (organization_id, lower(hostname)) WHERE deleted_at IS NULL;
DROP INDEX tarantula.assets_org_hostname_id;
CREATE INDEX assets_org_hostname_id
    ON tarantula.assets (organization_id, lower(hostname), id) WHERE deleted_at IS NULL;
CREATE INDEX assets_org_vendor_id
    ON tarantula.assets (organization_id, lower(COALESCE(vendor, '')), id) WHERE deleted_at IS NULL;
CREATE INDEX assets_org_updated_id
    ON tarantula.assets (organization_id, updated_at, id) WHERE deleted_at IS NULL;
CREATE INDEX assets_tags_search ON tarantula.assets USING gin (tags jsonb_path_ops) WHERE deleted_at IS NULL;
CREATE INDEX assets_deleted_by_age ON tarantula.assets (deleted_at, organization_id, id) WHERE deleted_at IS NOT NULL;

-- Retention parameter of the purge (P-11). One row; no runtime privilege: only the owner-run
-- routine below reads it. Changed by SQL until the instance settings API grows this field.
CREATE TABLE tarantula.inventory_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    asset_purge_after_days integer NOT NULL DEFAULT 90 CHECK (asset_purge_after_days BETWEEN 1 AND 3650),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE POLICY inventory_settings_owner_role ON tarantula.inventory_settings
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.inventory_settings'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.inventory_settings'::regclass));
ALTER TABLE tarantula.inventory_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.inventory_settings FORCE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.inventory_settings FROM PUBLIC, tarantula_runtime;
INSERT INTO tarantula.inventory_settings (singleton) VALUES (true);

-- The purge runs as the table owner (SECURITY DEFINER) and is bound by FORCE RLS like everything
-- else, so each thing it must delete gets an owner-only policy; the runtime role has no DELETE
-- privilege on any of them and cannot reach these policies.
CREATE POLICY assets_purge_owner_role ON tarantula.assets FOR DELETE
    USING (
        deleted_at IS NOT NULL
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.assets'::regclass)
    );
CREATE POLICY agent_status_schedules_purge_owner_role ON tarantula.agent_status_schedules FOR DELETE
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_status_schedules'::regclass));
-- The purge is a system action without a user: its audit rows have no actor, and only the owner
-- (never the runtime role) may write such a row.
CREATE POLICY audit_events_insert_system_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

-- Physically removes assets deleted longer ago than the retention, with what only exists because of
-- them (status schedules, status events, asset-scoped grants through their foreign key) and leaves
-- one `asset.purged` audit event per asset (id and deletion time only). Returns how many were
-- purged. One cutoff for the whole call, so the parts of one asset are always removed together.
CREATE FUNCTION tarantula.purge_deleted_assets() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    retention_days integer;
    cutoff timestamptz;
    purged bigint;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT settings.asset_purge_after_days INTO retention_days
    FROM tarantula.inventory_settings settings WHERE settings.singleton;
    IF retention_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    cutoff := clock_timestamp() - make_interval(days => retention_days);

    DELETE FROM tarantula.agent_status_schedules schedule
    USING tarantula.assets asset
    WHERE asset.organization_id = schedule.organization_id
        AND asset.id = schedule.asset_id
        AND asset.deleted_at IS NOT NULL AND asset.deleted_at <= cutoff;
    DELETE FROM tarantula.agent_asset_status_events status_event
    USING tarantula.assets asset
    WHERE asset.organization_id = status_event.organization_id
        AND asset.id = status_event.asset_id
        AND asset.deleted_at IS NOT NULL AND asset.deleted_at <= cutoff;
    WITH gone AS (
        DELETE FROM tarantula.assets asset
        WHERE asset.deleted_at IS NOT NULL AND asset.deleted_at <= cutoff
        RETURNING asset.organization_id, asset.id, asset.deleted_at
    ), audited AS (
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        SELECT NULL, gone.organization_id, 'asset.purged', 'completed', gen_random_uuid()::text,
               jsonb_build_object('asset_id', gone.id,
                                  'deleted_at_unix_seconds', floor(extract(epoch FROM gone.deleted_at))::bigint,
                                  'retention_days', retention_days)
        FROM gone
        RETURNING 1
    )
    SELECT count(*) INTO purged FROM gone;

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN purged;
END
$$;
REVOKE ALL ON FUNCTION tarantula.purge_deleted_assets() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.purge_deleted_assets() TO tarantula_runtime;
