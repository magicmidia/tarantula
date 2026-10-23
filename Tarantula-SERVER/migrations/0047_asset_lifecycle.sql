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
        AND action = 'asset.purged'
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

-- The moment of a deletion is the database's, never the client's: whoever is not the schema owner
-- (the runtime role is never the owner; the owner is the migration/maintenance role that tests and
-- operators use to simulate age) gets `clock_timestamp()` on the NULL -> not-NULL transition and on
-- insert, and cannot move a deletion time afterwards; only a restore (back to NULL) clears it.
-- Without this, an operator could backdate a deletion and have the purge remove a live asset.
CREATE FUNCTION tarantula.assets_deleted_at_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.assets'::regclass) THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.deleted_at IS NOT NULL THEN
            NEW.deleted_at := clock_timestamp();
        END IF;
    ELSIF OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL THEN
        NEW.deleted_at := clock_timestamp();
    ELSIF OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS NOT NULL
        AND NEW.deleted_at IS DISTINCT FROM OLD.deleted_at THEN
        RAISE EXCEPTION 'the time of a deletion cannot be changed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER assets_deleted_at_guard
    BEFORE INSERT OR UPDATE OF deleted_at ON tarantula.assets
    FOR EACH ROW EXECUTE FUNCTION tarantula.assets_deleted_at_guard();

-- Physically removes assets deleted longer ago than the retention, at most `batch_size` per call
-- (the caller repeats until it returns less), with what only exists because of them (status
-- schedules, status events, asset-scoped grants through their foreign key), and leaves one
-- `asset.purged` audit event per asset (id and deletion time only). Candidates are locked with
-- SKIP LOCKED first, so a purge never waits on, or removes, an asset someone is restoring. One
-- cutoff for the whole call, so the parts of one asset are always removed together. Returns how
-- many were purged.
CREATE FUNCTION tarantula.purge_deleted_assets(batch_size integer DEFAULT 500) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    retention_days integer;
    cutoff timestamptz;
    candidate record;
    organizations text[] := '{}';
    assets text[] := '{}';
    purged bigint := 0;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid purge batch size' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT settings.asset_purge_after_days INTO retention_days
    FROM tarantula.inventory_settings settings WHERE settings.singleton;
    IF retention_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    -- A fixed number of seconds: calendar days would shift with the session time zone.
    cutoff := clock_timestamp() - make_interval(secs => retention_days::double precision * 86400);

    FOR candidate IN
        SELECT asset.organization_id, asset.id
        FROM tarantula.assets asset
        WHERE asset.deleted_at IS NOT NULL AND asset.deleted_at <= cutoff
        ORDER BY asset.deleted_at, asset.id
        LIMIT batch_size
        FOR UPDATE SKIP LOCKED
    LOOP
        organizations := organizations || candidate.organization_id;
        assets := assets || candidate.id;
    END LOOP;

    IF cardinality(assets) > 0 THEN
        DELETE FROM tarantula.agent_status_schedules schedule
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE schedule.organization_id = picked.organization_id AND schedule.asset_id = picked.asset_id;
        DELETE FROM tarantula.agent_asset_status_events status_event
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE status_event.organization_id = picked.organization_id AND status_event.asset_id = picked.asset_id;
        WITH gone AS (
            DELETE FROM tarantula.assets asset
            USING unnest(organizations, assets) AS picked(organization_id, asset_id)
            WHERE asset.organization_id = picked.organization_id AND asset.id = picked.asset_id
                AND asset.deleted_at IS NOT NULL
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
    END IF;

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN purged;
END
$$;
REVOKE ALL ON FUNCTION tarantula.purge_deleted_assets(integer) FROM PUBLIC;
-- The runtime role keeps EXECUTE because no scheduler or maintenance role exists yet and the future
-- purge job will run inside the SERVER process. That is safe only because of the guard trigger
-- above: with it, nothing the runtime role does can make a deletion older than it is, so a call
-- removes exactly what is past the retention. Moving it to a maintenance role is a later hardening.
GRANT EXECUTE ON FUNCTION tarantula.purge_deleted_assets(integer) TO tarantula_runtime;
