ALTER TABLE tarantula.assets
    ADD COLUMN observed_status_at timestamptz;

ALTER TABLE tarantula.assets
    ADD CONSTRAINT assets_organization_id_unique UNIQUE (organization_id, id);

CREATE TABLE tarantula.agent_asset_status_events (
    organization_id text NOT NULL,
    event_id bytea NOT NULL,
    asset_id text NOT NULL,
    status text NOT NULL CHECK (status IN (
        'reachable', 'unreachable', 'degraded', 'auth_failed', 'collection_failed'
    )),
    committed_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, event_id),
    FOREIGN KEY (organization_id, event_id)
        REFERENCES tarantula.agent_event_receipts(organization_id, event_id)
        ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, asset_id)
        REFERENCES tarantula.assets(organization_id, id)
        ON DELETE RESTRICT
);

ALTER TABLE tarantula.agent_asset_status_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_asset_status_events FORCE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.agent_asset_status_events FROM PUBLIC, tarantula_runtime;

CREATE FUNCTION tarantula.apply_agent_asset_status(
    target_agent_id bytea,
    target_organization_id text,
    target_event_id bytea,
    target_asset_id text,
    target_status text
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    receipt tarantula.agent_event_receipts%ROWTYPE;
    prior tarantula.agent_asset_status_events%ROWTYPE;
BEGIN
    IF target_status NOT IN (
        'reachable', 'unreachable', 'degraded', 'auth_failed', 'collection_failed'
    ) THEN
        RAISE EXCEPTION 'invalid observed asset status' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO receipt
    FROM tarantula.agent_event_receipts AS stored
    WHERE stored.organization_id = target_organization_id
        AND stored.event_id = target_event_id
        AND stored.agent_instance_id = target_agent_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'status event has no matching durable receipt' USING ERRCODE = 'PTA04';
    END IF;

    PERFORM 1 FROM tarantula.assets AS asset
    WHERE asset.organization_id = target_organization_id
        AND asset.id = target_asset_id
    FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'status event asset is not in organization' USING ERRCODE = 'PTA03';
    END IF;

    INSERT INTO tarantula.agent_asset_status_events(
        organization_id, event_id, asset_id, status, committed_at
    ) VALUES (
        target_organization_id, target_event_id, target_asset_id, target_status, receipt.committed_at
    ) ON CONFLICT (organization_id, event_id) DO NOTHING;

    SELECT * INTO prior FROM tarantula.agent_asset_status_events AS stored
    WHERE stored.organization_id = target_organization_id
        AND stored.event_id = target_event_id;
    IF prior.asset_id <> target_asset_id OR prior.status <> target_status THEN
        RAISE EXCEPTION 'status event conflicts with its prior application' USING ERRCODE = 'PTA02';
    END IF;

    UPDATE tarantula.assets AS asset
    SET observed_status = target_status,
        observed_status_at = receipt.committed_at
    WHERE asset.organization_id = target_organization_id
        AND asset.id = target_asset_id
        AND asset.status <> 'decommissioned'
        AND (asset.observed_status_at IS NULL OR asset.observed_status_at <= receipt.committed_at);
END
$$;

REVOKE ALL ON FUNCTION tarantula.apply_agent_asset_status(bytea, text, bytea, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.apply_agent_asset_status(bytea, text, bytea, text, text)
    TO tarantula_runtime;
