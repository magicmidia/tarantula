-- The ciphertext must be durably installed in the SERVER artifact store before
-- this function is called. Send its receipt only after the SQL transaction commits.
CREATE TABLE tarantula.agent_event_receipts (
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities(agent_instance_id),
    event_id bytea NOT NULL CHECK (octet_length(event_id) = 16),
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    origin_boot_id bytea NOT NULL CHECK (octet_length(origin_boot_id) = 16),
    observed_at_unix_seconds bigint NOT NULL,
    binding_revision bigint NOT NULL CHECK (binding_revision > 0),
    artifact_key text NOT NULL CHECK (
        artifact_key = encode(sha256(convert_to(organization_id, 'UTF8')), 'hex')
            || encode(event_id, 'hex') || encode(payload_sha256, 'hex')
    ),
    central_commit_id bytea NOT NULL UNIQUE CHECK (octet_length(central_commit_id) = 16),
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, event_id)
);

CREATE INDEX agent_event_receipts_by_agent
    ON tarantula.agent_event_receipts (agent_instance_id, committed_at DESC);

ALTER TABLE tarantula.agent_event_receipts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.agent_event_receipts FROM PUBLIC, tarantula_runtime;

-- The caller holds this transaction open across local artifact fsync and the
-- receipt insert. This serializes retries and prevents a revoked/stale binding
-- or a conflicting event ID from creating unbounded orphan files first.
CREATE FUNCTION tarantula.lock_agent_event(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_binding_revision bigint,
    target_event_id bytea,
    target_payload_sha256 bytea,
    target_origin_boot_id bytea,
    target_observed_at_unix_seconds bigint
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    active_identity boolean;
    active_binding boolean;
    stored tarantula.agent_event_receipts%ROWTYPE;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL
        OR octet_length(convert_to(target_organization_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR target_event_id IS NULL OR octet_length(target_event_id) <> 16
        OR target_payload_sha256 IS NULL OR octet_length(target_payload_sha256) <> 32
        OR target_origin_boot_id IS NULL OR octet_length(target_origin_boot_id) <> 16
        OR target_observed_at_unix_seconds IS NULL THEN
        RAISE EXCEPTION 'invalid agent event identifiers' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
        target_organization_id || encode(target_event_id, 'hex'), 0));

    SELECT TRUE INTO active_identity
    FROM tarantula.agent_identities AS identity
    WHERE identity.agent_instance_id = target_agent_id
        AND identity.session_epoch = target_session_epoch
        AND identity.status = 'active'
    FOR SHARE OF identity;

    IF active_identity IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'agent identity or session is inactive'
            USING ERRCODE = 'PTA01';
    END IF;

    SELECT receipt.* INTO stored
    FROM tarantula.agent_event_receipts AS receipt
    WHERE receipt.organization_id = target_organization_id
        AND receipt.event_id = target_event_id;
    IF FOUND AND (stored.payload_sha256 <> target_payload_sha256
        OR stored.origin_boot_id <> target_origin_boot_id
        OR stored.observed_at_unix_seconds <> target_observed_at_unix_seconds
        OR stored.agent_instance_id <> target_agent_id) THEN
        RAISE EXCEPTION 'agent event identity conflict' USING ERRCODE = 'PTA02';
    END IF;
    IF FOUND THEN
        RETURN;
    END IF;

    SELECT TRUE INTO active_binding
    FROM tarantula.agent_organization_bindings AS binding
    WHERE binding.agent_instance_id = target_agent_id
        AND binding.organization_id = target_organization_id
        AND binding.revision = target_binding_revision
        AND binding.status = 'active'
    FOR SHARE OF binding;

    IF active_binding IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'agent organization binding is inactive'
            USING ERRCODE = 'PTA01';
    END IF;
END
$$;

REVOKE ALL ON FUNCTION tarantula.lock_agent_event(bytea, bigint, text, bigint, bytea, bytea, bytea, bigint)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.lock_agent_event(bytea, bigint, text, bigint, bytea, bytea, bytea, bigint)
    TO tarantula_runtime;

CREATE FUNCTION tarantula.commit_agent_event(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_binding_revision bigint,
    target_event_id bytea,
    target_payload_sha256 bytea,
    target_origin_boot_id bytea,
    target_observed_at_unix_seconds bigint,
    target_artifact_key text
)
RETURNS TABLE (
    organization_id text,
    event_id bytea,
    payload_sha256 bytea,
    central_commit_id bytea,
    committed_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    active_identity boolean;
    active_binding boolean;
    stored tarantula.agent_event_receipts%ROWTYPE;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL
        OR octet_length(convert_to(target_organization_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR target_event_id IS NULL OR octet_length(target_event_id) <> 16
        OR target_payload_sha256 IS NULL OR octet_length(target_payload_sha256) <> 32
        OR target_origin_boot_id IS NULL OR octet_length(target_origin_boot_id) <> 16
        OR target_observed_at_unix_seconds IS NULL
        OR target_artifact_key IS DISTINCT FROM (
            encode(sha256(convert_to(target_organization_id, 'UTF8')), 'hex')
            || encode(target_event_id, 'hex') || encode(target_payload_sha256, 'hex')
        ) THEN
        RAISE EXCEPTION 'invalid agent event identifiers or artifact key' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
        target_organization_id || encode(target_event_id, 'hex'), 0));

    SELECT TRUE INTO active_identity
    FROM tarantula.agent_identities AS identity
    WHERE identity.agent_instance_id = target_agent_id
        AND identity.session_epoch = target_session_epoch
        AND identity.status = 'active'
    FOR SHARE OF identity;

    IF active_identity IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'agent identity or session is inactive'
            USING ERRCODE = 'PTA01';
    END IF;

    SELECT receipt.* INTO stored
    FROM tarantula.agent_event_receipts AS receipt
    WHERE receipt.organization_id = target_organization_id
        AND receipt.event_id = target_event_id;

    IF FOUND THEN
        IF stored.payload_sha256 <> target_payload_sha256
            OR stored.origin_boot_id <> target_origin_boot_id
            OR stored.observed_at_unix_seconds <> target_observed_at_unix_seconds
            OR stored.agent_instance_id <> target_agent_id THEN
            RAISE EXCEPTION 'agent event identity conflict' USING ERRCODE = 'PTA02';
        END IF;
        RETURN QUERY SELECT stored.organization_id, stored.event_id,
            stored.payload_sha256, stored.central_commit_id, stored.committed_at;
        RETURN;
    END IF;

    SELECT TRUE INTO active_binding
    FROM tarantula.agent_organization_bindings AS binding
    WHERE binding.agent_instance_id = target_agent_id
        AND binding.organization_id = target_organization_id
        AND binding.revision = target_binding_revision
        AND binding.status = 'active'
    FOR SHARE OF binding;

    IF active_binding IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'agent organization binding is inactive'
            USING ERRCODE = 'PTA01';
    END IF;

    INSERT INTO tarantula.agent_event_receipts (
        organization_id, agent_instance_id, event_id, payload_sha256,
        origin_boot_id, observed_at_unix_seconds, binding_revision, artifact_key, central_commit_id
    ) VALUES (
        target_organization_id, target_agent_id, target_event_id, target_payload_sha256,
        target_origin_boot_id, target_observed_at_unix_seconds,
        target_binding_revision, target_artifact_key,
        decode(replace(gen_random_uuid()::text, '-', ''), 'hex')
    ) ON CONFLICT ON CONSTRAINT agent_event_receipts_pkey DO NOTHING;

    SELECT receipt.* INTO stored
    FROM tarantula.agent_event_receipts AS receipt
    WHERE receipt.organization_id = target_organization_id
        AND receipt.event_id = target_event_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'concurrent event commit requires retry' USING ERRCODE = '40001';
    END IF;

    -- PTA02: an event ID cannot be reused with different content or agent.
    IF stored.payload_sha256 <> target_payload_sha256
        OR stored.origin_boot_id <> target_origin_boot_id
        OR stored.observed_at_unix_seconds <> target_observed_at_unix_seconds
        OR stored.agent_instance_id <> target_agent_id THEN
        RAISE EXCEPTION 'agent event identity conflict' USING ERRCODE = 'PTA02';
    END IF;

    RETURN QUERY SELECT stored.organization_id, stored.event_id,
        stored.payload_sha256, stored.central_commit_id, stored.committed_at;
END
$$;

REVOKE ALL ON FUNCTION tarantula.commit_agent_event(bytea, bigint, text, bigint, bytea, bytea, bytea, bigint, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.commit_agent_event(bytea, bigint, text, bigint, bytea, bytea, bytea, bigint, text)
    TO tarantula_runtime;
