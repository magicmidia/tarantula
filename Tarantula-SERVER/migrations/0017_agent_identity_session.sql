CREATE TABLE tarantula.agent_identities (
    agent_instance_id bytea PRIMARY KEY CHECK (octet_length(agent_instance_id) = 16),
    certificate_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(certificate_sha256) = 32),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    session_epoch bigint NOT NULL DEFAULT 1 CHECK (session_epoch > 0),
    last_seen_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);

CREATE TABLE tarantula.agent_organization_bindings (
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities(agent_instance_id),
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (agent_instance_id, organization_id)
);

ALTER TABLE tarantula.agent_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_organization_bindings ENABLE ROW LEVEL SECURITY;

-- The application role can invoke narrowly scoped SECURITY DEFINER routines,
-- but cannot query the enrollment tables directly.
REVOKE ALL ON tarantula.agent_identities, tarantula.agent_organization_bindings FROM PUBLIC, tarantula_runtime;

CREATE FUNCTION tarantula.resolve_agent_certificate(target_fingerprint bytea)
RETURNS TABLE(agent_instance_id bytea, session_epoch bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT identity.agent_instance_id, identity.session_epoch
    FROM tarantula.agent_identities identity
    WHERE identity.certificate_sha256 = target_fingerprint
        AND identity.status = 'active'
$$;

CREATE FUNCTION tarantula.authorized_agent_organizations(target_agent_id bytea, target_organizations text[])
RETURNS TABLE(organization_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT binding.organization_id
    FROM tarantula.agent_organization_bindings binding
    WHERE binding.agent_instance_id = target_agent_id
        AND binding.organization_id = ANY(target_organizations)
        AND binding.status = 'active'
$$;

CREATE FUNCTION tarantula.refresh_agent_session(target_agent_id bytea, target_session_epoch bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    UPDATE tarantula.agent_identities
    SET last_seen_at = clock_timestamp()
    WHERE agent_instance_id = target_agent_id
        AND session_epoch = target_session_epoch
        AND status = 'active';
    RETURN FOUND;
END
$$;

REVOKE ALL ON FUNCTION tarantula.resolve_agent_certificate(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.authorized_agent_organizations(bytea, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.refresh_agent_session(bytea, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.resolve_agent_certificate(bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.authorized_agent_organizations(bytea, text[]) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.refresh_agent_session(bytea, bigint) TO tarantula_runtime;
