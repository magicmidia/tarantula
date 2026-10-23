ALTER TABLE tarantula.agent_enrollment_grants
    ADD COLUMN consumed_agent_instance_id bytea,
    ADD COLUMN consumed_certificate_sha256 bytea,
    ADD CONSTRAINT agent_enrollment_consumed_identity_pair CHECK (
        (consumed_agent_instance_id IS NULL) = (consumed_certificate_sha256 IS NULL)
    ),
    ADD CONSTRAINT agent_enrollment_consumed_identity_size CHECK (
        consumed_agent_instance_id IS NULL OR octet_length(consumed_agent_instance_id) = 16
    ),
    ADD CONSTRAINT agent_enrollment_consumed_fingerprint_size CHECK (
        consumed_certificate_sha256 IS NULL OR octet_length(consumed_certificate_sha256) = 32
    );

CREATE FUNCTION tarantula.consume_agent_enrollment_grant(
    target_token_sha256 bytea,
    target_agent_instance_id bytea,
    target_certificate_sha256 bytea,
    target_organization_id text
)
RETURNS TABLE(agent_instance_id bytea, session_epoch bigint, organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    enrollment_grant tarantula.agent_enrollment_grants%ROWTYPE;
    existing_identity tarantula.agent_identities%ROWTYPE;
    saved_organization_id text;
BEGIN
    IF target_token_sha256 IS NULL OR octet_length(target_token_sha256) <> 32
       OR target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16
       OR target_certificate_sha256 IS NULL OR octet_length(target_certificate_sha256) <> 32
       OR target_organization_id IS NULL
       OR target_agent_instance_id = decode(repeat('00', 16), 'hex') THEN
        RAISE EXCEPTION 'invalid agent enrollment' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(encode(target_token_sha256, 'hex'), 0));
    SELECT * INTO enrollment_grant
    FROM tarantula.agent_enrollment_grants grant_row
    WHERE grant_row.token_sha256 = target_token_sha256
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
    END IF;

    IF enrollment_grant.status = 'consumed' THEN
        IF enrollment_grant.consumed_agent_instance_id <> target_agent_instance_id
           OR enrollment_grant.consumed_certificate_sha256 <> target_certificate_sha256
           OR enrollment_grant.organization_id <> target_organization_id THEN
            RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
        END IF;
        SELECT identity.agent_instance_id, identity.session_epoch, binding.organization_id
        INTO agent_instance_id, session_epoch, saved_organization_id
        FROM tarantula.agent_identities identity
        JOIN tarantula.agent_organization_bindings binding
          ON binding.agent_instance_id = identity.agent_instance_id
        JOIN tarantula.organizations organization ON organization.id = binding.organization_id
        WHERE identity.agent_instance_id = target_agent_instance_id
          AND identity.certificate_sha256 = target_certificate_sha256
          AND identity.status = 'active'
          AND binding.organization_id = enrollment_grant.organization_id
          AND binding.status = 'active'
          AND organization.status = 'active';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
        END IF;
        organization_id := saved_organization_id;
        RETURN NEXT;
        RETURN;
    END IF;

    IF enrollment_grant.status <> 'issued'
       OR enrollment_grant.expires_at <= clock_timestamp()
       OR enrollment_grant.organization_id <> target_organization_id
       OR NOT EXISTS (
           SELECT 1 FROM tarantula.organizations organization
           WHERE organization.id = enrollment_grant.organization_id
             AND organization.status = 'active'
       ) THEN
        RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
    END IF;

    SELECT * INTO existing_identity
    FROM tarantula.agent_identities identity
    WHERE identity.agent_instance_id = target_agent_instance_id
       OR identity.certificate_sha256 = target_certificate_sha256
    FOR UPDATE;
    IF FOUND THEN
        IF existing_identity.agent_instance_id <> target_agent_instance_id
           OR existing_identity.certificate_sha256 <> target_certificate_sha256
           OR existing_identity.status <> 'active' THEN
            RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
        END IF;
    ELSE
        INSERT INTO tarantula.agent_identities(agent_instance_id, certificate_sha256)
        VALUES (target_agent_instance_id, target_certificate_sha256)
        RETURNING * INTO existing_identity;
    END IF;

    INSERT INTO tarantula.agent_organization_bindings(agent_instance_id, organization_id)
    VALUES (target_agent_instance_id, enrollment_grant.organization_id)
    ON CONFLICT DO NOTHING;
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.agent_organization_bindings binding
        WHERE binding.agent_instance_id = target_agent_instance_id
          AND binding.organization_id = enrollment_grant.organization_id
          AND binding.status = 'active'
    ) THEN
        RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
    END IF;

    UPDATE tarantula.agent_enrollment_grants
    SET status = 'consumed', consumed_at = clock_timestamp(),
        consumed_agent_instance_id = target_agent_instance_id,
        consumed_certificate_sha256 = target_certificate_sha256
    WHERE grant_id = enrollment_grant.grant_id;

    agent_instance_id := existing_identity.agent_instance_id;
    session_epoch := existing_identity.session_epoch;
    organization_id := enrollment_grant.organization_id;
    RETURN NEXT;
END
$$;

REVOKE ALL ON FUNCTION tarantula.consume_agent_enrollment_grant(bytea, bytea, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.consume_agent_enrollment_grant(bytea, bytea, bytea, text) TO tarantula_runtime;
