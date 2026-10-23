-- 02-T9 / PKI-AGENT.md v1.1 §4-§5. Expansion step: the certificate becomes its own record.
--   * `agent_certificates` is the authority of AGENT authentication (fingerprint -> identity), with
--     the issued DER kept for the managed mode; forced RLS, no direct runtime access.
--   * Grants record the PKI mode that issued them (`pki_mode`) and, once consumed by the managed
--     path, the SPKI hash of the key that was certified (response recovery by the SAME key).
--   * `consume_managed_agent_enrollment`: one atomic, idempotent routine (grant + identity +
--     binding + certificate + audit); the external-CA routine (DEC-091) keeps its contract and now
--     also records its certificate, and only consumes `external` grants.
--   * `resolve_agent_certificate` reads the new table. `agent_identities.certificate_sha256` stays
--     (contraction in a later migration).

ALTER TABLE tarantula.agent_enrollment_grants
    ADD COLUMN pki_mode text NOT NULL DEFAULT 'external'
        CONSTRAINT agent_enrollment_grants_pki_mode CHECK (pki_mode IN ('external', 'managed')),
    ADD COLUMN consumed_spki_sha256 bytea
        CONSTRAINT agent_enrollment_consumed_spki_size CHECK (
            consumed_spki_sha256 IS NULL OR octet_length(consumed_spki_sha256) = 32),
    ADD CONSTRAINT agent_enrollment_managed_consumption CHECK (
        NOT (pki_mode = 'managed' AND status = 'consumed') OR consumed_spki_sha256 IS NOT NULL);

-- The mode is stamped at insertion from the transaction setting the issuing process raises
-- (`tarantula.pki_mode`). Unset leaves the column default (`external`): such a grant is refused
-- by the managed endpoint (`wrong_mode`) and by the hello path of a managed installation, and a
-- stamped mode can never change afterwards (guard below), so a missed stamp is visible, not silent.
CREATE FUNCTION tarantula.stamp_enrollment_grant_pki_mode() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    requested text := NULLIF(current_setting('tarantula.pki_mode', true), '');
BEGIN
    IF requested IS NOT NULL THEN
        NEW.pki_mode := requested;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_enrollment_grants_stamp_pki_mode
    BEFORE INSERT ON tarantula.agent_enrollment_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.stamp_enrollment_grant_pki_mode();

-- The mode of a grant is immutable: it decides which CA may consume it.
CREATE FUNCTION tarantula.guard_enrollment_grant_pki_mode() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.pki_mode IS DISTINCT FROM OLD.pki_mode THEN
        RAISE EXCEPTION 'the PKI mode of an enrollment grant cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_enrollment_grants_guard_pki_mode
    BEFORE UPDATE OF pki_mode ON tarantula.agent_enrollment_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.guard_enrollment_grant_pki_mode();

CREATE TABLE tarantula.agent_certificates (
    cert_sha256 bytea PRIMARY KEY CHECK (octet_length(cert_sha256) = 32),
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities(agent_instance_id),
    pki_mode text NOT NULL CHECK (pki_mode IN ('external', 'managed')),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'superseded', 'revoked')),
    spki_sha256 bytea CHECK (spki_sha256 IS NULL OR octet_length(spki_sha256) = 32),
    der bytea CHECK (der IS NULL OR octet_length(der) BETWEEN 1 AND 4096),
    issuer_sha256 bytea CHECK (issuer_sha256 IS NULL OR octet_length(issuer_sha256) = 32),
    serial bytea CHECK (serial IS NULL OR octet_length(serial) = 16),
    not_before timestamptz,
    not_after timestamptz,
    grant_id text REFERENCES tarantula.agent_enrollment_grants(grant_id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    CONSTRAINT agent_certificates_issuer_serial_key UNIQUE (issuer_sha256, serial),
    CONSTRAINT agent_certificates_managed_complete CHECK (
        pki_mode <> 'managed' OR (
            der IS NOT NULL AND spki_sha256 IS NOT NULL AND issuer_sha256 IS NOT NULL
            AND serial IS NOT NULL AND not_before IS NOT NULL AND not_after IS NOT NULL
            AND grant_id IS NOT NULL AND not_after > not_before)),
    CONSTRAINT agent_certificates_der_matches_fingerprint CHECK (
        der IS NULL OR sha256(der) = cert_sha256),
    CONSTRAINT agent_certificates_revocation_pair CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX agent_certificates_spki_key ON tarantula.agent_certificates (spki_sha256)
    WHERE spki_sha256 IS NOT NULL;
CREATE INDEX agent_certificates_by_identity ON tarantula.agent_certificates (agent_instance_id, status);

ALTER TABLE tarantula.agent_certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_certificates FORCE ROW LEVEL SECURITY;
-- Only the table owner (the SECURITY DEFINER routines below, never tarantula_runtime) reaches rows.
CREATE POLICY agent_certificates_owner_role ON tarantula.agent_certificates
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_certificates'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_certificates'::regclass));
REVOKE ALL ON tarantula.agent_certificates FROM PUBLIC, tarantula_runtime;

-- Backfill: every identity already enrolled through the external CA keeps authenticating.
INSERT INTO tarantula.agent_certificates (cert_sha256, agent_instance_id, pki_mode, status, revoked_at, created_at)
SELECT identity.certificate_sha256, identity.agent_instance_id, 'external',
       CASE WHEN identity.status = 'revoked' THEN 'revoked' ELSE 'active' END,
       CASE WHEN identity.status = 'revoked' THEN COALESCE(identity.revoked_at, clock_timestamp()) END,
       identity.created_at
FROM tarantula.agent_identities identity;

-- Audit rows written by the PKI routines (no user actor): owner-role policy over a closed list.
CREATE POLICY audit_events_agent_pki ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('agent.enrolled', 'agent.certificate_issued', 'agent.enrollment_denied', 'agent.certificate_revoked')
        AND outcome IN ('completed', 'denied')
    );

-- Authentication reads the new table. The extra columns let an open session stop at `not_after` and
-- let the SERVER refuse a certificate that belongs to the other PKI mode.
DROP FUNCTION tarantula.resolve_agent_certificate(bytea);
CREATE FUNCTION tarantula.resolve_agent_certificate(target_fingerprint bytea)
RETURNS TABLE(agent_instance_id bytea, session_epoch bigint, not_after_unix bigint, certificate_pki_mode text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT identity.agent_instance_id, identity.session_epoch,
           floor(extract(epoch FROM certificate.not_after))::bigint, certificate.pki_mode
    FROM tarantula.agent_certificates certificate
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = certificate.agent_instance_id
    WHERE certificate.cert_sha256 = target_fingerprint
        AND certificate.status = 'active'
        AND identity.status = 'active'
        AND (certificate.not_after IS NULL OR certificate.not_after > clock_timestamp())
$$;
REVOKE ALL ON FUNCTION tarantula.resolve_agent_certificate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.resolve_agent_certificate(bytea) TO tarantula_runtime;

-- External-CA consumption (DEC-091): same contract as 0024/0027, plus (a) only `external` grants,
-- (b) the certificate is recorded in `agent_certificates` and must be active to be accepted.
CREATE OR REPLACE FUNCTION tarantula.consume_agent_enrollment_grant_impl(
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
    IF NOT FOUND OR enrollment_grant.pki_mode <> 'external' THEN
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
        JOIN tarantula.agent_certificates certificate
          ON certificate.agent_instance_id = identity.agent_instance_id
         AND certificate.cert_sha256 = target_certificate_sha256
        WHERE identity.agent_instance_id = target_agent_instance_id
          AND identity.certificate_sha256 = target_certificate_sha256
          AND identity.status = 'active'
          AND certificate.status = 'active'
          AND certificate.pki_mode = 'external'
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
        INSERT INTO tarantula.agent_certificates(cert_sha256, agent_instance_id, pki_mode, grant_id)
        VALUES (target_certificate_sha256, target_agent_instance_id, 'external', enrollment_grant.grant_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.agent_certificates certificate
        WHERE certificate.cert_sha256 = target_certificate_sha256
          AND certificate.agent_instance_id = target_agent_instance_id
          AND certificate.pki_mode = 'external'
          AND certificate.status = 'active'
    ) THEN
        RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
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

-- Managed-CA consumption (`POST /agent/v1/enroll`). Never raises for a refusal: it returns
-- `denied` (after auditing a KNOWN grant) so the refusal commits with its audit row. Unknown
-- tokens leave no row (nothing to attribute; bounded by the endpoint's rate limit). Like the
-- other AGENT-path routines it raises the global context only for its own statements.
CREATE FUNCTION tarantula.consume_managed_agent_enrollment(
    target_token_sha256 bytea,
    target_agent_instance_id bytea,
    target_spki_sha256 bytea,
    target_certificate_der bytea,
    target_issuer_sha256 bytea,
    target_serial bytea,
    target_not_before_unix bigint,
    target_not_after_unix bigint
)
RETURNS TABLE(enrollment_outcome text, issued_certificate_der bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    enrollment_grant tarantula.agent_enrollment_grants%ROWTYPE;
    stored tarantula.agent_certificates%ROWTYPE;
    fingerprint bytea;
    grant_known boolean;
    reason text;
    result_outcome text;
    result_der bytea;
BEGIN
    IF target_token_sha256 IS NULL OR octet_length(target_token_sha256) <> 32
       OR target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16
       OR target_agent_instance_id = decode(repeat('00', 16), 'hex')
       OR target_spki_sha256 IS NULL OR octet_length(target_spki_sha256) <> 32
       OR target_certificate_der IS NULL OR octet_length(target_certificate_der) NOT BETWEEN 1 AND 4096
       OR target_issuer_sha256 IS NULL OR octet_length(target_issuer_sha256) <> 32
       OR target_serial IS NULL OR octet_length(target_serial) <> 16
       OR target_not_before_unix IS NULL OR target_not_after_unix IS NULL
       OR target_not_after_unix <= target_not_before_unix THEN
        RAISE EXCEPTION 'invalid agent enrollment' USING ERRCODE = '22023';
    END IF;
    fingerprint := sha256(target_certificate_der);

    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('enroll-token:' || encode(target_token_sha256, 'hex'), 0));
    SELECT * INTO enrollment_grant
    FROM tarantula.agent_enrollment_grants grant_row
    WHERE grant_row.token_sha256 = target_token_sha256
    FOR UPDATE;
    grant_known := FOUND;

    <<flow>>
    BEGIN
        IF NOT grant_known THEN
            reason := 'unknown_grant';
            EXIT flow;
        END IF;
        -- Fixed order (token, identity, key) for every caller: no lock cycle.
        PERFORM pg_advisory_xact_lock(hashtextextended('enroll-agent:' || encode(target_agent_instance_id, 'hex'), 0));
        PERFORM pg_advisory_xact_lock(hashtextextended('enroll-key:' || encode(target_spki_sha256, 'hex'), 0));
        IF enrollment_grant.pki_mode <> 'managed' THEN
            reason := 'wrong_mode';
            EXIT flow;
        END IF;

        IF enrollment_grant.status = 'consumed' THEN
            -- Response lost: the SAME identifier and the SAME key get the stored certificate.
            IF enrollment_grant.consumed_agent_instance_id IS DISTINCT FROM target_agent_instance_id
               OR enrollment_grant.consumed_spki_sha256 IS DISTINCT FROM target_spki_sha256 THEN
                reason := 'replay_mismatch';
                EXIT flow;
            END IF;
            SELECT certificate.* INTO stored
            FROM tarantula.agent_certificates certificate
            WHERE certificate.grant_id = enrollment_grant.grant_id
              AND certificate.pki_mode = 'managed'
              AND certificate.agent_instance_id = target_agent_instance_id
              AND certificate.spki_sha256 = target_spki_sha256
            ORDER BY certificate.created_at
            LIMIT 1;
            IF NOT FOUND OR stored.status <> 'active' OR stored.not_after <= clock_timestamp()
               OR NOT EXISTS (
                   SELECT 1
                   FROM tarantula.agent_identities identity
                   JOIN tarantula.agent_organization_bindings binding
                     ON binding.agent_instance_id = identity.agent_instance_id
                   JOIN tarantula.organizations organization ON organization.id = binding.organization_id
                   WHERE identity.agent_instance_id = target_agent_instance_id
                     AND identity.status = 'active'
                     AND binding.organization_id = enrollment_grant.organization_id
                     AND binding.status = 'active'
                     AND organization.status = 'active'
               ) THEN
                reason := 'certificate_unavailable';
                EXIT flow;
            END IF;
            result_outcome := 'replayed';
            result_der := stored.der;
            EXIT flow;
        END IF;

        IF enrollment_grant.status <> 'issued' THEN
            reason := 'grant_unavailable';
            EXIT flow;
        END IF;
        IF enrollment_grant.expires_at <= clock_timestamp() THEN
            reason := 'grant_expired';
            EXIT flow;
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            WHERE organization.id = enrollment_grant.organization_id AND organization.status = 'active'
        ) THEN
            reason := 'organization_unavailable';
            EXIT flow;
        END IF;
        -- An initial grant never takes over an existing identifier, and a key never certifies
        -- two identities.
        IF EXISTS (
            SELECT 1 FROM tarantula.agent_identities identity
            WHERE identity.agent_instance_id = target_agent_instance_id
               OR identity.certificate_sha256 = fingerprint
        ) THEN
            reason := 'identity_exists';
            EXIT flow;
        END IF;
        IF EXISTS (
            SELECT 1 FROM tarantula.agent_certificates certificate
            WHERE certificate.spki_sha256 = target_spki_sha256 OR certificate.cert_sha256 = fingerprint
        ) THEN
            reason := 'key_in_use';
            EXIT flow;
        END IF;

        INSERT INTO tarantula.agent_identities(agent_instance_id, certificate_sha256)
        VALUES (target_agent_instance_id, fingerprint);
        INSERT INTO tarantula.agent_organization_bindings(agent_instance_id, organization_id)
        VALUES (target_agent_instance_id, enrollment_grant.organization_id);
        INSERT INTO tarantula.agent_certificates(
            cert_sha256, agent_instance_id, pki_mode, status, spki_sha256, der, issuer_sha256,
            serial, not_before, not_after, grant_id)
        VALUES (
            fingerprint, target_agent_instance_id, 'managed', 'active', target_spki_sha256,
            target_certificate_der, target_issuer_sha256, target_serial,
            to_timestamp(target_not_before_unix), to_timestamp(target_not_after_unix),
            enrollment_grant.grant_id);
        UPDATE tarantula.agent_enrollment_grants
        SET status = 'consumed', consumed_at = clock_timestamp(),
            consumed_agent_instance_id = target_agent_instance_id,
            consumed_certificate_sha256 = fingerprint,
            consumed_spki_sha256 = target_spki_sha256
        WHERE grant_id = enrollment_grant.grant_id;
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES
            (NULL, enrollment_grant.organization_id, 'agent.enrolled', 'completed', gen_random_uuid()::text,
             jsonb_build_object('grant_id', enrollment_grant.grant_id,
                                'agent_instance_id', encode(target_agent_instance_id, 'hex'))),
            (NULL, enrollment_grant.organization_id, 'agent.certificate_issued', 'completed', gen_random_uuid()::text,
             jsonb_build_object('grant_id', enrollment_grant.grant_id,
                                'agent_instance_id', encode(target_agent_instance_id, 'hex'),
                                'cert_sha256', encode(fingerprint, 'hex'),
                                'serial', encode(target_serial, 'hex'),
                                'not_after_unix', target_not_after_unix));
        result_outcome := 'issued';
        result_der := target_certificate_der;
    END flow;

    IF reason IS NOT NULL THEN
        IF grant_known THEN
            INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, enrollment_grant.organization_id, 'agent.enrollment_denied', 'denied', gen_random_uuid()::text,
                    jsonb_build_object('grant_id', enrollment_grant.grant_id, 'reason', reason));
        END IF;
        result_outcome := 'denied';
        result_der := NULL;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    enrollment_outcome := result_outcome;
    issued_certificate_der := result_der;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION tarantula.consume_managed_agent_enrollment(bytea, bytea, bytea, bytea, bytea, bytea, bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.consume_managed_agent_enrollment(bytea, bytea, bytea, bytea, bytea, bytea, bigint, bigint) TO tarantula_runtime;

-- Console operations (`tarantula-server pki revoke|status --export-revoked`): the recovery login
-- only. Revoking one certificate also bumps the identity epoch so open sessions fall at the next
-- frame. The actor is recorded as "console" (no user session exists).
CREATE FUNCTION tarantula.revoke_agent_certificate_console(target_fingerprint bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revoked_row tarantula.agent_certificates%ROWTYPE;
    revoked boolean;
BEGIN
    IF target_fingerprint IS NULL OR octet_length(target_fingerprint) <> 32 THEN
        RAISE EXCEPTION 'invalid certificate fingerprint' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.agent_certificates certificate
    SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE certificate.cert_sha256 = target_fingerprint AND certificate.status <> 'revoked'
    RETURNING certificate.* INTO revoked_row;
    revoked := FOUND;
    IF revoked THEN
        UPDATE tarantula.agent_identities identity
        SET session_epoch = identity.session_epoch + 1
        WHERE identity.agent_instance_id = revoked_row.agent_instance_id;
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, NULL, 'agent.certificate_revoked', 'completed', gen_random_uuid()::text,
                jsonb_build_object('actor', 'console',
                                   'cert_sha256', encode(revoked_row.cert_sha256, 'hex'),
                                   'agent_instance_id', encode(revoked_row.agent_instance_id, 'hex')));
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN revoked;
END
$$;

CREATE FUNCTION tarantula.list_revoked_agent_certificates()
RETURNS TABLE(cert_sha256 bytea, revoked_at_unix bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT certificate.cert_sha256, floor(extract(epoch FROM certificate.revoked_at))::bigint
    FROM tarantula.agent_certificates certificate
    WHERE certificate.status = 'revoked'
    ORDER BY certificate.revoked_at, certificate.cert_sha256
$$;

REVOKE ALL ON FUNCTION tarantula.revoke_agent_certificate_console(bytea) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.list_revoked_agent_certificates() FROM PUBLIC, tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.revoke_agent_certificate_console(bytea) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.list_revoked_agent_certificates() TO tarantula_recovery;
