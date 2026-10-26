-- 02-T12 / PKI-AGENT.md v1.1 §5: ciclo de vida do certificado e da identidade do AGENT.
--   * renewal: a leaf with a NEW key, requested on the session of the most recent active leaf; the
--     previous leaves become `superseded` the first time the new one authenticates a session;
--   * revocation of a binding / of an identity with the authorization rule of PKI-AGENT §5;
--   * re-enrollment grants (same `agent_instance_id`, new key pair) and `binding_mode`;
--   * one session per identity (DEC-124): every new session takes a new `session_epoch`.
-- Expansion step: no 0001-0050 file changes; routines of 0050 are replaced by CREATE OR REPLACE.

-- ---------------------------------------------------------------------------------------------
-- 1. Columns and constraints
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.agent_identities
    ADD COLUMN binding_mode text NOT NULL DEFAULT 'exclusive'
        CONSTRAINT agent_identities_binding_mode CHECK (binding_mode IN ('exclusive', 'shared')),
    -- Epoch of the session in progress (NULL when none): lets a new session audit that it replaced one.
    ADD COLUMN active_session_epoch bigint,
    -- Last time a session replacement was audited: at most one audit per hour per identity, so a
    -- flapping or hostile client cannot flood the trail (nor, on a shared AGENT, N rows per hello).
    ADD COLUMN session_replaced_audited_at timestamptz;

-- An identity that already serves more than one organization is shared (DEC-091 allowed it).
UPDATE tarantula.agent_identities identity
SET binding_mode = 'shared'
WHERE (SELECT count(*) FROM tarantula.agent_organization_bindings binding
       WHERE binding.agent_instance_id = identity.agent_instance_id) > 1;

-- `suspended`: the organization must reconfirm after a re-enrollment made by another organization.
ALTER TABLE tarantula.agent_organization_bindings
    DROP CONSTRAINT agent_organization_bindings_status_check,
    ADD CONSTRAINT agent_organization_bindings_status_check
        CHECK (status IN ('active', 'suspended', 'revoked'));

ALTER TABLE tarantula.agent_enrollment_grants
    ADD COLUMN purpose text NOT NULL DEFAULT 'initial'
        CONSTRAINT agent_enrollment_grants_purpose CHECK (purpose IN ('initial', 'reenrollment')),
    ADD COLUMN reenrollment_agent_id bytea
        REFERENCES tarantula.agent_identities(agent_instance_id)
        CONSTRAINT agent_enrollment_grants_target_size CHECK (
            reenrollment_agent_id IS NULL OR octet_length(reenrollment_agent_id) = 16),
    -- Only meaningful for an initial grant: the FIRST grant of an identity fixes its mode.
    ADD COLUMN binding_mode text NOT NULL DEFAULT 'exclusive'
        CONSTRAINT agent_enrollment_grants_binding_mode CHECK (binding_mode IN ('exclusive', 'shared')),
    ADD CONSTRAINT agent_enrollment_grants_reenrollment_target CHECK (
        (purpose = 'reenrollment') = (reenrollment_agent_id IS NOT NULL));

-- The issuing process raises `tarantula.binding_mode` (like `tarantula.pki_mode`) for its transaction;
-- unset leaves `exclusive`, the default of P-24. A re-enrollment grant keeps the default.
CREATE FUNCTION tarantula.stamp_enrollment_grant_binding_mode() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    requested text := NULLIF(current_setting('tarantula.binding_mode', true), '');
BEGIN
    IF requested IS NOT NULL AND NEW.purpose = 'initial' THEN
        NEW.binding_mode := requested;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_enrollment_grants_stamp_binding_mode
    BEFORE INSERT ON tarantula.agent_enrollment_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.stamp_enrollment_grant_binding_mode();

CREATE FUNCTION tarantula.guard_enrollment_grant_lifecycle() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.purpose IS DISTINCT FROM OLD.purpose
       OR NEW.reenrollment_agent_id IS DISTINCT FROM OLD.reenrollment_agent_id
       OR NEW.binding_mode IS DISTINCT FROM OLD.binding_mode THEN
        RAISE EXCEPTION 'the purpose, target and binding mode of an enrollment grant cannot change'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_enrollment_grants_guard_lifecycle
    BEFORE UPDATE OF purpose, reenrollment_agent_id, binding_mode ON tarantula.agent_enrollment_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.guard_enrollment_grant_lifecycle();

ALTER TABLE tarantula.agent_certificates
    -- Position of the certificate in the life of the identity (1 = first, +1 per renewal/re-enrollment).
    ADD COLUMN generation integer NOT NULL DEFAULT 1 CONSTRAINT agent_certificates_generation CHECK (generation > 0),
    -- The certificate whose session requested this renewal.
    ADD COLUMN renewed_from bytea REFERENCES tarantula.agent_certificates(cert_sha256),
    -- First session opened with this certificate (NULL = issued and never used).
    ADD COLUMN first_used_at timestamptz,
    ADD COLUMN superseded_at timestamptz,
    -- Last time a superseded certificate was presented (audited at most once per hour).
    ADD COLUMN clone_suspected_at timestamptz;
UPDATE tarantula.agent_certificates SET first_used_at = created_at;
ALTER TABLE tarantula.agent_certificates
    ADD CONSTRAINT agent_certificates_generation_key UNIQUE (agent_instance_id, generation),
    ADD CONSTRAINT agent_certificates_superseded_stamp CHECK (status <> 'superseded' OR superseded_at IS NOT NULL),
    DROP CONSTRAINT agent_certificates_managed_complete,
    -- A renewal is authorized by the session of the previous leaf, not by a grant.
    ADD CONSTRAINT agent_certificates_managed_complete CHECK (
        pki_mode <> 'managed' OR (
            der IS NOT NULL AND spki_sha256 IS NOT NULL AND issuer_sha256 IS NOT NULL
            AND serial IS NOT NULL AND not_before IS NOT NULL AND not_after IS NOT NULL
            AND (grant_id IS NOT NULL OR renewed_from IS NOT NULL) AND not_after > not_before));

-- A revoked certificate never comes back and a superseded one never becomes active again.
CREATE FUNCTION tarantula.guard_agent_certificate_status() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF (OLD.status = 'revoked' AND NEW.status <> 'revoked')
       OR (OLD.status = 'superseded' AND NEW.status = 'active') THEN
        RAISE EXCEPTION 'an agent certificate cannot leave the % state', OLD.status USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_certificates_guard_status
    BEFORE UPDATE OF status ON tarantula.agent_certificates
    FOR EACH ROW EXECUTE FUNCTION tarantula.guard_agent_certificate_status();

-- Audit rows written by the lifecycle routines (a console or SERVER actor, or the human actor of the
-- administrative routines): owner-role policy over a closed list, like 0050.
CREATE POLICY audit_events_agent_lifecycle ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND action IN (
            'agent.certificate_renewed', 'agent.certificate_superseded', 'agent.clone_suspected',
            'agent.session_replaced', 'agent.reenrolled', 'agent.binding_added', 'agent.binding_suspended',
            'agent.binding_reconfirmed', 'agent.binding_revoked', 'agent.identity_revoked')
        AND outcome IN ('completed', 'denied')
    );

-- ---------------------------------------------------------------------------------------------
-- 2. Internal helpers (not granted to the runtime role)
-- ---------------------------------------------------------------------------------------------

-- One audit row per organization that has the identity bound (they all need to see it); a single row
-- without organization when it has none.
CREATE FUNCTION tarantula.audit_agent_lifecycle(
    target_agent_id bytea,
    target_action text,
    target_outcome text,
    target_actor text,
    target_details jsonb
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    full_details jsonb := target_details || jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'));
BEGIN
    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
    SELECT target_actor, binding.organization_id, target_action, target_outcome, gen_random_uuid()::text, full_details
    FROM tarantula.agent_organization_bindings binding
    WHERE binding.agent_instance_id = target_agent_id AND binding.status IN ('active', 'suspended');
    IF NOT FOUND THEN
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (target_actor, NULL, target_action, target_outcome, gen_random_uuid()::text, full_details);
    END IF;
END
$$;
REVOKE ALL ON FUNCTION tarantula.audit_agent_lifecycle(bytea, text, text, text, jsonb) FROM PUBLIC, tarantula_runtime;

-- The authenticated human behind an administrative call on an AGENT of `target_organization_id`:
-- the real session (never the forgeable settings alone), a global administrator or an administrator
-- of that organization (active) in its own context. Raises 42501 otherwise.
CREATE FUNCTION tarantula.agent_admin_actor(target_organization_id text)
RETURNS TABLE(actor_id text, actor_is_global boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    session_hash text := NULLIF(current_setting('tarantula.session_token_hash', true), '');
    found_id text;
    found_global boolean;
BEGIN
    IF target_organization_id IS NULL OR session_hash IS NULL OR session_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'agent administration denied' USING ERRCODE = '42501';
    END IF;
    SELECT session.user_id, account.is_global_administrator
    INTO found_id, found_global
    FROM tarantula.resolve_session(decode(session_hash, 'hex')) session
    JOIN tarantula.users account ON account.id = session.user_id
    WHERE session.account_status = 'active'
      AND session.expires_at > clock_timestamp()
      AND session.last_activity_at > clock_timestamp() - interval '15 minutes';
    IF found_id IS NULL
       OR found_id IS DISTINCT FROM tarantula.current_user_id()
       OR found_global IS DISTINCT FROM tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'agent administration denied' USING ERRCODE = '42501';
    END IF;
    IF NOT found_global AND (
        target_organization_id IS DISTINCT FROM tarantula.current_organization_id()
        OR NOT EXISTS (
            SELECT 1 FROM tarantula.memberships membership
            JOIN tarantula.organizations organization ON organization.id = membership.organization_id
            WHERE membership.organization_id = target_organization_id
              AND membership.user_id = found_id
              AND membership.status = 'active'
              AND membership.role = 'organization_administrator'
              AND organization.status = 'active')) THEN
        RAISE EXCEPTION 'agent administration denied' USING ERRCODE = '42501';
    END IF;
    actor_id := found_id;
    actor_is_global := found_global;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_admin_actor(text) FROM PUBLIC, tarantula_runtime;

-- Re-enrollment of an existing identity (same `agent_instance_id`, new key pair), shared by the
-- external-CA and managed consumption paths. Every earlier certificate stops authenticating, open
-- sessions fall at their next frame, the binding of the organization that issued the grant is the
-- confirmed one and the other organizations' bindings are suspended until each reconfirms.
-- Returns NULL on success or the reason of the refusal.
CREATE FUNCTION tarantula.reenroll_agent_identity(
    target_grant_id text,
    target_agent_instance_id bytea,
    target_organization_id text,
    target_pki_mode text,
    target_fingerprint bytea,
    target_spki_sha256 bytea,
    target_der bytea,
    target_issuer_sha256 bytea,
    target_serial bytea,
    target_not_before_unix bigint,
    target_not_after_unix bigint
)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    identity_row tarantula.agent_identities%ROWTYPE;
    next_generation integer;
    suspended text[];
BEGIN
    SELECT * INTO identity_row FROM tarantula.agent_identities identity
    WHERE identity.agent_instance_id = target_agent_instance_id FOR UPDATE;
    IF NOT FOUND OR identity_row.status <> 'active' THEN
        RETURN 'identity_unavailable';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.agent_organization_bindings binding
        WHERE binding.agent_instance_id = target_agent_instance_id
          AND binding.organization_id = target_organization_id
          AND binding.status IN ('active', 'suspended')
    ) THEN
        RETURN 'binding_unavailable';
    END IF;
    IF EXISTS (
        SELECT 1 FROM tarantula.agent_certificates certificate
        WHERE certificate.cert_sha256 = target_fingerprint
           OR (target_spki_sha256 IS NOT NULL AND certificate.spki_sha256 = target_spki_sha256)
    ) THEN
        RETURN 'key_in_use';
    END IF;

    UPDATE tarantula.agent_certificates certificate
    SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE certificate.agent_instance_id = target_agent_instance_id AND certificate.status <> 'revoked';
    SELECT COALESCE(max(certificate.generation), 0) + 1 INTO next_generation
    FROM tarantula.agent_certificates certificate
    WHERE certificate.agent_instance_id = target_agent_instance_id;
    INSERT INTO tarantula.agent_certificates(
        cert_sha256, agent_instance_id, pki_mode, status, spki_sha256, der, issuer_sha256, serial,
        not_before, not_after, grant_id, generation)
    VALUES (
        target_fingerprint, target_agent_instance_id, target_pki_mode, 'active', target_spki_sha256,
        target_der, target_issuer_sha256, target_serial,
        CASE WHEN target_not_before_unix IS NULL THEN NULL ELSE to_timestamp(target_not_before_unix) END,
        CASE WHEN target_not_after_unix IS NULL THEN NULL ELSE to_timestamp(target_not_after_unix) END,
        target_grant_id, next_generation);
    UPDATE tarantula.agent_identities identity
    SET certificate_sha256 = target_fingerprint, session_epoch = identity.session_epoch + 1,
        active_session_epoch = NULL
    WHERE identity.agent_instance_id = target_agent_instance_id;

    UPDATE tarantula.agent_organization_bindings binding
    SET status = 'active'
    WHERE binding.agent_instance_id = target_agent_instance_id
      AND binding.organization_id = target_organization_id AND binding.status = 'suspended';
    WITH changed AS (
        UPDATE tarantula.agent_organization_bindings binding
        SET status = 'suspended'
        WHERE binding.agent_instance_id = target_agent_instance_id
          AND binding.organization_id <> target_organization_id AND binding.status = 'active'
        RETURNING binding.organization_id
    )
    SELECT array_agg(changed.organization_id ORDER BY changed.organization_id) INTO suspended FROM changed;

    PERFORM tarantula.audit_agent_lifecycle(target_agent_instance_id, 'agent.reenrolled', 'completed', NULL,
        jsonb_build_object('grant_id', target_grant_id, 'organization_id', target_organization_id,
                           'cert_sha256', encode(target_fingerprint, 'hex'), 'generation', next_generation));
    IF suspended IS NOT NULL THEN
        PERFORM tarantula.audit_agent_lifecycle(target_agent_instance_id, 'agent.binding_suspended', 'completed', NULL,
            jsonb_build_object('grant_id', target_grant_id, 'organizations', to_jsonb(suspended)));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION tarantula.reenroll_agent_identity(text, bytea, text, text, bytea, bytea, bytea, bytea, bytea, bigint, bigint)
    FROM PUBLIC, tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 3. Sessions (DEC-124) and the first use of a renewed leaf
-- ---------------------------------------------------------------------------------------------

-- Authenticates the presented certificate for a NEW session of the installation's PKI mode and takes
-- the identity's next `session_epoch`: an older session of the same identity fails at its next frame
-- (never two active). Refusals carry the reason; nothing changes for a certificate that does not
-- exist or belongs to the other mode.
CREATE FUNCTION tarantula.begin_agent_session(target_fingerprint bytea, expected_pki_mode text)
RETURNS TABLE(session_outcome text, session_agent_id bytea, new_session_epoch bigint, session_not_after_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    certificate_row tarantula.agent_certificates%ROWTYPE;
    identity_row tarantula.agent_identities%ROWTYPE;
    superseded bytea[];
    flagged boolean;
    next_epoch bigint;
BEGIN
    IF target_fingerprint IS NULL OR octet_length(target_fingerprint) <> 32
       OR expected_pki_mode IS NULL OR expected_pki_mode NOT IN ('external', 'managed') THEN
        RAISE EXCEPTION 'invalid session request' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO certificate_row FROM tarantula.agent_certificates certificate
    WHERE certificate.cert_sha256 = target_fingerprint;
    IF NOT FOUND OR certificate_row.pki_mode <> expected_pki_mode THEN
        session_outcome := 'unknown';
        RETURN NEXT;
        RETURN;
    END IF;
    -- Serializes sessions, renewals, revocations and re-enrollments of this identity.
    SELECT * INTO identity_row FROM tarantula.agent_identities identity
    WHERE identity.agent_instance_id = certificate_row.agent_instance_id FOR UPDATE;
    SELECT * INTO certificate_row FROM tarantula.agent_certificates certificate
    WHERE certificate.cert_sha256 = target_fingerprint;
    session_agent_id := identity_row.agent_instance_id;
    session_not_after_unix := floor(extract(epoch FROM certificate_row.not_after))::bigint;

    IF identity_row.status <> 'active' THEN
        session_outcome := 'identity_revoked';
    ELSIF certificate_row.status = 'revoked' THEN
        session_outcome := 'certificate_revoked';
    ELSIF certificate_row.status = 'superseded' THEN
        -- A superseded leaf cannot come from the legitimate agent (it holds the newer one): a copied
        -- key. Audited at most once an hour per certificate so a loop cannot flood the trail.
        UPDATE tarantula.agent_certificates certificate
        SET clone_suspected_at = clock_timestamp()
        WHERE certificate.cert_sha256 = target_fingerprint
          AND (certificate.clone_suspected_at IS NULL
               OR certificate.clone_suspected_at < clock_timestamp() - interval '1 hour')
        RETURNING TRUE INTO flagged;
        IF flagged THEN
            PERFORM tarantula.audit_agent_lifecycle(identity_row.agent_instance_id, 'agent.clone_suspected', 'denied', NULL,
                jsonb_build_object('cert_sha256', encode(target_fingerprint, 'hex'),
                                   'generation', certificate_row.generation));
        END IF;
        session_outcome := 'certificate_superseded';
    ELSIF certificate_row.not_after IS NOT NULL AND certificate_row.not_after <= clock_timestamp() THEN
        session_outcome := 'certificate_expired';
    ELSE
        IF certificate_row.first_used_at IS NULL THEN
            -- First use of a renewed (or newly issued) leaf: the older ones stop authenticating.
            WITH older AS (
                UPDATE tarantula.agent_certificates certificate
                SET status = 'superseded', superseded_at = clock_timestamp()
                WHERE certificate.agent_instance_id = identity_row.agent_instance_id
                  AND certificate.status = 'active'
                  AND certificate.generation < certificate_row.generation
                RETURNING certificate.cert_sha256
            )
            SELECT array_agg(older.cert_sha256) INTO superseded FROM older;
            UPDATE tarantula.agent_certificates certificate
            SET first_used_at = clock_timestamp()
            WHERE certificate.cert_sha256 = target_fingerprint;
            UPDATE tarantula.agent_identities identity
            SET certificate_sha256 = target_fingerprint
            WHERE identity.agent_instance_id = identity_row.agent_instance_id;
            IF superseded IS NOT NULL THEN
                PERFORM tarantula.audit_agent_lifecycle(identity_row.agent_instance_id, 'agent.certificate_superseded', 'completed', NULL,
                    jsonb_build_object('by_cert_sha256', encode(target_fingerprint, 'hex'),
                                       'superseded', to_jsonb((SELECT array_agg(encode(item, 'hex')) FROM unnest(superseded) item))));
            END IF;
        END IF;
        next_epoch := identity_row.session_epoch + 1;
        UPDATE tarantula.agent_identities identity
        SET session_epoch = next_epoch, active_session_epoch = next_epoch, last_seen_at = clock_timestamp()
        WHERE identity.agent_instance_id = identity_row.agent_instance_id;
        IF identity_row.active_session_epoch IS NOT NULL AND (
               identity_row.session_replaced_audited_at IS NULL
               OR identity_row.session_replaced_audited_at < clock_timestamp() - interval '1 hour') THEN
            PERFORM tarantula.audit_agent_lifecycle(identity_row.agent_instance_id, 'agent.session_replaced', 'completed', NULL,
                jsonb_build_object('previous_epoch', identity_row.active_session_epoch, 'epoch', next_epoch,
                                   'cert_sha256', encode(target_fingerprint, 'hex')));
            UPDATE tarantula.agent_identities identity
            SET session_replaced_audited_at = clock_timestamp()
            WHERE identity.agent_instance_id = identity_row.agent_instance_id;
        END IF;
        session_outcome := 'ok';
        new_session_epoch := next_epoch;
    END IF;
    RETURN NEXT;
END
$$;

CREATE FUNCTION tarantula.end_agent_session(target_agent_id bytea, target_session_epoch bigint)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    UPDATE tarantula.agent_identities identity
    SET active_session_epoch = NULL
    WHERE identity.agent_instance_id = target_agent_id AND identity.active_session_epoch = target_session_epoch
$$;

-- Why a session stopped being valid (read-only; classifies the rejection sent to the AGENT).
CREATE FUNCTION tarantula.diagnose_agent_session(target_agent_id bytea, target_fingerprint bytea, target_session_epoch bigint)
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT CASE
        WHEN identity.agent_instance_id IS NULL OR identity.status <> 'active' THEN 'identity_revoked'
        WHEN certificate.cert_sha256 IS NULL OR certificate.status = 'revoked' THEN 'certificate_revoked'
        WHEN certificate.status = 'superseded' THEN 'certificate_superseded'
        WHEN certificate.not_after IS NOT NULL AND certificate.not_after <= clock_timestamp() THEN 'certificate_expired'
        WHEN identity.session_epoch <> target_session_epoch THEN 'session_replaced'
        ELSE 'current'
    END
    FROM (SELECT 1) anchor
    LEFT JOIN tarantula.agent_identities identity ON identity.agent_instance_id = target_agent_id
    LEFT JOIN tarantula.agent_certificates certificate
        ON certificate.cert_sha256 = target_fingerprint AND certificate.agent_instance_id = target_agent_id
$$;

REVOKE ALL ON FUNCTION tarantula.begin_agent_session(bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.end_agent_session(bytea, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.diagnose_agent_session(bytea, bytea, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.begin_agent_session(bytea, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.end_agent_session(bytea, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.diagnose_agent_session(bytea, bytea, bigint) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 4. Renewal (RenewalRequest on the open session)
-- ---------------------------------------------------------------------------------------------

-- The SERVER has already issued and verified `target_certificate_der` for the key of the CSR. Persists
-- it as the next generation of the identity when, and only when, the session that asks is the one of
-- the most recent active leaf, inside the renewal window, with a key never issued before. The same key
-- asked again before the new leaf is used gets the stored DER (response lost). The new leaf is `active`
-- but unused: the old one keeps authenticating until the new one opens a session.
CREATE FUNCTION tarantula.renew_agent_certificate(
    target_session_fingerprint bytea,
    target_session_epoch bigint,
    target_spki_sha256 bytea,
    target_certificate_der bytea,
    target_issuer_sha256 bytea,
    target_serial bytea,
    target_not_before_unix bigint,
    target_not_after_unix bigint,
    target_window_seconds bigint
)
RETURNS TABLE(renewal_outcome text, renewed_certificate_der bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    now_ts timestamptz := clock_timestamp();
    session_certificate tarantula.agent_certificates%ROWTYPE;
    identity_row tarantula.agent_identities%ROWTYPE;
    stored tarantula.agent_certificates%ROWTYPE;
    fingerprint bytea;
    next_generation integer;
BEGIN
    IF target_session_fingerprint IS NULL OR octet_length(target_session_fingerprint) <> 32
       OR target_session_epoch IS NULL
       OR target_spki_sha256 IS NULL OR octet_length(target_spki_sha256) <> 32
       OR target_certificate_der IS NULL OR octet_length(target_certificate_der) NOT BETWEEN 1 AND 4096
       OR target_issuer_sha256 IS NULL OR octet_length(target_issuer_sha256) <> 32
       OR target_serial IS NULL OR octet_length(target_serial) <> 16
       OR target_not_before_unix IS NULL OR target_not_after_unix IS NULL
       OR target_not_after_unix <= target_not_before_unix
       OR target_window_seconds IS NULL OR target_window_seconds NOT BETWEEN 1 AND 398 * 86400 THEN
        RAISE EXCEPTION 'invalid renewal request' USING ERRCODE = '22023';
    END IF;
    fingerprint := sha256(target_certificate_der);

    SELECT * INTO session_certificate FROM tarantula.agent_certificates certificate
    WHERE certificate.cert_sha256 = target_session_fingerprint;
    IF NOT FOUND THEN
        renewal_outcome := 'session_not_current';
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT * INTO identity_row FROM tarantula.agent_identities identity
    WHERE identity.agent_instance_id = session_certificate.agent_instance_id FOR UPDATE;
    SELECT * INTO session_certificate FROM tarantula.agent_certificates certificate
    WHERE certificate.cert_sha256 = target_session_fingerprint;

    <<decision>>
    BEGIN
        -- The session must still be the live one of an active identity, on an active managed leaf.
        IF identity_row.status <> 'active' OR session_certificate.status <> 'active'
           OR session_certificate.pki_mode <> 'managed'
           OR identity_row.session_epoch <> target_session_epoch THEN
            renewal_outcome := 'session_not_current';
            EXIT decision;
        END IF;
        IF session_certificate.not_after IS NULL OR session_certificate.not_after <= now_ts THEN
            renewal_outcome := 'certificate_expired';
            EXIT decision;
        END IF;
        -- Response lost: the same key, while its leaf is still unused, gets the stored leaf.
        SELECT * INTO stored FROM tarantula.agent_certificates certificate
        WHERE certificate.agent_instance_id = identity_row.agent_instance_id
          AND certificate.spki_sha256 = target_spki_sha256;
        IF FOUND THEN
            IF stored.renewed_from = session_certificate.cert_sha256 AND stored.status = 'active'
               AND stored.first_used_at IS NULL AND stored.not_after > now_ts THEN
                renewal_outcome := 'replayed';
                renewed_certificate_der := stored.der;
            ELSE
                renewal_outcome := 'key_reused';
            END IF;
            EXIT decision;
        END IF;
        -- Only the most recent leaf that was not revoked may ask: a newer unused one means this session
        -- is not the latest (revoke the unused leaf to renew again).
        IF EXISTS (
            SELECT 1 FROM tarantula.agent_certificates certificate
            WHERE certificate.agent_instance_id = identity_row.agent_instance_id
              AND certificate.generation > session_certificate.generation AND certificate.status <> 'revoked'
        ) THEN
            renewal_outcome := 'not_latest';
            EXIT decision;
        END IF;
        IF extract(epoch FROM session_certificate.not_after - now_ts) > target_window_seconds THEN
            renewal_outcome := 'window_not_open';
            EXIT decision;
        END IF;
        IF EXISTS (
            SELECT 1 FROM tarantula.agent_certificates certificate
            WHERE certificate.spki_sha256 = target_spki_sha256 OR certificate.cert_sha256 = fingerprint
        ) THEN
            renewal_outcome := 'key_reused';
            EXIT decision;
        END IF;
        -- The new leaf cannot outlive the policy ceiling nor be dated in the future.
        IF target_not_before_unix > extract(epoch FROM now_ts) + 120
           OR target_not_after_unix > extract(epoch FROM now_ts) + 398 * 86400 THEN
            renewal_outcome := 'invalid_validity';
            EXIT decision;
        END IF;

        SELECT COALESCE(max(certificate.generation), 0) + 1 INTO next_generation
        FROM tarantula.agent_certificates certificate
        WHERE certificate.agent_instance_id = identity_row.agent_instance_id;
        INSERT INTO tarantula.agent_certificates(
            cert_sha256, agent_instance_id, pki_mode, status, spki_sha256, der, issuer_sha256, serial,
            not_before, not_after, renewed_from, generation)
        VALUES (
            fingerprint, identity_row.agent_instance_id, 'managed', 'active', target_spki_sha256,
            target_certificate_der, target_issuer_sha256, target_serial,
            to_timestamp(target_not_before_unix), to_timestamp(target_not_after_unix),
            session_certificate.cert_sha256, next_generation);
        PERFORM tarantula.audit_agent_lifecycle(identity_row.agent_instance_id, 'agent.certificate_renewed', 'completed', NULL,
            jsonb_build_object('from_cert_sha256', encode(session_certificate.cert_sha256, 'hex'),
                               'cert_sha256', encode(fingerprint, 'hex'),
                               'serial', encode(target_serial, 'hex'),
                               'generation', next_generation,
                               'not_after_unix', target_not_after_unix));
        renewal_outcome := 'renewed';
        renewed_certificate_der := target_certificate_der;
    END decision;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION tarantula.renew_agent_certificate(bytea, bigint, bytea, bytea, bytea, bytea, bigint, bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.renew_agent_certificate(bytea, bigint, bytea, bytea, bytea, bytea, bigint, bigint, bigint) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 5. Administrative revocation and reconfirmation
-- ---------------------------------------------------------------------------------------------

-- Revokes the binding of an AGENT to ONE organization. Events of that organization are refused at
-- their next frame; the identity and its other organizations are untouched.
CREATE FUNCTION tarantula.revoke_agent_binding(target_organization_id text, target_agent_instance_id bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    actor record;
    revoked boolean;
BEGIN
    IF target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16 THEN
        RAISE EXCEPTION 'invalid agent identifier' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO actor FROM tarantula.agent_admin_actor(target_organization_id);
    UPDATE tarantula.agent_organization_bindings binding
    SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE binding.agent_instance_id = target_agent_instance_id
      AND binding.organization_id = target_organization_id AND binding.status <> 'revoked';
    revoked := FOUND;
    IF revoked THEN
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (actor.actor_id, target_organization_id, 'agent.binding_revoked', 'completed', gen_random_uuid()::text,
                jsonb_build_object('agent_instance_id', encode(target_agent_instance_id, 'hex')));
    END IF;
    RETURN revoked;
END
$$;

-- Revokes the whole identity: every certificate, every binding, every open session (the epoch moves).
-- An administrator of one organization may do it only while that organization is the identity's only
-- one (active or suspended binding); otherwise it takes a global administrator (PKI-AGENT §5).
CREATE FUNCTION tarantula.revoke_agent_identity(target_organization_id text, target_agent_instance_id bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    actor record;
    bound_organizations integer;
BEGIN
    IF target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16 THEN
        RAISE EXCEPTION 'invalid agent identifier' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO actor FROM tarantula.agent_admin_actor(target_organization_id);
    PERFORM 1 FROM tarantula.agent_identities identity
    WHERE identity.agent_instance_id = target_agent_instance_id AND identity.status = 'active' FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM tarantula.agent_organization_bindings binding
        WHERE binding.agent_instance_id = target_agent_instance_id
          AND binding.organization_id = target_organization_id AND binding.status <> 'revoked'
    ) THEN
        RETURN false;
    END IF;
    SELECT count(*) INTO bound_organizations FROM tarantula.agent_organization_bindings binding
    WHERE binding.agent_instance_id = target_agent_instance_id AND binding.status IN ('active', 'suspended');
    IF bound_organizations > 1 AND NOT actor.actor_is_global THEN
        RAISE EXCEPTION 'revoking a shared agent identity requires a global administrator' USING ERRCODE = '42501';
    END IF;
    PERFORM tarantula.audit_agent_lifecycle(target_agent_instance_id, 'agent.identity_revoked', 'completed', actor.actor_id,
        jsonb_build_object('organization_id', target_organization_id));
    UPDATE tarantula.agent_certificates certificate
    SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE certificate.agent_instance_id = target_agent_instance_id AND certificate.status <> 'revoked';
    UPDATE tarantula.agent_organization_bindings binding
    SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE binding.agent_instance_id = target_agent_instance_id AND binding.status <> 'revoked';
    UPDATE tarantula.agent_identities identity
    SET status = 'revoked', revoked_at = clock_timestamp(), session_epoch = identity.session_epoch + 1,
        active_session_epoch = NULL
    WHERE identity.agent_instance_id = target_agent_instance_id;
    RETURN true;
END
$$;

-- An organization confirms a binding that a re-enrollment of another organization suspended.
CREATE FUNCTION tarantula.reconfirm_agent_binding(target_organization_id text, target_agent_instance_id bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    actor record;
    confirmed boolean;
BEGIN
    IF target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16 THEN
        RAISE EXCEPTION 'invalid agent identifier' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO actor FROM tarantula.agent_admin_actor(target_organization_id);
    UPDATE tarantula.agent_organization_bindings binding
    SET status = 'active'
    FROM tarantula.agent_identities identity
    WHERE binding.agent_instance_id = target_agent_instance_id
      AND binding.organization_id = target_organization_id AND binding.status = 'suspended'
      AND identity.agent_instance_id = binding.agent_instance_id AND identity.status = 'active';
    confirmed := FOUND;
    IF confirmed THEN
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (actor.actor_id, target_organization_id, 'agent.binding_reconfirmed', 'completed', gen_random_uuid()::text,
                jsonb_build_object('agent_instance_id', encode(target_agent_instance_id, 'hex')));
    END IF;
    RETURN confirmed;
END
$$;

REVOKE ALL ON FUNCTION tarantula.revoke_agent_binding(text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.revoke_agent_identity(text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.reconfirm_agent_binding(text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.revoke_agent_binding(text, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.revoke_agent_identity(text, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.reconfirm_agent_binding(text, bytea) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 6. Re-enrollment grants
-- ---------------------------------------------------------------------------------------------

-- Same contract as `issue_agent_enrollment_grant` (0023) -- idempotent per actor/organization/key --
-- for a grant that re-certifies an EXISTING identity: its ID and spool are kept, the key pair is new.
-- The identity must be active (a revoked identity is never resurrected) and bound to the organization;
-- with more than one binding only a global administrator may issue it.
CREATE FUNCTION tarantula.issue_agent_reenrollment_grant(
    target_organization_id text,
    target_agent_instance_id bytea,
    target_grant_id text,
    target_token_sha256 bytea,
    target_ttl_seconds integer,
    target_idempotency_key text,
    target_request_sha256 bytea
)
RETURNS TABLE(grant_id text, expires_at_unix_seconds bigint, current_status text, created boolean, request_conflict boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    actor record;
    existing_request tarantula.agent_enrollment_grant_requests%ROWTYPE;
    saved_expiry timestamptz;
    saved_status text;
    bound_organizations integer;
BEGIN
    IF target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16
       OR target_grant_id IS NULL OR target_grant_id !~ '^[0-9a-f]{32}$'
       OR target_token_sha256 IS NULL OR octet_length(target_token_sha256) <> 32
       OR target_request_sha256 IS NULL OR octet_length(target_request_sha256) <> 32
       OR target_ttl_seconds IS NULL OR target_ttl_seconds < 60 OR target_ttl_seconds > 86400
       OR target_idempotency_key IS NULL OR length(target_idempotency_key) < 8 OR length(target_idempotency_key) > 128 THEN
        RAISE EXCEPTION 'invalid enrollment grant request' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO actor FROM tarantula.agent_admin_actor(target_organization_id);

    PERFORM pg_advisory_xact_lock(hashtextextended(
        actor.actor_id || ':' || target_organization_id || ':' || target_idempotency_key, 0));
    SELECT * INTO existing_request FROM tarantula.agent_enrollment_grant_requests request
    WHERE request.actor_user_id = actor.actor_id
      AND request.organization_id = target_organization_id
      AND request.idempotency_key = target_idempotency_key;
    IF FOUND THEN
        IF existing_request.request_sha256 <> target_request_sha256 THEN
            RETURN QUERY SELECT NULL::text, NULL::bigint, NULL::text, false, true;
            RETURN;
        END IF;
        SELECT enrollment_grant.expires_at,
               CASE WHEN enrollment_grant.status = 'issued' AND enrollment_grant.expires_at <= clock_timestamp()
                    THEN 'expired' ELSE enrollment_grant.status END
        INTO saved_expiry, saved_status
        FROM tarantula.agent_enrollment_grants enrollment_grant
        WHERE enrollment_grant.grant_id = existing_request.grant_id;
        RETURN QUERY SELECT existing_request.grant_id,
            floor(extract(epoch FROM saved_expiry))::bigint, saved_status, false, false;
        RETURN;
    END IF;

    PERFORM 1 FROM tarantula.agent_identities identity
    WHERE identity.agent_instance_id = target_agent_instance_id AND identity.status = 'active';
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM tarantula.agent_organization_bindings binding
        WHERE binding.agent_instance_id = target_agent_instance_id
          AND binding.organization_id = target_organization_id AND binding.status IN ('active', 'suspended')
    ) THEN
        RAISE EXCEPTION 'agent re-enrollment denied' USING ERRCODE = '42501';
    END IF;
    SELECT count(*) INTO bound_organizations FROM tarantula.agent_organization_bindings binding
    WHERE binding.agent_instance_id = target_agent_instance_id AND binding.status IN ('active', 'suspended');
    IF bound_organizations > 1 AND NOT actor.actor_is_global THEN
        RAISE EXCEPTION 're-enrolling a shared agent identity requires a global administrator' USING ERRCODE = '42501';
    END IF;

    INSERT INTO tarantula.agent_enrollment_grants (
        grant_id, organization_id, token_sha256, issued_by, expires_at, purpose, reenrollment_agent_id
    ) VALUES (
        target_grant_id, target_organization_id, target_token_sha256, actor.actor_id,
        clock_timestamp() + make_interval(secs => target_ttl_seconds), 'reenrollment', target_agent_instance_id
    );
    INSERT INTO tarantula.agent_enrollment_grant_requests (
        actor_user_id, organization_id, idempotency_key, request_sha256, grant_id
    ) VALUES (
        actor.actor_id, target_organization_id, target_idempotency_key, target_request_sha256, target_grant_id
    );
    RETURN QUERY SELECT target_grant_id,
        floor(extract(epoch FROM enrollment_grant.expires_at))::bigint,
        'issued'::text, true, false
    FROM tarantula.agent_enrollment_grants enrollment_grant
    WHERE enrollment_grant.grant_id = target_grant_id;
END
$$;
REVOKE ALL ON FUNCTION tarantula.issue_agent_reenrollment_grant(text, bytea, text, bytea, integer, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.issue_agent_reenrollment_grant(text, bytea, text, bytea, integer, text, bytea) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 7. Consumption: re-enrollment, binding_mode and the extra binding in the managed mode
-- ---------------------------------------------------------------------------------------------

-- External-CA path (DEC-091; hello token). As in 0050, plus: (a) a re-enrollment grant re-certifies its
-- target identity with the presented (new) certificate; (b) a NEW identity takes the grant's
-- `binding_mode` and an EXISTING identity gets a new binding only when both it and the grant are shared.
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
    refusal text;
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

    IF enrollment_grant.purpose = 'reenrollment' THEN
        IF enrollment_grant.reenrollment_agent_id IS DISTINCT FROM target_agent_instance_id THEN
            RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
        END IF;
        refusal := tarantula.reenroll_agent_identity(
            enrollment_grant.grant_id, target_agent_instance_id, enrollment_grant.organization_id,
            'external', target_certificate_sha256, NULL, NULL, NULL, NULL, NULL, NULL);
        IF refusal IS NOT NULL THEN
            RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
        END IF;
        SELECT * INTO existing_identity FROM tarantula.agent_identities identity
        WHERE identity.agent_instance_id = target_agent_instance_id;
    ELSE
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
            -- A new organization on an existing identity: only if the identity and the grant are shared.
            IF NOT EXISTS (
                SELECT 1 FROM tarantula.agent_organization_bindings binding
                WHERE binding.agent_instance_id = target_agent_instance_id
                  AND binding.organization_id = enrollment_grant.organization_id
            ) AND (existing_identity.binding_mode <> 'shared' OR enrollment_grant.binding_mode <> 'shared') THEN
                RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
            END IF;
        ELSE
            INSERT INTO tarantula.agent_identities(agent_instance_id, certificate_sha256, binding_mode)
            VALUES (target_agent_instance_id, target_certificate_sha256, enrollment_grant.binding_mode)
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
    END IF;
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

-- Managed-CA path (`POST /agent/v1/enroll`). As in 0050 (never raises for a refusal; returns `denied`
-- after auditing a KNOWN grant), plus: a re-enrollment grant re-certifies its target identity with the
-- new key; a NEW identity takes the grant's `binding_mode`.
CREATE OR REPLACE FUNCTION tarantula.consume_managed_agent_enrollment(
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

        IF enrollment_grant.purpose = 'reenrollment' THEN
            IF enrollment_grant.reenrollment_agent_id IS DISTINCT FROM target_agent_instance_id THEN
                reason := 'target_mismatch';
                EXIT flow;
            END IF;
            reason := tarantula.reenroll_agent_identity(
                enrollment_grant.grant_id, target_agent_instance_id, enrollment_grant.organization_id,
                'managed', fingerprint, target_spki_sha256, target_certificate_der, target_issuer_sha256,
                target_serial, target_not_before_unix, target_not_after_unix);
            IF reason IS NOT NULL THEN
                EXIT flow;
            END IF;
        ELSE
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

            INSERT INTO tarantula.agent_identities(agent_instance_id, certificate_sha256, binding_mode)
            VALUES (target_agent_instance_id, fingerprint, enrollment_grant.binding_mode);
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
            INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, enrollment_grant.organization_id, 'agent.enrolled', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('grant_id', enrollment_grant.grant_id,
                                       'agent_instance_id', encode(target_agent_instance_id, 'hex')));
        END IF;
        UPDATE tarantula.agent_enrollment_grants
        SET status = 'consumed', consumed_at = clock_timestamp(),
            consumed_agent_instance_id = target_agent_instance_id,
            consumed_certificate_sha256 = fingerprint,
            consumed_spki_sha256 = target_spki_sha256
        WHERE grant_id = enrollment_grant.grant_id;
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, enrollment_grant.organization_id, 'agent.certificate_issued', 'completed', gen_random_uuid()::text,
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

-- Managed mode, hello with a token: ADDS an organization to an identity that already has an active
-- managed leaf (the mTLS certificate of the session). It never certifies a new certificate (that is
-- `POST /agent/v1/enroll`), never fixes the mode of an existing identity and needs the identity AND
-- the grant to be shared. Same contract and failure style as the external routine (42501 = denied).
CREATE FUNCTION tarantula.consume_managed_binding_grant(
    target_token_sha256 bytea,
    target_agent_instance_id bytea,
    target_certificate_sha256 bytea,
    target_organization_id text
)
RETURNS TABLE(bound_agent_id bytea, bound_session_epoch bigint, bound_organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    enrollment_grant tarantula.agent_enrollment_grants%ROWTYPE;
    identity_row tarantula.agent_identities%ROWTYPE;
    certificate_row tarantula.agent_certificates%ROWTYPE;
BEGIN
    IF target_token_sha256 IS NULL OR octet_length(target_token_sha256) <> 32
       OR target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16
       OR target_certificate_sha256 IS NULL OR octet_length(target_certificate_sha256) <> 32
       OR target_organization_id IS NULL THEN
        RAISE EXCEPTION 'invalid agent enrollment' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('enroll-token:' || encode(target_token_sha256, 'hex'), 0));
    SELECT * INTO enrollment_grant FROM tarantula.agent_enrollment_grants grant_row
    WHERE grant_row.token_sha256 = target_token_sha256 FOR UPDATE;
    IF NOT FOUND OR enrollment_grant.pki_mode <> 'managed' OR enrollment_grant.purpose <> 'initial'
       OR enrollment_grant.organization_id <> target_organization_id THEN
        RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO identity_row FROM tarantula.agent_identities identity
    WHERE identity.agent_instance_id = target_agent_instance_id FOR UPDATE;
    SELECT * INTO certificate_row FROM tarantula.agent_certificates certificate
    WHERE certificate.cert_sha256 = target_certificate_sha256
      AND certificate.agent_instance_id = target_agent_instance_id;
    IF identity_row.agent_instance_id IS NULL OR identity_row.status <> 'active'
       OR certificate_row.cert_sha256 IS NULL OR certificate_row.pki_mode <> 'managed'
       OR certificate_row.status <> 'active'
       OR certificate_row.not_after <= clock_timestamp()
       OR NOT EXISTS (SELECT 1 FROM tarantula.organizations organization
                      WHERE organization.id = enrollment_grant.organization_id AND organization.status = 'active') THEN
        RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
    END IF;

    IF enrollment_grant.status = 'consumed' THEN
        -- Response lost: the same identity, certificate and organization recover the binding.
        IF enrollment_grant.consumed_agent_instance_id IS DISTINCT FROM target_agent_instance_id
           OR enrollment_grant.consumed_certificate_sha256 IS DISTINCT FROM target_certificate_sha256
           OR NOT EXISTS (SELECT 1 FROM tarantula.agent_organization_bindings binding
                          WHERE binding.agent_instance_id = target_agent_instance_id
                            AND binding.organization_id = target_organization_id AND binding.status = 'active') THEN
            RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF enrollment_grant.status <> 'issued' OR enrollment_grant.expires_at <= clock_timestamp()
           OR identity_row.binding_mode <> 'shared' OR enrollment_grant.binding_mode <> 'shared'
           OR EXISTS (SELECT 1 FROM tarantula.agent_organization_bindings binding
                      WHERE binding.agent_instance_id = target_agent_instance_id
                        AND binding.organization_id = target_organization_id) THEN
            RAISE EXCEPTION 'agent enrollment denied' USING ERRCODE = '42501';
        END IF;
        INSERT INTO tarantula.agent_organization_bindings(agent_instance_id, organization_id)
        VALUES (target_agent_instance_id, target_organization_id);
        UPDATE tarantula.agent_enrollment_grants
        SET status = 'consumed', consumed_at = clock_timestamp(),
            consumed_agent_instance_id = target_agent_instance_id,
            consumed_certificate_sha256 = target_certificate_sha256,
            consumed_spki_sha256 = certificate_row.spki_sha256
        WHERE grant_id = enrollment_grant.grant_id;
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, target_organization_id, 'agent.binding_added', 'completed', gen_random_uuid()::text,
                jsonb_build_object('grant_id', enrollment_grant.grant_id,
                                   'agent_instance_id', encode(target_agent_instance_id, 'hex')));
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    bound_agent_id := target_agent_instance_id;
    bound_session_epoch := identity_row.session_epoch;
    bound_organization_id := target_organization_id;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION tarantula.consume_managed_binding_grant(bytea, bytea, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.consume_managed_binding_grant(bytea, bytea, bytea, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 8. Console revocation of one certificate (`tarantula-server pki revoke`)
-- ---------------------------------------------------------------------------------------------

-- Same contract as 0050, plus the lock order of every other routine of the lifecycle: the IDENTITY row
-- is locked FIRST (from the owner of the certificate), then the certificate is changed. Without it a
-- console revocation racing a renewal or a first use (which lock the identity and then touch the
-- certificates) could deadlock. The session in progress is also cleared.
CREATE OR REPLACE FUNCTION tarantula.revoke_agent_certificate_console(target_fingerprint bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    owner_agent bytea;
    revoked_row tarantula.agent_certificates%ROWTYPE;
    revoked boolean;
BEGIN
    IF target_fingerprint IS NULL OR octet_length(target_fingerprint) <> 32 THEN
        RAISE EXCEPTION 'invalid certificate fingerprint' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT certificate.agent_instance_id INTO owner_agent
    FROM tarantula.agent_certificates certificate WHERE certificate.cert_sha256 = target_fingerprint;
    IF owner_agent IS NOT NULL THEN
        PERFORM 1 FROM tarantula.agent_identities identity
        WHERE identity.agent_instance_id = owner_agent FOR UPDATE;
    END IF;
    UPDATE tarantula.agent_certificates certificate
    SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE certificate.cert_sha256 = target_fingerprint AND certificate.status <> 'revoked'
    RETURNING certificate.* INTO revoked_row;
    revoked := FOUND;
    IF revoked THEN
        UPDATE tarantula.agent_identities identity
        SET session_epoch = identity.session_epoch + 1, active_session_epoch = NULL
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
