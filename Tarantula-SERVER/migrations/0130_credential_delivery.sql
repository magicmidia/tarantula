-- 03-T10 (DEC-021/026): delivery of credential profiles to an AGENT.
--
--   * `credential_deliveries`: one row per bundle issued, keyed by the request id the AGENT chose
--     (a request id is used once). It records WHO got WHAT revision and until when, and later the
--     AGENT's acknowledgement. It never holds a secret, a key or a ciphertext. Only the owner role
--     (the routines below, never `tarantula_runtime`) reaches it.
--   * `credential_delivery_policy`: what the organization authorized (DEC-021: a local copy is never
--     presumed). One row per organization, created by the first write; no row means the default
--     `local_copy_allowed = false` at revision 1, and with it NO delivery happens. Read by members,
--     written by administrators only (the API is `credential_policy.rs`).
--   * `issue_credential_delivery`: the ONLY path by which the SERVER process reads the ciphertext
--     of a secret for delivery. It refuses (and audits the refusal) unless the AGENT is the current
--     session of an active identity, bound to the organization, the organization is active, the
--     organization authorized local copies, the profile exists, is not deleted, not expired, and
--     some asset that is not deleted links to it. The ciphertext is opened by the SERVER with the
--     credential key AFTER this returns; the database never sees a plaintext. The contract of 03-T9
--     foresaw `SELECT (nonce, ciphertext)` for the runtime role; a definer routine is narrower
--     (the runtime still cannot read the column), so no column grant is made.
--     LIMITS (assumed, Revisao Senior M3): the audit and the ledger are best effort evidence written by
--     the SERVER's own runtime; they do not resist a rollback or a rewrite by that same runtime. A
--     runtime that is compromised AND holds the credential key and the signing key, and presents a
--     valid agent id and session epoch, obtains the secrets of the organizations that agent is
--     actively bound to (inside those organizations every linked profile is reachable: there is no
--     agent-to-asset relation yet, see the contract).
--   * `record_credential_delivery_ack`: the AGENT's report of the outcome, accepted only from the
--     AGENT the bundle was issued to, once.
--   * Audit rows (no user actor, DEC-105): `credential.delivered`, `credential.delivery_refused`,
--     `credential.delivery_acked`, `credential.delivery_rejected_by_agent`. Details: ids, revision,
--     validity and a reason CODE; never a secret.

CREATE TABLE tarantula.credential_delivery_policy (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations(id),
    local_copy_allowed boolean NOT NULL DEFAULT false,
    -- 1 is the virtual default; a stored row starts at 2 (the same convention as the transport policy).
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_by text REFERENCES tarantula.users(id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION tarantula.credential_delivery_policy_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'the policy revision only advances by one' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER credential_delivery_policy_guard BEFORE UPDATE ON tarantula.credential_delivery_policy
    FOR EACH ROW EXECUTE FUNCTION tarantula.credential_delivery_policy_guard();

ALTER TABLE tarantula.credential_delivery_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.credential_delivery_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_delivery_policy_read ON tarantula.credential_delivery_policy FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = credential_delivery_policy.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
    )
);
CREATE POLICY credential_delivery_policy_insert ON tarantula.credential_delivery_policy FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY credential_delivery_policy_update ON tarantula.credential_delivery_policy FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.credential_delivery_policy FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.credential_delivery_policy TO tarantula_runtime;
GRANT UPDATE (local_copy_allowed, revision, updated_by, updated_at)
    ON tarantula.credential_delivery_policy TO tarantula_runtime;

CREATE TABLE tarantula.credential_deliveries (
    request_id bytea PRIMARY KEY CHECK (octet_length(request_id) = 16),
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities(agent_instance_id),
    organization_id text NOT NULL,
    credential_id text NOT NULL,
    secret_revision bigint NOT NULL CHECK (secret_revision > 0),
    issued_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    acked_at timestamptz,
    stored boolean,
    ack_reason text CHECK (ack_reason IS NULL OR ack_reason ~ '^[a-z0-9_]{1,48}$'),
    FOREIGN KEY (organization_id, credential_id)
        REFERENCES tarantula.credential_profiles (organization_id, id),
    CONSTRAINT credential_deliveries_validity CHECK (valid_until > issued_at),
    CONSTRAINT credential_deliveries_ack_pair CHECK ((acked_at IS NULL) = (stored IS NULL))
);
CREATE INDEX credential_deliveries_by_agent ON tarantula.credential_deliveries (agent_instance_id, issued_at DESC);

ALTER TABLE tarantula.credential_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.credential_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_deliveries_owner_role ON tarantula.credential_deliveries
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.credential_deliveries'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.credential_deliveries'::regclass));
REVOKE ALL ON tarantula.credential_deliveries FROM PUBLIC, tarantula_runtime;

-- Audit rows written by the two routines (no user actor): owner-role policy over a closed list.
CREATE POLICY audit_events_credential_delivery ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('credential.delivered', 'credential.delivery_refused',
                       'credential.delivery_acked', 'credential.delivery_rejected_by_agent')
        AND outcome IN ('accepted', 'denied', 'completed', 'failed')
    );

CREATE FUNCTION tarantula.issue_credential_delivery(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_credential_id text,
    target_request_id bytea,
    max_validity_seconds bigint
)
RETURNS TABLE (
    outcome text,
    kind text,
    username text,
    expires_at_unix bigint,
    secret_revision bigint,
    nonce bytea,
    ciphertext bytea,
    issued_at_unix bigint,
    valid_until_unix bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    moment timestamptz := clock_timestamp();
    agent_ok boolean;
    binding_ok boolean;
    copy_allowed boolean;
    profile record;
    verdict text;
    until_ts timestamptz;
    issued_unix bigint := floor(extract(epoch FROM moment))::bigint;
    until_unix bigint;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_request_id IS NULL OR octet_length(target_request_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR target_credential_id IS NULL OR char_length(target_credential_id) NOT BETWEEN 1 AND 64
        OR max_validity_seconds IS NULL OR max_validity_seconds NOT BETWEEN 60 AND 34560000 THEN
        RAISE EXCEPTION 'invalid credential delivery request' USING ERRCODE = '22023';
    END IF;

    -- The reads below are policy-bound to administrators; this routine is the authorized exception.
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (SELECT 1 FROM tarantula.agent_identities identity
                   WHERE identity.agent_instance_id = target_agent_id
                       AND identity.status = 'active' AND identity.session_epoch = target_session_epoch),
           EXISTS (SELECT 1 FROM tarantula.agent_organization_bindings binding
                   JOIN tarantula.organizations organization ON organization.id = binding.organization_id
                   WHERE binding.agent_instance_id = target_agent_id
                       AND binding.organization_id = target_organization_id
                       AND binding.status = 'active' AND organization.status = 'active'),
           COALESCE((SELECT policy.local_copy_allowed FROM tarantula.credential_delivery_policy policy
                     WHERE policy.organization_id = target_organization_id), false)
    INTO agent_ok, binding_ok, copy_allowed;
    SELECT p.kind AS kind, p.username AS username, p.expires_at AS expires_at, p.secret_revision AS secret_revision,
           s.nonce AS nonce, s.ciphertext AS ciphertext,
           EXISTS (SELECT 1 FROM tarantula.asset_credentials link
                   JOIN tarantula.assets asset
                       ON asset.organization_id = link.organization_id AND asset.id = link.asset_id
                   WHERE link.organization_id = p.organization_id AND link.credential_id = p.id
                       AND asset.deleted_at IS NULL) AS linked
    INTO profile
    FROM tarantula.credential_profiles p
    JOIN tarantula.credential_secrets s
        ON s.organization_id = p.organization_id AND s.credential_id = p.id
    WHERE p.organization_id = target_organization_id AND p.id = target_credential_id
        AND p.deleted_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);

    IF NOT agent_ok THEN
        verdict := 'agent_not_current';
    ELSIF NOT binding_ok THEN
        verdict := 'binding_inactive';
    ELSIF NOT copy_allowed THEN
        verdict := 'local_copy_not_authorized';
    ELSIF profile.kind IS NULL THEN
        verdict := 'credential_unavailable';
    ELSIF profile.expires_at IS NOT NULL AND profile.expires_at <= moment THEN
        verdict := 'credential_expired';
    ELSIF NOT profile.linked THEN
        verdict := 'not_linked';
    ELSIF EXISTS (SELECT 1 FROM tarantula.credential_deliveries delivery WHERE delivery.request_id = target_request_id) THEN
        verdict := 'duplicate_request';
    ELSE
        until_ts := LEAST(moment + make_interval(secs => max_validity_seconds), COALESCE(profile.expires_at, 'infinity'::timestamptz));
        until_unix := floor(extract(epoch FROM until_ts))::bigint;
        IF until_unix <= issued_unix THEN
            verdict := 'credential_expired';
        END IF;
    END IF;

    IF verdict IS NOT NULL THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, CASE WHEN binding_ok THEN target_organization_id END,
                'credential.delivery_refused', 'denied', encode(target_request_id, 'hex'),
                jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                                   'organization_id', target_organization_id,
                                   'credential_id', target_credential_id, 'reason', verdict));
        RETURN QUERY SELECT verdict, NULL::text, NULL::text, NULL::bigint, NULL::bigint,
                            NULL::bytea, NULL::bytea, NULL::bigint, NULL::bigint;
        RETURN;
    END IF;

    INSERT INTO tarantula.credential_deliveries
        (request_id, agent_instance_id, organization_id, credential_id, secret_revision, issued_at, valid_until)
    VALUES (target_request_id, target_agent_id, target_organization_id, target_credential_id,
            profile.secret_revision, moment, until_ts);
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, target_organization_id, 'credential.delivered', 'accepted', encode(target_request_id, 'hex'),
            jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                               'credential_id', target_credential_id,
                               'secret_revision', profile.secret_revision,
                               'valid_until_unix_seconds', until_unix));
    RETURN QUERY SELECT 'issued'::text, profile.kind::text, profile.username::text,
                        CASE WHEN profile.expires_at IS NULL THEN NULL
                             ELSE floor(extract(epoch FROM profile.expires_at))::bigint END,
                        profile.secret_revision::bigint, profile.nonce::bytea, profile.ciphertext::bytea,
                        issued_unix, until_unix;
END
$$;
REVOKE ALL ON FUNCTION tarantula.issue_credential_delivery(bytea, bigint, text, text, bytea, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.issue_credential_delivery(bytea, bigint, text, text, bytea, bigint)
    TO tarantula_runtime;

CREATE FUNCTION tarantula.record_credential_delivery_ack(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_request_id bytea,
    target_credential_id text,
    target_revision bigint,
    was_stored boolean,
    target_reason text
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    delivery record;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_request_id IS NULL OR octet_length(target_request_id) <> 16
        OR was_stored IS NULL
        OR (target_reason IS NOT NULL AND target_reason !~ '^[a-z0-9_]{1,48}$') THEN
        RAISE EXCEPTION 'invalid credential delivery acknowledgement' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.agent_identities identity
                   WHERE identity.agent_instance_id = target_agent_id
                       AND identity.status = 'active' AND identity.session_epoch = target_session_epoch) THEN
        RETURN false;
    END IF;
    UPDATE tarantula.credential_deliveries d
    SET acked_at = clock_timestamp(), stored = was_stored,
        ack_reason = CASE WHEN was_stored THEN NULL ELSE COALESCE(target_reason, 'unspecified') END
    WHERE d.request_id = target_request_id AND d.agent_instance_id = target_agent_id
        AND d.credential_id = target_credential_id AND d.secret_revision = target_revision
        AND d.acked_at IS NULL
    RETURNING d.organization_id, d.credential_id, d.secret_revision, d.ack_reason INTO delivery;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, delivery.organization_id,
            CASE WHEN was_stored THEN 'credential.delivery_acked' ELSE 'credential.delivery_rejected_by_agent' END,
            CASE WHEN was_stored THEN 'completed' ELSE 'failed' END,
            encode(target_request_id, 'hex'),
            jsonb_strip_nulls(jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                               'credential_id', delivery.credential_id,
                               'secret_revision', delivery.secret_revision,
                               'reason', delivery.ack_reason)));
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_credential_delivery_ack(bytea, bigint, bytea, text, bigint, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_credential_delivery_ack(bytea, bigint, bytea, text, bigint, boolean, text)
    TO tarantula_runtime;
