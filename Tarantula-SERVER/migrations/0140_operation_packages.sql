-- 02-T13 (DEC-026/036/041): the signed operation package of one AGENT for one organization.
--
--   * `operation_packages`: one row per (AGENT, organization): the package the SERVER last signed
--     (the serialized body and its Ed25519 signature, exactly as sent), its revision, the hash of
--     the content it was built from, and what the AGENT answered. The revision only grows (a
--     trigger refuses anything else, also for the owner): the AGENT keeps a floor and refuses to go
--     back, so a revision that went back here would stop a healthy AGENT. It never holds a secret:
--     the body lists identifiers (assets, schedules, host key fingerprints, credential profile ids
--     and revisions). Only the owner role (the routines below, never `tarantula_runtime`) reaches it.
--   * `organization_package_policy`: what an expired item suspends (DEC-026): `affected_operations`
--     (default, also when there is no row) or `organization`. Written by maintenance only; there is
--     no API yet (a debt of the task, see CONTRATO-OND-03).
--   * `operation_package_snapshot`: the ONLY path by which the SERVER process reads the state a
--     package is built from. It authorizes (current session of an active identity bound to the
--     organization) and returns one jsonb document (EMPTY when the binding or the organization is not
--     active: the package then authorizes nothing); NULL when it refuses. The assignment of
--     assets to an AGENT is, until an explicit assignment exists (03-T13), the set of assets of the
--     AGENT's ACTIVE status schedules.
--   * `reserve_operation_package` / `store_operation_package`: allocate the next revision under an
--     advisory lock and store what was signed, in one transaction of the caller. A package whose
--     content did not change is served again (same revision) until it is `reissue_after` old, so a
--     quiet AGENT does not see a new revision per session and one that stays online always holds a
--     package with most of its validity left.
--   * `record_operation_package_ack`: the AGENT's report of the outcome (stored or a closed reason
--     code), accepted only from the current session of that AGENT.
--   * Audit rows (no user actor, DEC-105): `operation_package.issued`, `.acked`, `.rejected_by_agent`.
--     Details: ids, revision, validity and a reason CODE; never a secret.
--     LIMITS (assumed, as in 0130): the audit and the table are best effort evidence written by the
--     SERVER's own runtime, through routines that trust the signed body they are given; a runtime that
--     is compromised AND holds the signing key can issue any package for any AGENT bound to the
--     organization. The routines refuse an inactive AGENT or an old session.

CREATE TABLE tarantula.operation_packages (
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    organization_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0 AND revision < 4611686018427387904),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    issued_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 1048576),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    acked_revision bigint,
    acked_at timestamptz,
    ack_stored boolean,
    ack_reason text CHECK (ack_reason IS NULL OR ack_reason ~ '^[a-z0-9_]{1,48}$'),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (agent_instance_id, organization_id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id),
    CONSTRAINT operation_packages_validity CHECK (valid_until > issued_at),
    CONSTRAINT operation_packages_ack_pair CHECK ((acked_at IS NULL) = (ack_stored IS NULL))
);

CREATE FUNCTION tarantula.operation_packages_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.revision < OLD.revision THEN
        RAISE EXCEPTION 'the package revision never goes back' USING ERRCODE = '42501';
    END IF;
    IF NEW.revision = OLD.revision AND (
        NEW.body IS DISTINCT FROM OLD.body OR NEW.signature IS DISTINCT FROM OLD.signature
        OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
    ) THEN
        RAISE EXCEPTION 'a package revision is written once' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_packages_guard BEFORE UPDATE ON tarantula.operation_packages
    FOR EACH ROW EXECUTE FUNCTION tarantula.operation_packages_guard();
REVOKE ALL ON FUNCTION tarantula.operation_packages_guard() FROM PUBLIC;

ALTER TABLE tarantula.operation_packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.operation_packages FORCE ROW LEVEL SECURITY;
CREATE POLICY operation_packages_owner_role ON tarantula.operation_packages
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_packages'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_packages'::regclass));
REVOKE ALL ON tarantula.operation_packages FROM PUBLIC, tarantula_runtime;

CREATE TABLE tarantula.organization_package_policy (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations (id),
    expiration_policy text NOT NULL DEFAULT 'affected_operations'
        CHECK (expiration_policy IN ('affected_operations', 'organization')),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE tarantula.organization_package_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.organization_package_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY organization_package_policy_owner_role ON tarantula.organization_package_policy
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.organization_package_policy'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.organization_package_policy'::regclass));
REVOKE ALL ON tarantula.organization_package_policy FROM PUBLIC, tarantula_runtime;

-- Audit rows written by the routines (no user actor): owner-role policy over a closed list.
CREATE POLICY audit_events_operation_packages ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('operation_package.issued', 'operation_package.acked',
                       'operation_package.rejected_by_agent')
        AND outcome IN ('accepted', 'completed', 'failed')
    );

-- Is `target_agent_id` the CURRENT session of an active identity with a binding to the organization?
-- Returns the binding revision (the assignment epoch) and whether the binding AND the organization
-- are active. An inactive one still gets a package: an EMPTY one (it authorizes nothing), so the
-- AGENT cancels what it holds for that organization, as the unsigned status schedules did.
CREATE FUNCTION tarantula.operation_package_authority(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text
)
RETURNS TABLE (binding_revision bigint, is_active boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    -- `organizations` is policy-bound to people; this routine is the authorized exception.
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT binding.revision, (binding.status = 'active' AND organization.status = 'active')
    FROM tarantula.agent_identities identity
    JOIN tarantula.agent_organization_bindings binding
        ON binding.agent_instance_id = identity.agent_instance_id
    JOIN tarantula.organizations organization ON organization.id = binding.organization_id
    WHERE identity.agent_instance_id = target_agent_id
        AND identity.status = 'active' AND identity.session_epoch = target_session_epoch
        AND binding.organization_id = target_organization_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.operation_package_authority(bytea, bigint, text) FROM PUBLIC;

CREATE FUNCTION tarantula.operation_package_snapshot(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    section_limit integer
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    binding_revision bigint;
    binding_active boolean;
    policy text;
    telnet_organization boolean;
    result jsonb;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_session_epoch IS NULL
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR section_limit IS NULL OR section_limit NOT BETWEEN 1 AND 100000 THEN
        RAISE EXCEPTION 'invalid operation package request' USING ERRCODE = '22023';
    END IF;
    SELECT authority.binding_revision, authority.is_active INTO binding_revision, binding_active
    FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id) authority;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    IF NOT binding_active THEN
        RETURN jsonb_build_object(
            'binding_revision', binding_revision, 'expiration_policy', 'affected_operations',
            'telnet_organization_enabled', false, 'assets', '[]'::jsonb, 'status_schedules', '[]'::jsonb,
            'host_keys', '[]'::jsonb, 'credentials', '[]'::jsonb);
    END IF;

    -- The reads below are policy-bound to people; this routine is the authorized exception.
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT COALESCE((SELECT p.expiration_policy FROM tarantula.organization_package_policy p
                     WHERE p.organization_id = target_organization_id), 'affected_operations'),
           COALESCE((SELECT t.telnet_enabled FROM tarantula.organization_transport_policy t
                     WHERE t.organization_id = target_organization_id), false)
    INTO policy, telnet_organization;

    WITH schedules AS (
        SELECT s.* FROM tarantula.assigned_agent_status_schedules(
            target_agent_id, target_session_epoch, ARRAY[target_organization_id]) s
    ),
    assigned AS (
        SELECT asset.id AS asset_id, asset.site_id,
               COALESCE(policy_row.telnet_enabled, false) AS telnet_asset_enabled
        FROM tarantula.assets asset
        LEFT JOIN tarantula.asset_transport_policy policy_row
            ON policy_row.organization_id = asset.organization_id AND policy_row.asset_id = asset.id
        WHERE asset.organization_id = target_organization_id AND asset.deleted_at IS NULL
            AND asset.id IN (SELECT schedule.asset_id FROM schedules schedule WHERE schedule.status = 'active')
        ORDER BY asset.id
        LIMIT section_limit + 1
    ),
    keys AS (
        SELECT ranked.asset_id, ranked.algorithm, ranked.fingerprint, ranked.state, ranked.revision
        FROM (
            SELECT key.asset_id, key.algorithm, key.fingerprint, key.state, key.revision,
                   row_number() OVER (
                       PARTITION BY key.asset_id, key.state
                       ORDER BY key.revoked_at DESC NULLS LAST, key.fingerprint) AS position
            FROM tarantula.asset_host_keys key
            WHERE key.organization_id = target_organization_id
                AND key.state IN ('approved', 'revoked')
                AND key.asset_id IN (SELECT assigned_asset.asset_id FROM assigned assigned_asset)
        ) ranked
        WHERE ranked.state = 'approved' OR ranked.position <= 8
        ORDER BY ranked.asset_id, ranked.state, ranked.algorithm, ranked.fingerprint
        LIMIT section_limit + 1
    ),
    refs AS (
        SELECT link.asset_id, link.credential_id, link.priority, profile.secret_revision,
               COALESCE(floor(extract(epoch FROM profile.expires_at))::bigint, 0) AS expires_at
        FROM tarantula.asset_credentials link
        JOIN tarantula.credential_profiles profile
            ON profile.organization_id = link.organization_id AND profile.id = link.credential_id
        WHERE link.organization_id = target_organization_id AND profile.deleted_at IS NULL
            AND link.asset_id IN (SELECT assigned_asset.asset_id FROM assigned assigned_asset)
        ORDER BY link.asset_id, link.priority, link.credential_id
        LIMIT section_limit + 1
    )
    SELECT jsonb_build_object(
        'binding_revision', binding_revision,
        'expiration_policy', policy,
        'telnet_organization_enabled', telnet_organization,
        'assets', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'asset_id', a.asset_id, 'site_id', COALESCE(a.site_id, ''),
                    'telnet_asset_enabled', a.telnet_asset_enabled) ORDER BY a.asset_id) FROM assigned a), '[]'::jsonb),
        'status_schedules', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'schedule_id', s.schedule_id, 'revision', s.revision, 'asset_id', s.asset_id,
                    'host', s.host, 'port', s.port, 'interval_seconds', s.interval_seconds,
                    'next_due_at_unix_seconds', s.next_due_at_unix_seconds,
                    'expires_at_unix_seconds', s.expires_at_unix_seconds,
                    'timeout_millis', s.timeout_millis, 'status', s.status)
                    ORDER BY s.schedule_id) FROM schedules s), '[]'::jsonb),
        'host_keys', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'asset_id', k.asset_id, 'algorithm', k.algorithm, 'fingerprint', k.fingerprint,
                    'state', k.state, 'revision', k.revision)
                    ORDER BY k.asset_id, k.state, k.algorithm, k.fingerprint) FROM keys k), '[]'::jsonb),
        'credentials', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'asset_id', r.asset_id, 'credential_id', r.credential_id, 'priority', r.priority,
                    'secret_revision', r.secret_revision, 'expires_at_unix_seconds', r.expires_at)
                    ORDER BY r.asset_id, r.priority, r.credential_id) FROM refs r), '[]'::jsonb)
    ) INTO result;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN result;
END
$$;
REVOKE ALL ON FUNCTION tarantula.operation_package_snapshot(bytea, bigint, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.operation_package_snapshot(bytea, bigint, text, integer)
    TO tarantula_runtime;

-- Allocates the revision of the next package, or serves the one already signed. The caller calls
-- `store_operation_package` in the SAME transaction (the advisory lock is held until it ends).
-- `held_revision` is what the AGENT says it holds: a SERVER restored from an old backup whose
-- revisions went back catches up to it instead of being refused forever (the AGENT never goes back).
CREATE FUNCTION tarantula.reserve_operation_package(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    new_content_sha256 bytea,
    held_revision bigint,
    validity_seconds bigint,
    reissue_after_seconds bigint
)
RETURNS TABLE (
    outcome text,
    revision bigint,
    issued_at_unix bigint,
    valid_until_unix bigint,
    body bytea,
    signature bytea
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moment timestamptz := clock_timestamp();
    current_row tarantula.operation_packages%ROWTYPE;
    next_revision bigint;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR new_content_sha256 IS NULL OR octet_length(new_content_sha256) <> 32
        OR held_revision IS NULL OR held_revision NOT BETWEEN 0 AND 2305843009213693951
        OR validity_seconds IS NULL OR validity_seconds NOT BETWEEN 3600 AND 34560000
        OR reissue_after_seconds IS NULL OR reissue_after_seconds NOT BETWEEN 60 AND validity_seconds / 2 THEN
        RAISE EXCEPTION 'invalid operation package reservation' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id)) THEN
        RETURN QUERY SELECT 'refused'::text, NULL::bigint, NULL::bigint, NULL::bigint, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(
        'operation_package:' || encode(target_agent_id, 'hex') || ':' || target_organization_id, 0));
    SELECT * INTO current_row FROM tarantula.operation_packages p
    WHERE p.agent_instance_id = target_agent_id AND p.organization_id = target_organization_id;
    IF FOUND
        AND current_row.content_sha256 = new_content_sha256
        AND current_row.revision >= held_revision
        AND current_row.issued_at > moment - make_interval(secs => reissue_after_seconds)
        AND current_row.valid_until > moment THEN
        RETURN QUERY SELECT 'reused'::text, current_row.revision,
                            floor(extract(epoch FROM current_row.issued_at))::bigint,
                            floor(extract(epoch FROM current_row.valid_until))::bigint,
                            current_row.body, current_row.signature;
        RETURN;
    END IF;
    next_revision := GREATEST(COALESCE(current_row.revision, 0), held_revision) + 1;
    RETURN QUERY SELECT 'issue'::text, next_revision,
                        floor(extract(epoch FROM moment))::bigint,
                        floor(extract(epoch FROM moment + make_interval(secs => validity_seconds)))::bigint,
                        NULL::bytea, NULL::bytea;
END
$$;
REVOKE ALL ON FUNCTION tarantula.reserve_operation_package(bytea, bigint, text, bytea, bigint, bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.reserve_operation_package(bytea, bigint, text, bytea, bigint, bigint, bigint)
    TO tarantula_runtime;

CREATE FUNCTION tarantula.store_operation_package(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_revision bigint,
    target_content_sha256 bytea,
    target_issued_at_unix bigint,
    target_valid_until_unix bigint,
    target_body bytea,
    target_signature bytea
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    stored_rows integer;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR target_revision IS NULL OR target_revision NOT BETWEEN 1 AND 4611686018427387903
        OR target_content_sha256 IS NULL OR octet_length(target_content_sha256) <> 32
        OR target_issued_at_unix IS NULL OR target_valid_until_unix IS NULL
        OR target_valid_until_unix <= target_issued_at_unix
        OR target_body IS NULL OR octet_length(target_body) NOT BETWEEN 1 AND 1048576
        OR target_signature IS NULL OR octet_length(target_signature) <> 64 THEN
        RAISE EXCEPTION 'invalid operation package' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id)) THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.operation_packages AS p
        (agent_instance_id, organization_id, revision, content_sha256, issued_at, valid_until, body, signature)
    VALUES (target_agent_id, target_organization_id, target_revision, target_content_sha256,
            to_timestamp(target_issued_at_unix), to_timestamp(target_valid_until_unix),
            target_body, target_signature)
    ON CONFLICT (agent_instance_id, organization_id) DO UPDATE
    SET revision = excluded.revision, content_sha256 = excluded.content_sha256,
        issued_at = excluded.issued_at, valid_until = excluded.valid_until,
        body = excluded.body, signature = excluded.signature,
        acked_revision = NULL, acked_at = NULL, ack_stored = NULL, ack_reason = NULL,
        updated_at = clock_timestamp()
    WHERE p.revision < excluded.revision;
    GET DIAGNOSTICS stored_rows = ROW_COUNT;
    IF stored_rows = 0 THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, target_organization_id, 'operation_package.issued', 'accepted',
            encode(target_agent_id, 'hex'),
            jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                               'revision', target_revision,
                               'valid_until_unix_seconds', target_valid_until_unix));
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION tarantula.store_operation_package(bytea, bigint, text, bigint, bytea, bigint, bigint, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.store_operation_package(bytea, bigint, text, bigint, bytea, bigint, bigint, bytea, bytea)
    TO tarantula_runtime;

CREATE FUNCTION tarantula.record_operation_package_ack(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_revision bigint,
    was_stored boolean,
    target_reason text
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    previous record;
    reason text;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR target_revision IS NULL OR target_revision < 1
        OR was_stored IS NULL
        OR (target_reason IS NOT NULL AND target_reason !~ '^[a-z0-9_]{1,48}$') THEN
        RAISE EXCEPTION 'invalid operation package acknowledgement' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id)) THEN
        RETURN false;
    END IF;
    reason := CASE WHEN was_stored THEN NULL ELSE COALESCE(target_reason, 'unspecified') END;
    SELECT p.acked_revision, p.ack_stored, p.ack_reason INTO previous
    FROM tarantula.operation_packages p
    WHERE p.agent_instance_id = target_agent_id AND p.organization_id = target_organization_id
        AND p.revision = target_revision
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    UPDATE tarantula.operation_packages p
    SET acked_revision = target_revision, acked_at = clock_timestamp(), ack_stored = was_stored,
        ack_reason = reason, updated_at = clock_timestamp()
    WHERE p.agent_instance_id = target_agent_id AND p.organization_id = target_organization_id
        AND p.revision = target_revision;
    -- A rejection repeats at every session until it is fixed: audit the CHANGE, not each repetition.
    IF previous.acked_revision IS DISTINCT FROM target_revision
        OR previous.ack_stored IS DISTINCT FROM was_stored
        OR previous.ack_reason IS DISTINCT FROM reason THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, target_organization_id,
                CASE WHEN was_stored THEN 'operation_package.acked' ELSE 'operation_package.rejected_by_agent' END,
                CASE WHEN was_stored THEN 'completed' ELSE 'failed' END,
                encode(target_agent_id, 'hex'),
                jsonb_strip_nulls(jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                                   'revision', target_revision, 'reason', reason)));
    END IF;
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_operation_package_ack(bytea, bigint, text, bigint, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_operation_package_ack(bytea, bigint, text, bigint, boolean, text)
    TO tarantula_runtime;
