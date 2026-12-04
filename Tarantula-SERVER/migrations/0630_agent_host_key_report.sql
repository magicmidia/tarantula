-- A6 (03-T5/T13, DEC-127): the AGENT reports the SSH host keys it saw (candidates and changes) through the sync
-- session. Until now only an administrator could register a candidate (REST, RLS = organization administrator), so a new
-- key needed a manual fingerprint and a changed key failed closed with no central alert.
--
--   * One routine, `agent_host_key_report`, SECURITY DEFINER with a fixed search_path. It needs the organization context of
--     the frame (PTA20), the CURRENT session of the AGENT and an ACTIVE binding (PTA01) by the gate of the logs
--     (`agent_log_gate`, 0290). A suspended organization writes nothing (DEC-067).
--   * The AGENT is not trusted: every observation is checked again here (asset id, algorithm of the canonical list, the
--     OpenSSH fingerprint shape) and the asset must be SERVED by this AGENT (`agent_serves_asset`, 0160). An observation
--     that does not pass is counted as refused, never stored.
--   * The routine NEVER approves. It does what the REST registration does (`host_keys.rs`): an unknown key becomes a
--     CANDIDATE (at most 8 per asset; beyond that it is refused and counted), a known one only counts as seen (the
--     revision, which is the ETag of the decision, does not move), a revoked one that comes back is audited
--     (`asset_host_key.revoked_seen`). A new key when another one is APPROVED for the asset is a CHANGE: audit
--     `asset_host_key.changed` and the outbox event `asset_host_key.changed`, which the alert consumer turns into the alert
--     `host_key_changed` (0260/alerts.rs). The decision uses the SERVER's records, not what the AGENT says it expected.
--   * Same advisory lock as the REST route, so the two writers of one asset do not interleave.
--   * Tempo: `first_seen_at`/`last_seen_at` are the CENTRAL instant (DEC-036); the AGENT's clock is not sent.
--   * Audit without a user: the actor is NULL and the details name the AGENT (as in `credential.delivered`, 0130).
--     A report with refusals writes ONE audit row with the count (not one per observation).
--   * The routine writes `asset_host_keys` as the table owner: the table forces RLS and its policies admit only an
--     organization administrator, so the owner gets its own policies (same pattern as 0610). The runtime is not the owner.

CREATE POLICY asset_host_keys_owner_role ON tarantula.asset_host_keys
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_host_keys'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_host_keys'::regclass));

-- The audit rows of the routine (no user actor): owner-role policy over a closed list (same pattern as 0130).
CREATE POLICY audit_events_agent_host_key ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('asset_host_key.candidate_registered', 'asset_host_key.changed',
                       'asset_host_key.revoked_seen', 'asset_host_key.report_refused')
        AND outcome IN ('completed', 'denied')
    );

-- `p_observations`: a jsonb array of at most 128 objects {asset_id, algorithm, fingerprint}. Answers
-- {"status":"ok","stored":N,"refused":M} or {"status":"suspended"}.
CREATE FUNCTION tarantula.agent_host_key_report(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_observations jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    item jsonb;
    v_asset text;
    v_algorithm text;
    v_fingerprint text;
    known tarantula.asset_host_keys%ROWTYPE;
    created_id text;
    expected text;
    stored integer := 0;
    refused integer := 0;
    prior_global text := current_setting('tarantula.global_administrator', true);
    serves boolean;
BEGIN
    PERFORM tarantula.agent_log_gate(p_agent, p_epoch, p_organization_id);
    IF p_observations IS NULL OR jsonb_typeof(p_observations) <> 'array'
        OR jsonb_array_length(p_observations) > 128 THEN
        RAISE EXCEPTION 'invalid host key report' USING ERRCODE = '22023';
    END IF;
    IF NOT tarantula.agent_log_organization_active(p_organization_id) THEN
        RETURN jsonb_build_object('status', 'suspended');
    END IF;
    FOR item IN SELECT value FROM jsonb_array_elements(p_observations) LOOP
        IF jsonb_typeof(item) <> 'object'
            OR jsonb_typeof(item -> 'asset_id') IS DISTINCT FROM 'string'
            OR jsonb_typeof(item -> 'algorithm') IS DISTINCT FROM 'string'
            OR jsonb_typeof(item -> 'fingerprint') IS DISTINCT FROM 'string' THEN
            refused := refused + 1;
            CONTINUE;
        END IF;
        v_asset := item ->> 'asset_id';
        v_algorithm := item ->> 'algorithm';
        v_fingerprint := item ->> 'fingerprint';
        IF char_length(v_asset) NOT BETWEEN 1 AND 64
            OR v_algorithm NOT IN ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')
            OR v_fingerprint !~ '^SHA256:[A-Za-z0-9+/]{43}$' THEN
            refused := refused + 1;
            CONTINUE;
        END IF;
        -- `agent_serves_asset` reads `organizations`, whose policy admits only members or the global administrator: the flag
        -- is raised for the length of the call only (as the job routines of 0160 do) and put back.
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        serves := tarantula.agent_serves_asset(p_agent, p_organization_id, v_asset);
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        IF NOT serves THEN
            refused := refused + 1;
            CONTINUE;
        END IF;

        PERFORM pg_advisory_xact_lock(hashtext('tarantula:asset-host-keys:' || p_organization_id || ':' || v_asset));
        SELECT * INTO known FROM tarantula.asset_host_keys k
        WHERE k.organization_id = p_organization_id AND k.asset_id = v_asset AND k.fingerprint = v_fingerprint
        FOR UPDATE;
        IF FOUND THEN
            IF known.algorithm <> v_algorithm THEN
                -- The same fingerprint cannot belong to two algorithms: the report is inconsistent.
                refused := refused + 1;
                CONTINUE;
            END IF;
            UPDATE tarantula.asset_host_keys
            SET last_seen_at = clock_timestamp(), seen_count = seen_count + 1, updated_at = clock_timestamp()
            WHERE organization_id = p_organization_id AND asset_id = v_asset AND id = known.id;
            IF known.state = 'revoked' THEN
                INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
                VALUES (NULL, p_organization_id, 'asset_host_key.revoked_seen', 'completed', gen_random_uuid()::text,
                        jsonb_build_object('asset_id', v_asset, 'host_key_id', known.id, 'algorithm', known.algorithm,
                                           'fingerprint', known.fingerprint, 'agent_instance_id', encode(p_agent, 'hex')));
            END IF;
            stored := stored + 1;
            CONTINUE;
        END IF;

        IF (SELECT count(*) FROM tarantula.asset_host_keys k
            WHERE k.organization_id = p_organization_id AND k.asset_id = v_asset AND k.state = 'candidate') >= 8 THEN
            refused := refused + 1;
            CONTINUE;
        END IF;
        SELECT k.fingerprint INTO expected FROM tarantula.asset_host_keys k
        WHERE k.organization_id = p_organization_id AND k.asset_id = v_asset AND k.state = 'approved'
        ORDER BY (k.algorithm = v_algorithm) DESC, k.created_at LIMIT 1;
        INSERT INTO tarantula.asset_host_keys (organization_id, asset_id, algorithm, fingerprint)
        VALUES (p_organization_id, v_asset, v_algorithm, v_fingerprint) RETURNING id INTO created_id;
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'asset_host_key.candidate_registered', 'completed', gen_random_uuid()::text,
                jsonb_build_object('asset_id', v_asset, 'host_key_id', created_id, 'algorithm', v_algorithm,
                                   'fingerprint', v_fingerprint, 'agent_instance_id', encode(p_agent, 'hex')));
        IF expected IS NOT NULL THEN
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'asset_host_key.changed', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('asset_id', v_asset, 'host_key_id', created_id, 'algorithm', v_algorithm,
                                       'fingerprint', v_fingerprint, 'approved_fingerprint', expected,
                                       'agent_instance_id', encode(p_agent, 'hex')));
            INSERT INTO tarantula.outbox (organization_id, aggregate_type, aggregate_id, event_type, dedupe_key, payload)
            VALUES (p_organization_id, 'asset', v_asset, 'asset_host_key.changed', 'asset_host_key_changed:' || created_id,
                    jsonb_build_object('asset_id', v_asset, 'host_key_id', created_id, 'algorithm', v_algorithm,
                                       'fingerprint', v_fingerprint))
            ON CONFLICT (organization_id, dedupe_key) DO NOTHING;
        END IF;
        stored := stored + 1;
    END LOOP;
    IF refused > 0 THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'asset_host_key.report_refused', 'denied', gen_random_uuid()::text,
                jsonb_build_object('agent_instance_id', encode(p_agent, 'hex'), 'refused', refused, 'stored', stored));
    END IF;
    RETURN jsonb_build_object('status', 'ok', 'stored', stored, 'refused', refused);
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_host_key_report(bytea, bigint, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_host_key_report(bytea, bigint, text, jsonb) TO tarantula_runtime;
