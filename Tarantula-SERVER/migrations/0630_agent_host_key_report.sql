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
    raised integer;
BEGIN
    PERFORM tarantula.agent_log_gate(p_agent, p_epoch, p_organization_id);
    IF p_observations IS NULL OR jsonb_typeof(p_observations) <> 'array'
        OR jsonb_array_length(p_observations) > 128 THEN
        RAISE EXCEPTION 'invalid host key report' USING ERRCODE = '22023';
    END IF;
    IF NOT tarantula.agent_log_organization_active(p_organization_id) THEN
        RETURN jsonb_build_object('status', 'suspended');
    END IF;
    -- Ordered by asset: two reports that touch the same assets take the advisory locks in the same order (no deadlock).
    FOR item IN SELECT value FROM jsonb_array_elements(p_observations) ORDER BY value ->> 'asset_id' LOOP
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

        SELECT k.fingerprint INTO expected FROM tarantula.asset_host_keys k
        WHERE k.organization_id = p_organization_id AND k.asset_id = v_asset AND k.state = 'approved'
        ORDER BY (k.algorithm = v_algorithm) DESC, k.created_at LIMIT 1;
        IF (SELECT count(*) FROM tarantula.asset_host_keys k
            WHERE k.organization_id = p_organization_id AND k.asset_id = v_asset AND k.state = 'candidate') >= 8 THEN
            -- The key is not kept (the AGENT does not resend it), but a key different from the approved one is still a
            -- CHANGE: the audit and the alert (discriminator `overflow:<fingerprint>`) must not depend on a free slot.
            IF expected IS NOT NULL THEN
                INSERT INTO tarantula.outbox (organization_id, aggregate_type, aggregate_id, event_type, dedupe_key, payload)
                VALUES (p_organization_id, 'asset', v_asset, 'asset_host_key.changed',
                        'asset_host_key_overflow:' || v_asset || ':' || v_fingerprint,
                        jsonb_build_object('asset_id', v_asset, 'algorithm', v_algorithm, 'fingerprint', v_fingerprint,
                                           'overflow', true))
                ON CONFLICT (organization_id, dedupe_key) DO NOTHING;
                GET DIAGNOSTICS raised = ROW_COUNT;
                IF raised > 0 THEN
                    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
                    VALUES (NULL, p_organization_id, 'asset_host_key.changed', 'completed', gen_random_uuid()::text,
                            jsonb_build_object('asset_id', v_asset, 'algorithm', v_algorithm, 'fingerprint', v_fingerprint,
                                               'approved_fingerprint', expected, 'overflow', true,
                                               'agent_instance_id', encode(p_agent, 'hex')));
                END IF;
            END IF;
            refused := refused + 1;
            CONTINUE;
        END IF;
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

-- The reconcile of the `host_keys` source, from its LAST definition (0261; no later migration replaces it), with ONE change:
-- an alert whose discriminator starts with `overflow:` (a key not kept for lack of a candidate slot) is not resolved for
-- lack of a candidate row (see the branch below). Grants are kept by CREATE OR REPLACE.
CREATE OR REPLACE FUNCTION tarantula.alert_reconcile(p_org text, p_source text, p_asset text DEFAULT NULL, p_policy text DEFAULT NULL)
RETURNS TABLE (r_opened integer, r_resolved integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    started timestamptz := clock_timestamp();
    prior_global text;
    threshold integer;
    present jsonb;
    opened integer := 0;
    resolved integer := 0;
    step record;
    silence tarantula.alerts%ROWTYPE;
    renewed tarantula.alerts%ROWTYPE;
    stale tarantula.alerts%ROWTYPE;
BEGIN
    PERFORM tarantula.alert_system_gate(p_org);
    IF p_source NOT IN ('agents', 'certificates', 'credentials', 'packages', 'git', 'collections', 'compliance', 'host_keys', 'silences') THEN
        RAISE EXCEPTION 'unknown alert source' USING ERRCODE = '22023';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);

    IF p_source = 'agents' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'agent_offline') e;
        -- Never heard is counted from the binding, so a new AGENT that never came is offline too.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(b.agent_instance_id, 'hex'),
            'detail', jsonb_build_object('threshold_minutes', threshold)) ORDER BY b.agent_instance_id), '[]'::jsonb) INTO present
        FROM tarantula.agent_organization_bindings b
        JOIN tarantula.agent_identities i ON i.agent_instance_id = b.agent_instance_id
        WHERE b.organization_id = p_org AND b.status = 'active' AND i.status = 'active'
            AND COALESCE(i.last_seen_at, b.created_at) < clock_timestamp() - make_interval(mins => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'agent_offline', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'certificates' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'agent_certificate_expiring') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(c.agent_instance_id, 'hex'),
            'severity', CASE WHEN c.not_after <= clock_timestamp() THEN 'critical' ELSE 'medium' END,
            'detail', jsonb_build_object('threshold_days', threshold, 'expired', c.not_after <= clock_timestamp()))
            ORDER BY c.agent_instance_id), '[]'::jsonb) INTO present
        FROM (
            -- The newest certificate of each AGENT: a renewal puts a later one in its place.
            SELECT cert.agent_instance_id, max(cert.not_after) AS not_after
            FROM tarantula.agent_certificates cert
            JOIN tarantula.agent_organization_bindings b ON b.agent_instance_id = cert.agent_instance_id
                AND b.organization_id = p_org AND b.status = 'active'
            WHERE cert.status = 'active' AND cert.not_after IS NOT NULL
            GROUP BY cert.agent_instance_id
        ) c
        WHERE c.not_after < clock_timestamp() + make_interval(days => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'agent_certificate_expiring', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'credentials' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'credential_expiring') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'credential', 'id', p.id,
            'severity', CASE WHEN p.expires_at <= clock_timestamp() THEN 'critical' ELSE 'medium' END,
            'detail', jsonb_build_object('threshold_days', threshold, 'expired', p.expires_at <= clock_timestamp()))
            ORDER BY p.id), '[]'::jsonb) INTO present
        FROM tarantula.credential_profiles p
        WHERE p.organization_id = p_org AND p.deleted_at IS NULL AND p.expires_at IS NOT NULL
            AND p.expires_at < clock_timestamp() + make_interval(days => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'credential_expiring', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'packages' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'package_expiring') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(k.agent_instance_id, 'hex'),
            'detail', jsonb_build_object('threshold_days', threshold, 'expired', k.valid_until <= clock_timestamp()))
            ORDER BY k.agent_instance_id), '[]'::jsonb) INTO present
        FROM tarantula.operation_packages k
        JOIN tarantula.agent_organization_bindings b ON b.agent_instance_id = k.agent_instance_id
            AND b.organization_id = k.organization_id AND b.status = 'active'
        WHERE k.organization_id = p_org AND k.valid_until < clock_timestamp() + make_interval(days => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'package_expiring', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'git' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'git_export_failed') e;
        -- The same reading as the `stalled` of the destination: on, holding versions it cannot export, for
        -- longer than the threshold.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'destination', 'id', d.id,
            'detail', jsonb_build_object('state', s.state, 'threshold_minutes', threshold)) ORDER BY d.id), '[]'::jsonb) INTO present
        FROM tarantula.git_destinations d
        JOIN tarantula.git_destination_status s ON s.destination_id = d.id
        WHERE d.organization_id = p_org AND d.enabled AND s.state IN ('retrying', 'diverged', 'git_unavailable')
            AND (SELECT min(i.created_at) FROM tarantula.git_export_items i
                 WHERE i.destination_id = d.id AND i.state = 'pending') < clock_timestamp() - make_interval(mins => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'git_export_failed', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'collections' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'collection_failing') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'asset', 'id', s.asset_id,
            'detail', jsonb_build_object('failures', s.consecutive_failures, 'error_code', s.last_error_code))
            ORDER BY s.asset_id), '[]'::jsonb) INTO present
        FROM tarantula.asset_configuration_state s
        JOIN tarantula.assets a ON a.organization_id = s.organization_id AND a.id = s.asset_id AND a.deleted_at IS NULL
        WHERE s.organization_id = p_org AND s.last_attempt_ok IS FALSE AND s.consecutive_failures >= threshold
            AND (p_asset IS NULL OR s.asset_id = p_asset);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'collection_failing', present, p_asset, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'auth_failure') e;
        -- The codes the ingestion classifies as an authentication failure (0151), not only one of them.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'asset', 'id', s.asset_id,
            'detail', jsonb_build_object('failures', s.consecutive_failures, 'error_code', s.last_error_code))
            ORDER BY s.asset_id), '[]'::jsonb) INTO present
        FROM tarantula.asset_configuration_state s
        JOIN tarantula.assets a ON a.organization_id = s.organization_id AND a.id = s.asset_id AND a.deleted_at IS NULL
        WHERE s.organization_id = p_org AND s.last_attempt_ok IS FALSE
            AND (s.last_error_code IN ('auth_failed', 'authentication_failed', 'missing_credential', 'invalid_credential')
                OR s.last_error_code LIKE 'credential\_%')
            AND s.consecutive_failures >= threshold AND (p_asset IS NULL OR s.asset_id = p_asset);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'auth_failure', present, p_asset, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'compliance' THEN
        -- A pair that has NO current state any more (the rule left the revision, the asset left the scope or was
        -- purged: the purge announces nothing, DEC of the Gerente) closes its alert with its own reason, so the
        -- trail tells "it went away" from "it was fixed". This runs for the whole organization every minute, so
        -- it does not depend on an event that the purge never sends.
        FOR stale IN
            SELECT * FROM tarantula.alerts a
            WHERE a.organization_id = p_org AND a.alert_type = 'critical_violation' AND a.state <> 'resolved'
                AND (p_asset IS NULL OR a.subject_id = p_asset)
                AND (p_policy IS NULL OR split_part(a.discriminator, ':', 1) = p_policy)
                AND NOT EXISTS (SELECT 1 FROM tarantula.compliance_results r
                    WHERE r.organization_id = a.organization_id AND r.asset_id = a.subject_id
                        AND r.policy_id = split_part(a.discriminator, ':', 1)
                        AND r.rule_id = split_part(a.discriminator, ':', 2))
            ORDER BY a.id FOR UPDATE
        LOOP
            PERFORM tarantula.alert_resolve_core(stale.id, 'auto', NULL, 'resolved_removed');
            resolved := resolved + 1;
        END LOOP;
        -- A violation of an ACTIVE policy on a live asset that is not decommissioned. The revision is not compared:
        -- publishing a new one must not close and reopen what is still violated; the evaluation of the new revision
        -- rewrites the row (or removes it, and the loop above closes the alert with its own reason).
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'asset', 'id', r.asset_id,
            'discr', r.policy_id || ':' || r.rule_id,
            'detail', jsonb_build_object('rule_id', r.rule_id, 'policy_revision', r.policy_revision))
            ORDER BY r.asset_id, r.policy_id, r.rule_id), '[]'::jsonb) INTO present
        FROM tarantula.compliance_results r
        JOIN tarantula.policy_state s ON s.organization_id = r.organization_id AND s.policy_id = r.policy_id
            AND s.status = 'active'
        JOIN tarantula.assets a ON a.organization_id = r.organization_id AND a.id = r.asset_id AND a.deleted_at IS NULL
            AND a.status <> 'decommissioned'
        WHERE r.organization_id = p_org AND r.outcome = 'violation' AND r.severity = 'critical'
            AND (p_asset IS NULL OR r.asset_id = p_asset) AND (p_policy IS NULL OR r.policy_id = p_policy);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'critical_violation', present, p_asset,
            CASE WHEN p_policy IS NULL THEN NULL ELSE p_policy || ':' END, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'host_keys' THEN
        -- Resolution only: a key that is no longer a candidate was decided by an administrator (approved or
        -- revoked), and an asset that is gone has nothing to decide. It never resolves by time.
        FOR stale IN
            SELECT * FROM tarantula.alerts a
            WHERE a.organization_id = p_org AND a.alert_type = 'host_key_changed' AND a.state <> 'resolved'
                AND (p_asset IS NULL OR a.subject_id = p_asset)
                AND CASE WHEN starts_with(a.discriminator, 'overflow:') THEN
                    -- A6: a key that was not kept (no row): it ends when the asset is gone or when a row for that key was
                    -- registered and then decided (approved or revoked); never because there is no candidate row.
                    NOT EXISTS (SELECT 1 FROM tarantula.assets x WHERE x.organization_id = a.organization_id
                        AND x.id = a.subject_id AND x.deleted_at IS NULL)
                    OR EXISTS (SELECT 1 FROM tarantula.asset_host_keys k
                        WHERE k.organization_id = a.organization_id AND k.asset_id = a.subject_id
                            AND k.fingerprint = substr(a.discriminator, 10) AND k.state <> 'candidate')
                ELSE
                    NOT EXISTS (SELECT 1 FROM tarantula.asset_host_keys k
                    JOIN tarantula.assets x ON x.organization_id = k.organization_id AND x.id = k.asset_id AND x.deleted_at IS NULL
                    WHERE k.organization_id = a.organization_id AND k.asset_id = a.subject_id
                        AND k.fingerprint = a.discriminator AND k.state = 'candidate')
                END
            ORDER BY a.id FOR UPDATE
        LOOP
            PERFORM tarantula.alert_resolve_core(stale.id, 'auto', NULL);
            resolved := resolved + 1;
        END LOOP;

    ELSE
        -- The end of a silence: the attribute goes; an alert that is still OPEN (nobody acknowledged it)
        -- notifies once more. The silence hides notifications, never the alert nor its resolution.
        FOR silence IN
            SELECT * FROM tarantula.alerts a
            WHERE a.organization_id = p_org AND a.state <> 'resolved' AND a.silenced_until IS NOT NULL
                AND a.silenced_until <= clock_timestamp()
            ORDER BY a.id FOR UPDATE
        LOOP
            UPDATE tarantula.alerts SET silenced_until = NULL, silenced_by = NULL, revision = revision + 1
            WHERE id = silence.id RETURNING * INTO renewed;
            PERFORM tarantula.alert_log(renewed, 'silence_expired', NULL, '{}'::jsonb,
                CASE WHEN renewed.state = 'open' THEN 'silence_expired' END);
            resolved := resolved + 1;
        END LOOP;
    END IF;

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN QUERY SELECT opened, resolved;
END
$$;
