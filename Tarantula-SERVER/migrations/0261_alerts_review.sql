-- 04-T8, correções da revisão do Sênior sobre a 0260 (a 0260 é imutável: tudo aqui é CREATE OR REPLACE).
--
--   A1  The sweeper took `pg_advisory_xact_lock` once per item inside ONE transaction per source: with thousands of
--       items the lock table is exhausted (53200). The lock is gone. The one-instance-per-condition rule is the
--       partial unique index: `INSERT ... ON CONFLICT DO NOTHING` plus `SELECT ... FOR UPDATE` of the open instance
--       (row locks live in the tuple, not in the shared lock table). A raise that loses the race re-reads the winner.
--   M1  A new revision of a policy closed and reopened every `critical_violation` (the source asked for
--       `current_revision = policy_revision`): the revision is no longer compared, the policy only has to be active.
--   M2  The set that is "present" and the loop that closes the rest read two snapshots (READ COMMITTED): an alert opened
--       between them was closed by the second read. `alert_reconcile` keeps its start instant and `alert_apply` never
--       closes an alert first seen at or after it.
--   B1  A success in the same second as the failure before it zeroes the counter even without advancing the attempt.
--   B2  `auth_failure` covers the same codes the ingestion classifies as an authentication failure (0151).
--   B3  The aggregates of the sources are ordered, so two transactions lock the same alerts in the same order.
--   B4  `alert_active_organizations` and `alerts_purge` refuse a session that carries a user (as the other routines
--       of the system do).
--   B5  `critical_violation` does not count an asset that is decommissioned (as the sweep of exceptions, 0211).
--   B7  The "not present" test is an anti-join over `unnest`, and the fingerprints are built in one pass.

-- ---------------------------------------------------------------------------------------------
-- B1: the failure counter
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.asset_configuration_failures() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.consecutive_failures := CASE WHEN NEW.last_attempt_ok IS FALSE THEN 1 ELSE 0 END;
        RETURN NEW;
    END IF;
    -- A success zeroes the counter even when it does not advance the attempt (same second as the failure); a late
    -- report keeps the OLD outcome, so it cannot zero a failure nor count one.
    IF NEW.last_attempt_ok IS TRUE THEN
        NEW.consecutive_failures := 0;
    ELSIF NEW.last_attempt_at IS NOT NULL AND (OLD.last_attempt_at IS NULL OR NEW.last_attempt_at > OLD.last_attempt_at) THEN
        NEW.consecutive_failures := LEAST(OLD.consecutive_failures + 1, 1000000);
    ELSE
        NEW.consecutive_failures := OLD.consecutive_failures;
    END IF;
    RETURN NEW;
END
$$;

-- What the old trigger left behind: a state whose last attempt succeeded but whose counter stayed up.
UPDATE tarantula.asset_configuration_state SET consecutive_failures = 0
WHERE last_attempt_ok IS TRUE AND consecutive_failures > 0;

-- ---------------------------------------------------------------------------------------------
-- A1: the raise without the advisory lock
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.alert_raise_core(
    p_org text, p_type text, p_kind text, p_subject text, p_discriminator text,
    p_severity text, p_detail jsonb, p_touch boolean
) RETURNS TABLE (r_id text, r_action text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    info record;
    v_severity text;
    v_detail jsonb := COALESCE(p_detail, '{}'::jsonb);
    v_overflow boolean := false;
    v_print bytea;
    v_existing tarantula.alerts%ROWTYPE;
    v_changed tarantula.alerts%ROWTYPE;
    v_previous text;
    v_created tarantula.alerts%ROWTYPE;
    v_prior_global text;
    v_suspended boolean;
BEGIN
    SELECT * INTO info FROM tarantula.alert_catalog() c WHERE c.c_type = p_type;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown alert type' USING ERRCODE = 'PTA50';
    END IF;
    v_severity := COALESCE(p_severity, info.c_severity);
    IF v_severity NOT IN ('critical', 'medium', 'low')
        OR p_kind IS NULL OR p_kind NOT IN ('asset', 'agent', 'credential', 'destination', 'organization', 'change')
        OR p_subject IS NULL OR char_length(p_subject) NOT BETWEEN 1 AND 128 OR p_subject ~ '[[:cntrl:]]'
        OR p_discriminator IS NULL OR char_length(p_discriminator) > 128 OR p_discriminator ~ '[[:cntrl:]]'
        OR jsonb_typeof(v_detail) <> 'object' THEN
        RAISE EXCEPTION 'invalid alert' USING ERRCODE = '22023';
    END IF;
    -- A detail above the limit never drops the alert: it is raised with a code that says so, and the trail
    -- records it (a limit that discards in silence is forbidden).
    IF octet_length(v_detail::text) > 2048 THEN
        v_detail := '{"detail_overflow":true}'::jsonb;
        v_overflow := true;
    END IF;
    v_print := tarantula.alert_fingerprint(p_org, p_type, p_kind, p_subject, p_discriminator);
    -- No advisory lock (one per item exhausts the lock table in a sweep of thousands). The partial unique index
    -- decides who opens the instance; whoever loses the insert re-reads the winner and counts on it. A loop of five
    -- is more than a conflict followed by a resolve can ask for; past it the caller is told to retry.
    FOR attempt IN 1..5 LOOP
        SELECT * INTO v_existing FROM tarantula.alerts a
        WHERE a.organization_id = p_org AND a.fingerprint = v_print AND a.state <> 'resolved' FOR UPDATE;
        IF FOUND THEN
            IF tarantula.alert_rank(v_severity) > tarantula.alert_rank(v_existing.severity) THEN
                UPDATE tarantula.alerts
                SET severity = v_severity, detail = v_detail, last_seen_at = clock_timestamp(),
                    occurrences = occurrences + CASE WHEN p_touch THEN 1 ELSE 0 END, revision = revision + 1
                WHERE id = v_existing.id RETURNING * INTO v_changed;
                PERFORM tarantula.alert_log(v_changed, 'escalated', NULL,
                    jsonb_build_object('from', v_existing.severity, 'to', v_severity), 'escalated');
                RETURN QUERY SELECT v_existing.id, 'escalated'::text;
            ELSIF p_touch THEN
                UPDATE tarantula.alerts SET last_seen_at = clock_timestamp(), occurrences = occurrences + 1, detail = v_detail
                WHERE id = v_existing.id;
                RETURN QUERY SELECT v_existing.id, 'touched'::text;
            ELSE
                IF v_existing.detail IS DISTINCT FROM v_detail THEN
                    UPDATE tarantula.alerts SET detail = v_detail WHERE id = v_existing.id;
                END IF;
                RETURN QUERY SELECT v_existing.id, 'unchanged'::text;
            END IF;
            RETURN;
        END IF;
        IF attempt = 1 THEN
            -- The consumer has no user, so the organization is read with the elevation of the ingestion (0150).
            v_prior_global := current_setting('tarantula.global_administrator', true);
            PERFORM set_config('tarantula.global_administrator', 'true', true);
            SELECT o.status <> 'active' INTO v_suspended FROM tarantula.organizations o WHERE o.id = p_org;
            PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior_global, ''), true);
            IF v_suspended IS DISTINCT FROM false THEN
                RETURN QUERY SELECT NULL::text, 'suspended'::text;
                RETURN;
            END IF;
            IF NOT (SELECT e.e_enabled FROM tarantula.alert_effective(p_org, p_type) e) THEN
                RETURN QUERY SELECT NULL::text, 'disabled'::text;
                RETURN;
            END IF;
        END IF;
        SELECT a.id INTO v_previous FROM tarantula.alerts a
        WHERE a.organization_id = p_org AND a.fingerprint = v_print AND a.state = 'resolved'
        ORDER BY a.resolved_at DESC LIMIT 1;
        INSERT INTO tarantula.alerts (organization_id, alert_type, fingerprint, severity, subject_kind, subject_id,
            discriminator, detail, recurrence_of)
        VALUES (p_org, p_type, v_print, v_severity, p_kind, p_subject, p_discriminator, v_detail, v_previous)
        ON CONFLICT (organization_id, fingerprint) WHERE state <> 'resolved' DO NOTHING
        RETURNING * INTO v_created;
        IF FOUND THEN
            PERFORM tarantula.alert_log(v_created, CASE WHEN v_previous IS NULL THEN 'opened' ELSE 'recurred' END, NULL,
                CASE WHEN v_overflow THEN '{"detail_overflow":true}'::jsonb ELSE '{}'::jsonb END, 'opened');
            RETURN QUERY SELECT v_created.id, CASE WHEN v_previous IS NULL THEN 'opened' ELSE 'recurred' END;
            RETURN;
        END IF;
    END LOOP;
    RAISE EXCEPTION 'the alert kept changing under the raise; retry' USING ERRCODE = '40001';
END
$$;

-- ---------------------------------------------------------------------------------------------
-- M2, B7: `alert_apply` takes the instant the reconciliation began
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.alert_apply(text, text, jsonb, text, text);

-- `p_started`: when the caller began reading the sources. An alert first seen at or after it was opened by someone
-- who read a newer state than the one in `p_present`, so this call does not close it (the next reading does).
CREATE FUNCTION tarantula.alert_apply(p_org text, p_type text, p_present jsonb, p_scope_subject text, p_scope_prefix text,
                                      p_started timestamptz)
RETURNS TABLE (r_opened integer, r_resolved integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_present jsonb := COALESCE(p_present, '[]'::jsonb);
    item jsonb;
    prints bytea[];
    outcome record;
    stale tarantula.alerts%ROWTYPE;
    opened integer := 0;
    resolved integer := 0;
BEGIN
    IF p_started IS NULL THEN
        RAISE EXCEPTION 'the start of the reading is required' USING ERRCODE = '22023';
    END IF;
    IF NOT (SELECT e.e_enabled FROM tarantula.alert_effective(p_org, p_type) e) THEN
        v_present := '[]'::jsonb;
    END IF;
    SELECT COALESCE(array_agg(tarantula.alert_fingerprint(p_org, p_type, e.value ->> 'kind', e.value ->> 'id',
        COALESCE(e.value ->> 'discr', ''))), ARRAY[]::bytea[]) INTO prints
    FROM jsonb_array_elements(v_present) AS e(value);
    FOR item IN SELECT value FROM jsonb_array_elements(v_present) LOOP
        SELECT * INTO outcome FROM tarantula.alert_raise_core(p_org, p_type, item ->> 'kind', item ->> 'id',
            COALESCE(item ->> 'discr', ''), item ->> 'severity', COALESCE(item -> 'detail', '{}'::jsonb), false);
        IF outcome.r_action IN ('opened', 'recurred') THEN
            opened := opened + 1;
        END IF;
    END LOOP;
    FOR stale IN
        SELECT * FROM tarantula.alerts a
        WHERE a.organization_id = p_org AND a.alert_type = p_type AND a.state <> 'resolved'
            AND a.first_seen_at < p_started
            AND (p_scope_subject IS NULL OR a.subject_id = p_scope_subject)
            AND (p_scope_prefix IS NULL OR starts_with(a.discriminator, p_scope_prefix))
            AND NOT EXISTS (SELECT 1 FROM unnest(prints) AS u(print) WHERE u.print = a.fingerprint)
        ORDER BY a.id FOR UPDATE
    LOOP
        PERFORM tarantula.alert_resolve_core(stale.id, 'auto', NULL);
        resolved := resolved + 1;
    END LOOP;
    RETURN QUERY SELECT opened, resolved;
END
$$;
REVOKE ALL ON FUNCTION tarantula.alert_apply(text, text, jsonb, text, text, timestamptz) FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- M1, M2, B2, B3, B5: the sources
-- ---------------------------------------------------------------------------------------------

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
                AND NOT EXISTS (SELECT 1 FROM tarantula.asset_host_keys k
                    JOIN tarantula.assets x ON x.organization_id = k.organization_id AND x.id = k.asset_id AND x.deleted_at IS NULL
                    WHERE k.organization_id = a.organization_id AND k.asset_id = a.subject_id
                        AND k.fingerprint = a.discriminator AND k.state = 'candidate')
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

-- ---------------------------------------------------------------------------------------------
-- B4: the other two routines of the system refuse a person's session too
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.alert_active_organizations()
RETURNS TABLE (r_organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'alerts are swept by the system, not by a session' USING ERRCODE = '42501';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT o.id FROM tarantula.organizations o WHERE o.status = 'active' ORDER BY o.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

CREATE OR REPLACE FUNCTION tarantula.alerts_purge() RETURNS TABLE (r_purged integer, r_failed integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    due record;
    purged integer := 0;
    failed integer := 0;
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'the retention of alerts is run by the system, not by a session' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.alert_purge', 'on', true);
    FOR due IN
        SELECT a.id, a.organization_id FROM tarantula.alerts a
        WHERE a.state = 'resolved' AND a.resolved_at < clock_timestamp() - interval '365 days'
        ORDER BY a.resolved_at, a.id LIMIT 1000
    LOOP
        BEGIN
            DELETE FROM tarantula.alert_events WHERE organization_id = due.organization_id AND alert_id = due.id;
            DELETE FROM tarantula.alerts WHERE organization_id = due.organization_id AND id = due.id;
            purged := purged + 1;
        EXCEPTION WHEN OTHERS THEN
            failed := failed + 1;
        END;
    END LOOP;
    PERFORM set_config('tarantula.alert_purge', 'off', true);
    RETURN QUERY SELECT purged, failed;
END
$$;
