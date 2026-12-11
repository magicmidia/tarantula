-- B8: three alerts the catalog lacked, on the mechanism that already exists (catalog -> `alert_apply` deduplicated by
-- fingerprint -> automatic resolution by the same reading). No table, no event and no new routine of the sources: the
-- facts are already in the database.
--
--   * `agent_disk_full` (critical; it was in the catalog without a source: `agent_does_not_report_storage`) and the new
--     `agent_disk_low` (low) come from `agent_storage_state` (0610, FIM-B): the LAST state each bound AGENT reported.
--   * `automation_skipped` (medium) comes from `automation_runs` (0560): the latest decision of an (asset, policy, rule)
--     is `skipped` and its episode of violation is still the current one. The engine already announces the event
--     `automation.skipped`/`automation.applied`; the consumer re-reads this source for the asset the event names.
--   * `change_organization_suspended` (medium) is a change requested, accepted or prepared in a SUSPENDED organization
--     (04-T7: it is not dispatched, the AGENT defers it). It is the ONE type that may open while the organization is
--     suspended (the fact IS the suspension): `alert_raise_core` exempts it, and the sweeper reads suspended organizations
--     for this source only (`alert_suspended_organizations`). Notifications of a suspended organization stay muted (0270).
--
-- Routines are redefined from their LAST definition (LICOES 12a): `alert_catalog` from 0660, `alert_raise_core` from
-- 0261 (one condition changed) and `alert_reconcile` from 0630 (three branches and the source list). Grants are kept by
-- CREATE OR REPLACE.


CREATE OR REPLACE FUNCTION tarantula.alert_catalog()
RETURNS TABLE (c_type text, c_severity text, c_resolution text, c_required boolean, c_unit text,
               c_default integer, c_min integer, c_max integer, c_source boolean, c_gap text)
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT * FROM (VALUES
        ('agent_offline', 'critical', 'auto', false, 'minutes', 15, 5, 1440, true, NULL::text),
        ('collection_failing', 'medium', 'auto', false, 'failures', 3, 2, 100, true, NULL),
        ('auth_failure', 'critical', 'auto', false, 'failures', 1, 1, 10, true, NULL),
        ('host_key_changed', 'critical', 'auto', true, NULL, NULL, NULL, NULL, true, NULL),
        ('credential_expiring', 'medium', 'auto', false, 'days', 14, 1, 90, true, NULL),
        ('agent_certificate_expiring', 'medium', 'auto', false, 'days', 14, 1, 90, true, NULL),
        ('agent_disk_full', 'critical', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('agent_disk_low', 'low', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('time_untrusted', 'medium', 'auto', true, 'minutes', 5, 1, 60, false, 'agent_does_not_report_time_trust'),
        ('critical_violation', 'critical', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('evaluation_error', 'medium', 'auto', false, 'evaluations', 3, 1, 20, false, 'no_consecutive_evaluation_counter'),
        ('change_outside_window', 'medium', 'manual', false, NULL, NULL, NULL, NULL, false, 'awaiting_04_t12'),
        ('git_export_failed', 'medium', 'auto', false, 'minutes', 60, 15, 1440, true, NULL),
        ('retention_error', 'medium', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('package_expiring', 'medium', 'auto', false, 'days', 7, 1, 45, true, NULL),
        ('artifact_backend_unavailable', 'critical', 'auto', true, 'minutes', 5, 1, 60, false, 'no_storage_health_signal'),
        ('change_failed', 'critical', 'manual', true, NULL, NULL, NULL, NULL, true, NULL),
        ('change_uncertain', 'critical', 'auto', true, NULL, NULL, NULL, NULL, true, NULL),
        ('remediation_cycle_exhausted', 'critical', 'auto', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t5'),
        ('change_offline_unverified', 'medium', 'manual', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t7'),
        -- B7: resolved by a person (accepting or clearing the pin is an administrator's decision, not a condition).
        ('snmp_engine_id_changed', 'critical', 'manual', true, NULL, NULL, NULL, NULL, true, NULL),
        ('automation_skipped', 'medium', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('change_organization_suspended', 'medium', 'auto', false, NULL, NULL, NULL, NULL, true, NULL)
    ) AS catalog (c_type, c_severity, c_resolution, c_required, c_unit, c_default, c_min, c_max, c_source, c_gap)
$$;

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
            IF v_suspended IS DISTINCT FROM false AND p_type <> 'change_organization_suspended' THEN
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
    IF p_source NOT IN ('agents', 'certificates', 'credentials', 'packages', 'git', 'collections', 'compliance', 'host_keys', 'agent_storage', 'automation',
                        'suspended_changes', 'silences') THEN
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

    ELSIF p_source = 'agent_storage' THEN
        -- B8: the LAST state each bound AGENT reported (0610). `full` is `agent_disk_full`, `low` is `agent_disk_low`; a state that
        -- went back to ok, or an AGENT whose binding ended, closes it. An AGENT that stops reporting is `agent_offline`'s business.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(s.agent_instance_id, 'hex'),
            'detail', jsonb_build_object('free_mib', s.free_mib, 'collection_paused', s.collection_paused))
            ORDER BY s.agent_instance_id), '[]'::jsonb) INTO present
        FROM tarantula.agent_storage_state s
        JOIN tarantula.agent_organization_bindings b ON b.agent_instance_id = s.agent_instance_id
            AND b.organization_id = s.organization_id AND b.status = 'active'
        WHERE s.organization_id = p_org AND s.level = 'full';
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'agent_disk_full', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(s.agent_instance_id, 'hex'),
            'detail', jsonb_build_object('free_mib', s.free_mib, 'collection_paused', s.collection_paused))
            ORDER BY s.agent_instance_id), '[]'::jsonb) INTO present
        FROM tarantula.agent_storage_state s
        JOIN tarantula.agent_organization_bindings b ON b.agent_instance_id = s.agent_instance_id
            AND b.organization_id = s.organization_id AND b.status = 'active'
        WHERE s.organization_id = p_org AND s.level = 'low';
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'agent_disk_low', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'automation' THEN
        -- B8 (07-T18): a correction the engine did NOT apply. It starts from the CURRENT violations (active policy, live asset
        -- that is not decommissioned, as the `compliance` source reads them) and looks up the LATEST decision of that very
        -- episode (`since`) by key, so it never reads the whole history. Present when that decision is `skipped`. An `applied`
        -- decision after it (a renewal re-opens the episode), a violation that went away or came back as a new episode, or an
        -- asset that is gone or decommissioned, closes the alert.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'asset', 'id', r.asset_id,
            'discr', r.policy_id || ':' || r.rule_id, 'detail', jsonb_build_object('code', d.code))
            ORDER BY r.asset_id, r.policy_id, r.rule_id), '[]'::jsonb) INTO present
        FROM tarantula.compliance_results r
        JOIN tarantula.policy_state s ON s.organization_id = r.organization_id AND s.policy_id = r.policy_id
            AND s.status = 'active'
        JOIN tarantula.assets a ON a.organization_id = r.organization_id AND a.id = r.asset_id AND a.deleted_at IS NULL
            AND a.status <> 'decommissioned'
        CROSS JOIN LATERAL (
            SELECT run.outcome, run.code FROM tarantula.automation_runs run
            WHERE run.organization_id = r.organization_id AND run.asset_id = r.asset_id AND run.policy_id = r.policy_id
                AND run.rule_id = r.rule_id AND run.violation_since = r.since
            ORDER BY run.at DESC, run.id DESC LIMIT 1
        ) d
        WHERE r.organization_id = p_org AND r.outcome = 'violation' AND (p_asset IS NULL OR r.asset_id = p_asset)
            AND d.outcome = 'skipped';
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'automation_skipped', present, p_asset, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'suspended_changes' THEN
        -- B8 (04-T7, DEC-070/071): a change that is requested, accepted or prepared in a SUSPENDED organization waits (the
        -- SERVER does not dispatch it and the AGENT defers it). Present only while the organization is suspended, so
        -- reactivating it, or the change ending, closes the alert. `alert_raise_core` lets THIS type be opened while suspended.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'change', 'id', c.id,
            'detail', jsonb_build_object('state', c.state)) ORDER BY c.id), '[]'::jsonb) INTO present
        FROM tarantula.changes c
        WHERE c.organization_id = p_org AND c.state IN ('requested', 'authorized', 'prepared')
            AND EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = p_org AND o.status <> 'active');
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'change_organization_suspended', present, NULL, NULL, started);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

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

-- The organizations the sweeper reads for the sources that exist BECAUSE of the suspension (the system only).
CREATE FUNCTION tarantula.alert_suspended_organizations()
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
    RETURN QUERY SELECT o.id FROM tarantula.organizations o WHERE o.status <> 'active' ORDER BY o.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.alert_suspended_organizations() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.alert_suspended_organizations() TO tarantula_runtime;
