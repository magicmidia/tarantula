-- 04-T3, review of the Senior (CONTRATO-OND-04): 0210 is immutable, so every correction lives here.
--
--   * A result that LEAVES the current state leaves a record: an AFTER DELETE trigger on `compliance_results`
--     writes `removed` to the trail whoever deletes (the cascade of a purged asset, a rule that left the
--     revision, the sweep of a retired policy, the pruning of an asset that left the scope). The routine no
--     longer writes `removed` itself (it would be twice). All the rows one call writes share the instant
--     `tarantula.compliance_at`, so the routine can tell the caller what changed (the `compliance.changed`
--     event, for the alerts of 04-T8, which must not poll by IDENTITY: ids are not commit-ordered).
--   * `compliance_prune_scope` (the end of a run) removes the pairs of assets that are no longer in the scope
--     of the current revision; `compliance_retired_sweep` removes the results of retired policies. Both in
--     bounded batches, a pair at a time under the lock of the pair.
--   * The closed-day aggregate counts only ACTIVE policies at the revision they are on now (what the summary
--     shows), so it cannot count a retired policy or an old revision forever.
--   * The sweep of ended exceptions only returns pairs it can still evaluate (active policy, current
--     revision, live asset); a retired policy or a deleted asset kept `excepted` rows that filled the 500 places.
--   * The stamp of a pair is now in MICROSECONDS and an evaluation with an instant that is not newer than the
--     recorded one is refused (`<=`, PTA44): at the same second a slower worker with v1 overwrote v2.
--   * A run is fenced by `attempts`: progress, lease renewal and finish carry the attempt that claimed the run
--     and a worker whose run was taken over is refused (PTA46) instead of processing it twice.
--
-- Error codes added: PTA46 the run was taken over by another worker (or is no longer running).

-- ---------------------------------------------------------------------------------------------
-- `removed` on record, whoever deletes the current state
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.compliance_results_removed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    INSERT INTO tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, from_outcome, to_outcome,
        from_fingerprint, to_fingerprint, policy_revision, config_version_id, severity, reason, at)
    VALUES (OLD.organization_id, OLD.asset_id, OLD.policy_id, OLD.rule_id, OLD.outcome, 'removed',
        OLD.fingerprint, NULL, OLD.policy_revision, OLD.config_version_id, OLD.severity, NULL,
        COALESCE(NULLIF(current_setting('tarantula.compliance_at', true), '')::timestamptz, clock_timestamp()));
    RETURN OLD;
END
$$;
CREATE TRIGGER compliance_results_removed AFTER DELETE ON tarantula.compliance_results
    FOR EACH ROW EXECUTE FUNCTION tarantula.compliance_results_removed();
REVOKE ALL ON FUNCTION tarantula.compliance_results_removed() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Recording a result (replaces 0210: microseconds, `<=`, the list of what changed, `removed` by the trigger)
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.compliance_record(text, text, text, bigint, timestamptz, jsonb);
CREATE FUNCTION tarantula.compliance_record(
    p_organization_id text, p_asset_id text, p_policy_id text, p_revision bigint,
    p_evaluated_at timestamptz, p_results jsonb
) RETURNS TABLE (r_changed integer, r_unchanged integer, r_removed integer, r_changes jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    asset_present boolean;
    state_row tarantula.policy_state%ROWTYPE;
    document jsonb;
    rule_ids text[];
    given_ids text[];
    stamp timestamptz;
    item jsonb;
    current_row tarantula.compliance_results%ROWTYPE;
    new_fingerprint bytea;
    new_version bytea;
    changed integer := 0;
    unchanged integer := 0;
    removed integer := 0;
    instant timestamptz := clock_timestamp();
    change_list jsonb;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- The writers of the engine are the work of the system (the consumer, the worker): a session of a
    -- person never calls them, so nobody can forge a result through the API's own context.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_asset_id IS NULL OR p_policy_id IS NULL OR p_revision IS NULL OR p_revision < 1
        OR p_results IS NULL OR jsonb_typeof(p_results) <> 'array'
        OR jsonb_array_length(p_results) NOT BETWEEN 1 AND 200 THEN
        RAISE EXCEPTION 'invalid compliance results' USING ERRCODE = '22023';
    END IF;
    -- The evaluation instant comes from the central clock (DEC-036): a value far from it is refused.
    IF p_evaluated_at IS NULL OR p_evaluated_at NOT BETWEEN instant - interval '5 minutes' AND instant + interval '1 minute' THEN
        RAISE EXCEPTION 'the evaluation instant is outside the central clock window' USING ERRCODE = 'PTA43';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT TRUE INTO asset_present FROM tarantula.assets asset
    WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id AND asset.deleted_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF asset_present IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'the asset is not available in the organization' USING ERRCODE = 'PTA03';
    END IF;
    -- One writer per pair: two evaluations of the same (asset, policy) take turns here.
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:compliance:' || p_asset_id || ':' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state state
    WHERE state.organization_id = p_organization_id AND state.policy_id = p_policy_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    IF state_row.current_revision IS DISTINCT FROM p_revision THEN
        RAISE EXCEPTION 'the revision is no longer the current one' USING ERRCODE = 'PTA41';
    END IF;
    SELECT convert_from(revision.canonical, 'UTF8')::jsonb INTO document FROM tarantula.policy_revisions revision
    WHERE revision.policy_id = p_policy_id AND revision.revision = p_revision AND revision.status = 'published';
    SELECT array_agg(rule ->> 'id' ORDER BY rule ->> 'id') INTO rule_ids FROM jsonb_array_elements(document -> 'rules') rule;
    SELECT array_agg(entry ->> 'rule_id' ORDER BY entry ->> 'rule_id') INTO given_ids FROM jsonb_array_elements(p_results) entry;
    IF rule_ids IS DISTINCT FROM given_ids THEN
        RAISE EXCEPTION 'the results are not exactly the rules of the revision' USING ERRCODE = 'PTA42';
    END IF;
    -- A slower worker with older inputs cannot overwrite a newer evaluation of the pair; the stamp is in
    -- microseconds and an instant that is not NEWER than the recorded one is refused (at the same second
    -- the worker that read v1 first used to overwrite the consumer that evaluated v2).
    SELECT last_evaluated_at INTO stamp FROM tarantula.compliance_asset_state state
    WHERE state.organization_id = p_organization_id AND state.asset_id = p_asset_id AND state.policy_id = p_policy_id
    FOR UPDATE;
    IF stamp IS NOT NULL AND p_evaluated_at <= stamp THEN
        RAISE EXCEPTION 'a newer evaluation of the pair is already recorded' USING ERRCODE = 'PTA44';
    END IF;
    -- Every row of this call (also the `removed` ones, written by the trigger) carries the same instant.
    PERFORM set_config('tarantula.compliance_at', instant::text, true);

    FOR item IN SELECT value FROM jsonb_array_elements(p_results) LOOP
        IF (item ->> 'fingerprint') !~ '^[0-9a-f]{64}$'
            OR (item ->> 'config_version_id' IS NOT NULL AND (item ->> 'config_version_id') !~ '^[0-9a-f]{32}$') THEN
            RAISE EXCEPTION 'invalid compliance result' USING ERRCODE = '22023';
        END IF;
        new_fingerprint := decode(item ->> 'fingerprint', 'hex');
        new_version := CASE WHEN item ->> 'config_version_id' IS NULL THEN NULL ELSE decode(item ->> 'config_version_id', 'hex') END;
        SELECT * INTO current_row FROM tarantula.compliance_results result
        WHERE result.organization_id = p_organization_id AND result.asset_id = p_asset_id
            AND result.policy_id = p_policy_id AND result.rule_id = item ->> 'rule_id'
        FOR UPDATE;
        IF NOT FOUND THEN
            INSERT INTO tarantula.compliance_results (organization_id, asset_id, policy_id, rule_id, outcome, severity, reason,
                fingerprint, evidence, policy_revision, config_version_id, since)
            VALUES (p_organization_id, p_asset_id, p_policy_id, item ->> 'rule_id', item ->> 'outcome', item ->> 'severity',
                item ->> 'reason', new_fingerprint, item -> 'evidence', p_revision, new_version, instant);
            INSERT INTO tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, from_outcome, to_outcome,
                from_fingerprint, to_fingerprint, policy_revision, config_version_id, severity, reason, at)
            VALUES (p_organization_id, p_asset_id, p_policy_id, item ->> 'rule_id', NULL, item ->> 'outcome',
                NULL, new_fingerprint, p_revision, new_version, item ->> 'severity', item ->> 'reason', instant);
            changed := changed + 1;
        ELSIF current_row.fingerprint <> new_fingerprint THEN
            UPDATE tarantula.compliance_results SET outcome = item ->> 'outcome', severity = item ->> 'severity',
                reason = item ->> 'reason', fingerprint = new_fingerprint, evidence = item -> 'evidence',
                policy_revision = p_revision, config_version_id = new_version, since = instant
            WHERE organization_id = p_organization_id AND asset_id = p_asset_id
                AND policy_id = p_policy_id AND rule_id = item ->> 'rule_id';
            INSERT INTO tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, from_outcome, to_outcome,
                from_fingerprint, to_fingerprint, policy_revision, config_version_id, severity, reason, at)
            VALUES (p_organization_id, p_asset_id, p_policy_id, item ->> 'rule_id', current_row.outcome, item ->> 'outcome',
                current_row.fingerprint, new_fingerprint, p_revision, new_version, item ->> 'severity', item ->> 'reason', instant);
            changed := changed + 1;
        ELSE
            unchanged := unchanged + 1;
        END IF;
    END LOOP;

    -- Rules of an older revision that the new one no longer has: out of the current state; the trigger
    -- puts `removed` on the trail.
    DELETE FROM tarantula.compliance_results result
    WHERE result.organization_id = p_organization_id AND result.asset_id = p_asset_id AND result.policy_id = p_policy_id
        AND NOT (result.rule_id = ANY (rule_ids));
    GET DIAGNOSTICS removed = ROW_COUNT;

    -- One UPDATE per (asset, policy), not per rule.
    INSERT INTO tarantula.compliance_asset_state (organization_id, asset_id, policy_id, policy_revision, last_evaluated_at, last_outcome_counts)
    VALUES (p_organization_id, p_asset_id, p_policy_id, p_revision, p_evaluated_at,
        (SELECT jsonb_object_agg(counted.outcome, counted.total)
         FROM (SELECT entry ->> 'outcome' AS outcome, count(*) AS total FROM jsonb_array_elements(p_results) entry GROUP BY 1) counted))
    ON CONFLICT (organization_id, asset_id, policy_id) DO UPDATE
    SET policy_revision = EXCLUDED.policy_revision, last_evaluated_at = EXCLUDED.last_evaluated_at,
        last_outcome_counts = EXCLUDED.last_outcome_counts;

    SELECT COALESCE(jsonb_agg(jsonb_build_object('id', change.id, 'rule_id', change.rule_id, 'from', change.from_outcome,
            'to', change.to_outcome, 'severity', change.severity, 'reason', change.reason) ORDER BY change.id), '[]'::jsonb)
    INTO change_list
    FROM tarantula.compliance_changes change
    WHERE change.organization_id = p_organization_id AND change.asset_id = p_asset_id
        AND change.policy_id = p_policy_id AND change.at = instant;
    PERFORM set_config('tarantula.compliance_at', '', true);

    RETURN QUERY SELECT changed, unchanged, removed, change_list;
END
$$;
REVOKE ALL ON FUNCTION tarantula.compliance_record(text, text, text, bigint, timestamptz, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.compliance_record(text, text, text, bigint, timestamptz, jsonb) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The pairs that leave the current state without a new evaluation
-- ---------------------------------------------------------------------------------------------

-- At the end of a run of the CURRENT revision: the pairs of assets that are no longer in the scope of that
-- revision (the tags or the site changed, the asset was deleted or decommissioned) leave the current state,
-- on record. At most `p_limit` assets per call (the worker calls until it returns 0); the lock of the pair
-- is taken for each one. Nothing for a revision that is no longer the current one or a retired policy (the
-- sweep of retired policies does that). Limitation: an asset that came back into the scope between the read
-- and the lock is pruned and recreated by its next evaluation (the trail shows both).
CREATE FUNCTION tarantula.compliance_prune_scope(p_organization_id text, p_policy_id text, p_revision bigint, p_limit integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    scope jsonb;
    target record;
    pruned integer := 0;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid page size' USING ERRCODE = '22023';
    END IF;
    SELECT convert_from(revision.canonical, 'UTF8')::jsonb -> 'scope' INTO scope
    FROM tarantula.policy_state state
    JOIN tarantula.policy_revisions revision
        ON revision.policy_id = state.policy_id AND revision.revision = state.current_revision AND revision.status = 'published'
    WHERE state.organization_id = p_organization_id AND state.policy_id = p_policy_id
        AND state.status = 'active' AND state.current_revision = p_revision;
    IF scope IS NULL THEN
        RETURN 0;
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR target IN
        SELECT DISTINCT result.asset_id
        FROM tarantula.compliance_results result
        WHERE result.organization_id = p_organization_id AND result.policy_id = p_policy_id
            AND NOT EXISTS (
                SELECT 1
                FROM tarantula.assets asset
                LEFT JOIN LATERAL (
                    SELECT dm.model_id
                    FROM tarantula.asset_configuration_state cfg
                    JOIN tarantula.config_versions version ON version.organization_id = cfg.organization_id AND version.id = cfg.current_version_id
                    JOIN tarantula.device_models dm ON dm.model_sha256 = version.device_model_sha256
                    WHERE cfg.organization_id = asset.organization_id AND cfg.asset_id = asset.id
                ) AS model ON true
                WHERE asset.organization_id = result.organization_id AND asset.id = result.asset_id
                    AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
                    AND tarantula.compliance_in_scope(scope, asset.tags, asset.site_id, model.model_id))
        ORDER BY result.asset_id
        LIMIT p_limit
    LOOP
        PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:compliance:' || target.asset_id || ':' || p_policy_id, 0));
        DELETE FROM tarantula.compliance_results
        WHERE organization_id = p_organization_id AND asset_id = target.asset_id AND policy_id = p_policy_id;
        DELETE FROM tarantula.compliance_asset_state
        WHERE organization_id = p_organization_id AND asset_id = target.asset_id AND policy_id = p_policy_id;
        pruned := pruned + 1;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN pruned;
END
$$;

-- The results of RETIRED policies leave the current state, on record, in bounded batches (the worker calls
-- it until it returns 0). Across organizations (the worker has no context); identifiers only.
CREATE FUNCTION tarantula.compliance_retired_sweep(p_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    removed integer;
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid page size' USING ERRCODE = '22023';
    END IF;
    WITH doomed AS (
        SELECT result.organization_id, result.asset_id, result.policy_id, result.rule_id
        FROM tarantula.compliance_results result
        JOIN tarantula.policy_state state ON state.organization_id = result.organization_id AND state.policy_id = result.policy_id
        WHERE state.status = 'retired'
        ORDER BY result.organization_id, result.asset_id, result.policy_id, result.rule_id
        LIMIT p_limit
    )
    DELETE FROM tarantula.compliance_results result
    USING doomed
    WHERE result.organization_id = doomed.organization_id AND result.asset_id = doomed.asset_id
        AND result.policy_id = doomed.policy_id AND result.rule_id = doomed.rule_id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    -- The stamp of a retired policy goes too (it is not history: the trail is).
    DELETE FROM tarantula.compliance_asset_state stamp
    USING tarantula.policy_state state
    WHERE state.organization_id = stamp.organization_id AND state.policy_id = stamp.policy_id AND state.status = 'retired';
    RETURN removed;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Sweeps and aggregates that only look at what is still current
-- ---------------------------------------------------------------------------------------------

-- Only the pairs that can still be evaluated: an ACTIVE policy at its CURRENT revision and a live asset. A
-- retired policy or a deleted asset kept `excepted` rows that filled the places of the sweep for ever.
CREATE OR REPLACE FUNCTION tarantula.compliance_expired_exceptions(p_limit integer)
RETURNS TABLE (r_organization_id text, r_asset_id text, r_policy_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT DISTINCT result.organization_id, result.asset_id, result.policy_id
    FROM tarantula.compliance_results result
    JOIN tarantula.policy_state state
        ON state.organization_id = result.organization_id AND state.policy_id = result.policy_id
        AND state.status = 'active' AND state.current_revision = result.policy_revision
    JOIN tarantula.assets asset
        ON asset.organization_id = result.organization_id AND asset.id = result.asset_id
        AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
    WHERE result.reason = 'excepted'
        AND NOT EXISTS (
            SELECT 1 FROM tarantula.policy_exceptions e
            WHERE e.organization_id = result.organization_id AND e.policy_id = result.policy_id
                AND e.asset_id = result.asset_id AND e.revoked_at IS NULL AND e.valid_until > clock_timestamp()
                AND (e.rule_id IS NULL OR e.rule_id = result.rule_id))
    ORDER BY result.organization_id, result.asset_id, result.policy_id
    LIMIT LEAST(GREATEST(p_limit, 1), 1000);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- The state at the END of the UTC day, rebuilt from the trail, counting only what the summary counts: an
-- ACTIVE policy at the revision it is on now. (Approximation, documented: policy and revision are judged
-- at the time of the rollup, which runs right after the day closes.)
CREATE OR REPLACE FUNCTION tarantula.compliance_daily_rollup(p_organization_id text, p_day date) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    inserted integer;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_day IS NULL OR p_day >= (clock_timestamp() AT TIME ZONE 'UTC')::date THEN
        RAISE EXCEPTION 'only a closed day is aggregated' USING ERRCODE = 'PTA45';
    END IF;
    IF EXISTS (SELECT 1 FROM tarantula.compliance_daily daily WHERE daily.organization_id = p_organization_id AND daily.day = p_day) THEN
        RETURN 0;
    END IF;
    WITH last_state AS (
        SELECT DISTINCT ON (change.asset_id, change.policy_id, change.rule_id)
            change.policy_id, change.severity, change.to_outcome, change.policy_revision
        FROM tarantula.compliance_changes change
        WHERE change.organization_id = p_organization_id AND change.at < ((p_day + 1)::timestamp AT TIME ZONE 'UTC')
        ORDER BY change.asset_id, change.policy_id, change.rule_id, change.at DESC, change.id DESC
    )
    INSERT INTO tarantula.compliance_daily (organization_id, day, policy_id, severity, outcome, total)
    SELECT p_organization_id, p_day, last_state.policy_id, last_state.severity, last_state.to_outcome, count(*)
    FROM last_state
    JOIN tarantula.policy_state state
        ON state.organization_id = p_organization_id AND state.policy_id = last_state.policy_id
        AND state.status = 'active' AND state.current_revision = last_state.policy_revision
    WHERE last_state.to_outcome <> 'removed'
    GROUP BY last_state.policy_id, last_state.severity, last_state.to_outcome
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    RETURN inserted;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- A run fenced by the attempt that claimed it, and a lease renewed per asset
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.evaluation_run_progress(text, text, text, integer, integer, integer, integer);
DROP FUNCTION tarantula.evaluation_run_finish(text, text, text);

-- One finished batch: the counters, the resume point and the lease. False when the run must stop (a
-- cancellation was requested). PTA46 when the run is no longer this worker's (another claim took it over).
CREATE FUNCTION tarantula.evaluation_run_progress(
    p_organization_id text, p_run_id text, p_attempt integer, p_after text,
    p_evaluated integer, p_errored integer, p_aborted integer, p_lease_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    run tarantula.evaluation_runs%ROWTYPE;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_evaluated < 0 OR p_errored < 0 OR p_aborted < 0 OR p_lease_seconds NOT BETWEEN 10 AND 3600 THEN
        RAISE EXCEPTION 'invalid progress' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO run FROM tarantula.evaluation_runs r
    WHERE r.id = p_run_id AND r.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such evaluation run' USING ERRCODE = 'PTA31';
    END IF;
    IF run.status <> 'running' OR run.attempts IS DISTINCT FROM p_attempt THEN
        RAISE EXCEPTION 'the evaluation run was taken over by another worker' USING ERRCODE = 'PTA46';
    END IF;
    UPDATE tarantula.evaluation_runs
    SET assets_evaluated = assets_evaluated + p_evaluated, assets_errored = assets_errored + p_errored,
        assets_aborted = assets_aborted + p_aborted, resume_after = p_after,
        claimed_until = clock_timestamp() + make_interval(secs => p_lease_seconds)
    WHERE id = run.id;
    RETURN NOT run.cancel_requested;
END
$$;

-- The lease, renewed after each asset: 200 assets of up to 3 x 30 s do not fit in one lease, and a live
-- run must not look dead to another worker. False when a cancellation was requested.
CREATE FUNCTION tarantula.evaluation_run_renew(p_organization_id text, p_run_id text, p_attempt integer, p_lease_seconds integer)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    run tarantula.evaluation_runs%ROWTYPE;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 10 AND 3600 THEN
        RAISE EXCEPTION 'invalid lease' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO run FROM tarantula.evaluation_runs r
    WHERE r.id = p_run_id AND r.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such evaluation run' USING ERRCODE = 'PTA31';
    END IF;
    IF run.status <> 'running' OR run.attempts IS DISTINCT FROM p_attempt THEN
        RAISE EXCEPTION 'the evaluation run was taken over by another worker' USING ERRCODE = 'PTA46';
    END IF;
    UPDATE tarantula.evaluation_runs
    SET claimed_until = clock_timestamp() + make_interval(secs => p_lease_seconds)
    WHERE id = run.id;
    RETURN NOT run.cancel_requested;
END
$$;

CREATE FUNCTION tarantula.evaluation_run_finish(p_organization_id text, p_run_id text, p_attempt integer, p_status text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    run tarantula.evaluation_runs%ROWTYPE;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_status IS NULL OR p_status NOT IN ('finished', 'cancelled', 'failed') THEN
        RAISE EXCEPTION 'invalid final status' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.evaluation_runs
    SET status = p_status, finished_at = clock_timestamp(), claimed_until = NULL
    WHERE id = p_run_id AND organization_id = p_organization_id AND status = 'running' AND attempts = p_attempt
    RETURNING * INTO run;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the evaluation run was taken over by another worker' USING ERRCODE = 'PTA46';
    END IF;
    PERFORM tarantula.evaluation_audit(p_organization_id,
        CASE p_status WHEN 'cancelled' THEN 'evaluation.run_cancelled' ELSE 'evaluation.run_finished' END,
        CASE p_status WHEN 'failed' THEN 'failed' ELSE 'completed' END, run);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Privileges
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON FUNCTION tarantula.compliance_prune_scope(text, text, bigint, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_retired_sweep(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_run_progress(text, text, integer, text, integer, integer, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_run_renew(text, text, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_run_finish(text, text, integer, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION tarantula.compliance_prune_scope(text, text, bigint, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_retired_sweep(integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_run_progress(text, text, integer, text, integer, integer, integer, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_run_renew(text, text, integer, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_run_finish(text, text, integer, text) TO tarantula_runtime;
