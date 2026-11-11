-- 04-T3, closing of the review of the Senior (CONTRATO-OND-04): 0210 and 0211 are immutable, so every correction lives here.
--
--   * The pruning of the scope and the sweep of retired policies hand back, PAIR by pair, the list of what
--     they removed (the `removed` rows the trigger of 0211 wrote), as `compliance_record` does, so that the
--     SERVER can announce `compliance.changed` for each pair. (The comment in the header of 0211 says the
--     routines of 0211 do not tell the caller what changed: this migration changes that.)
--   * Pruning: after the lock of the pair it checks again whether the asset came back into the scope and
--     skips it if so (the shared test `compliance_asset_in_scope` is one function now, not a copy).
--   * The sweep of retired policies deletes the stamp (`compliance_asset_state`) only of the pairs of the
--     batch it deleted, not of every retired policy of every organization at each call.
--   * `compliance_expired_exceptions` is the work of the system like its siblings (no session of a person).
--   * The instant the trigger writes (`tarantula.compliance_at`) must be within a short window of the
--     central clock: a stale or forged value is ignored (the central clock is used).

-- ---------------------------------------------------------------------------------------------
-- The scope test, in one place
-- ---------------------------------------------------------------------------------------------

-- True when the asset is alive, not decommissioned and inside `p_scope` NOW (tags, site, model of its current
-- configuration). Internal helper of the routines below (they run as the owner, with the asset rows visible);
-- nobody else gets EXECUTE.
CREATE FUNCTION tarantula.compliance_asset_in_scope(p_organization_id text, p_asset_id text, p_scope jsonb) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.assets asset
        LEFT JOIN LATERAL (
            SELECT dm.model_id
            FROM tarantula.asset_configuration_state cfg
            JOIN tarantula.config_versions version ON version.organization_id = cfg.organization_id AND version.id = cfg.current_version_id
            JOIN tarantula.device_models dm ON dm.model_sha256 = version.device_model_sha256
            WHERE cfg.organization_id = asset.organization_id AND cfg.asset_id = asset.id
        ) AS model ON true
        WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id
            AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
            AND tarantula.compliance_in_scope(p_scope, asset.tags, asset.site_id, model.model_id))
$$;
REVOKE ALL ON FUNCTION tarantula.compliance_asset_in_scope(text, text, jsonb) FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- The instant of the trail, inside a window of the central clock
-- ---------------------------------------------------------------------------------------------

-- Replaces 0211: `tarantula.compliance_at` is honoured only when it reads as a timestamp within 5 minutes
-- before and 1 minute after the central clock (the window `compliance_record` itself accepts); anything else
-- (a stale value left in the transaction, a forged one, text that is not a timestamp) writes the central
-- clock. No exception block: it would cost a subtransaction per deleted row.
CREATE OR REPLACE FUNCTION tarantula.compliance_results_removed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    instant timestamptz := clock_timestamp();
    given text := current_setting('tarantula.compliance_at', true);
    stamp timestamptz;
BEGIN
    IF given ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:.]+[+-][0-9]{2}(:[0-9]{2})?$' THEN
        stamp := given::timestamptz;
    END IF;
    IF stamp IS NULL OR stamp NOT BETWEEN instant - interval '5 minutes' AND instant + interval '1 minute' THEN
        stamp := instant;
    END IF;
    INSERT INTO tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, from_outcome, to_outcome,
        from_fingerprint, to_fingerprint, policy_revision, config_version_id, severity, reason, at)
    VALUES (OLD.organization_id, OLD.asset_id, OLD.policy_id, OLD.rule_id, OLD.outcome, 'removed',
        OLD.fingerprint, NULL, OLD.policy_revision, OLD.config_version_id, OLD.severity, NULL, stamp);
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION tarantula.compliance_results_removed() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- The pairs that leave the current state without a new evaluation, now with the list of what left
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.compliance_prune_scope(text, text, bigint, integer);
DROP FUNCTION tarantula.compliance_retired_sweep(integer);

-- As in 0211 (assets that left the scope of the current revision, at most `p_limit` per call, the lock of the
-- pair for each), plus: after the lock the scope is judged AGAIN (an asset that came back into it while this
-- call waited for the lock is not pruned: its results stay and the evaluation that brought it back is not
-- undone), and one row comes back per pruned pair, `r_changes` being the `removed` entries it wrote (same shape
-- as `compliance_record`: id, rule_id, from, to, severity, reason, by id). The worker calls until no row comes
-- back; a whole batch skipped by the second look ends the loop early and the next run goes on.
CREATE FUNCTION tarantula.compliance_prune_scope(p_organization_id text, p_policy_id text, p_revision bigint, p_limit integer)
RETURNS TABLE (r_asset_id text, r_changes jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    scope jsonb;
    target record;
    instant timestamptz;
    change_list jsonb;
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
    PERFORM set_config('tarantula.compliance_at', '', true);
    SELECT convert_from(revision.canonical, 'UTF8')::jsonb -> 'scope' INTO scope
    FROM tarantula.policy_state state
    JOIN tarantula.policy_revisions revision
        ON revision.policy_id = state.policy_id AND revision.revision = state.current_revision AND revision.status = 'published'
    WHERE state.organization_id = p_organization_id AND state.policy_id = p_policy_id
        AND state.status = 'active' AND state.current_revision = p_revision;
    IF scope IS NULL THEN
        RETURN;
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR target IN
        SELECT result.asset_id
        FROM (SELECT DISTINCT held.asset_id
              FROM tarantula.compliance_results held
              WHERE held.organization_id = p_organization_id AND held.policy_id = p_policy_id) result
        WHERE NOT tarantula.compliance_asset_in_scope(p_organization_id, result.asset_id, scope)
        ORDER BY result.asset_id
        LIMIT p_limit
    LOOP
        PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:compliance:' || target.asset_id || ':' || p_policy_id, 0));
        -- Under the lock: the asset may have come back into the scope while this call waited for it.
        IF tarantula.compliance_asset_in_scope(p_organization_id, target.asset_id, scope) THEN
            CONTINUE;
        END IF;
        instant := clock_timestamp();
        PERFORM set_config('tarantula.compliance_at', instant::text, true);
        DELETE FROM tarantula.compliance_results
        WHERE organization_id = p_organization_id AND asset_id = target.asset_id AND policy_id = p_policy_id;
        DELETE FROM tarantula.compliance_asset_state
        WHERE organization_id = p_organization_id AND asset_id = target.asset_id AND policy_id = p_policy_id;
        SELECT jsonb_agg(jsonb_build_object('id', change.id, 'rule_id', change.rule_id, 'from', change.from_outcome,
                'to', change.to_outcome, 'severity', change.severity, 'reason', change.reason) ORDER BY change.id)
        INTO change_list
        FROM tarantula.compliance_changes change
        WHERE change.organization_id = p_organization_id AND change.asset_id = target.asset_id
            AND change.policy_id = p_policy_id AND change.at = instant AND change.to_outcome = 'removed';
        PERFORM set_config('tarantula.compliance_at', '', true);
        IF change_list IS NOT NULL THEN
            RETURN QUERY SELECT target.asset_id, change_list;
        END IF;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- The results of RETIRED policies leave the current state, on record, in bounded batches (rows). One row comes
-- back per (organization, asset, policy) of the batch with the `removed` entries it wrote and the greatest
-- revision among them (a pair cut by the limit comes back again with the rest). The stamp of a pair is deleted
-- with its rows, and only for the pairs of the batch: it used to delete the stamps of every retired policy of
-- every organization at each call. Across organizations (the worker has no context); identifiers only.
CREATE FUNCTION tarantula.compliance_retired_sweep(p_limit integer)
RETURNS TABLE (r_organization_id text, r_asset_id text, r_policy_id text, r_policy_revision bigint, r_changes jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    instant timestamptz := clock_timestamp();
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid page size' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.compliance_at', instant::text, true);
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
    RETURN QUERY
    WITH batch AS (
        SELECT change.organization_id AS organization_id, change.asset_id AS asset_id, change.policy_id AS policy_id,
            max(change.policy_revision) AS revision,
            jsonb_agg(jsonb_build_object('id', change.id, 'rule_id', change.rule_id, 'from', change.from_outcome,
                'to', change.to_outcome, 'severity', change.severity, 'reason', change.reason) ORDER BY change.id) AS changes
        FROM tarantula.compliance_changes change
        WHERE change.at = instant AND change.to_outcome = 'removed'
        GROUP BY change.organization_id, change.asset_id, change.policy_id
    ), stamps AS (
        -- The stamp of a retired policy goes with its rows (it is not history: the trail is).
        DELETE FROM tarantula.compliance_asset_state stamp
        USING batch
        WHERE stamp.organization_id = batch.organization_id AND stamp.asset_id = batch.asset_id
            AND stamp.policy_id = batch.policy_id
        RETURNING 1
    )
    SELECT batch.organization_id, batch.asset_id, batch.policy_id, batch.revision, batch.changes FROM batch;
    PERFORM set_config('tarantula.compliance_at', '', true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The sweep of ended exceptions: the work of the system, like the rest of the area
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.compliance_expired_exceptions(p_limit integer)
RETURNS TABLE (r_organization_id text, r_asset_id text, r_policy_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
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

-- ---------------------------------------------------------------------------------------------
-- Privileges (the dropped functions come back with PUBLIC; CREATE OR REPLACE keeps the old ones, repeated anyway)
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON FUNCTION tarantula.compliance_prune_scope(text, text, bigint, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_retired_sweep(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_expired_exceptions(integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION tarantula.compliance_prune_scope(text, text, bigint, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_retired_sweep(integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_expired_exceptions(integer) TO tarantula_runtime;
