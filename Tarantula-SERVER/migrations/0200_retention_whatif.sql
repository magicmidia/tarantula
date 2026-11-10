-- 03-T16 (P-32, DEC-127 #4): the "what if" of the retention. An administrator proposes a policy
-- (an age and/or a number of versions) and learns what it WOULD remove, what it would leave
-- protected and what the grace of 24 hours would still hold back, before saving it. Nothing is
-- written: the answer is a read of the same decision the purge takes (DEC-128 #3), not a copy of it.
--
-- How the decision is shared (0171 is integrated and immutable; this replaces routines):
--   * `retention_assets_for`  : the cheap pre-filter of 0171 (`retention_candidate_assets`) on plain
--                               criteria; `retention_candidate_assets` now only reads the policy and
--                               calls it;
--   * `retention_decide`      : the body of the decision of 0171 (`retention_candidates`) on plain
--                               criteria (age, number, grace state of the previous policy), returning
--                               every version that meets the criteria with the facts the verdict needs
--                               (protected, due now, due once the grace is over);
--   * `retention_candidates`  : reads the policy of the organization and keeps the rows that are due
--                               now, exactly as before: the purge and the estimate still call it;
--   * `retention_artifact_needed` : the two reasons an artifact stays (a version that stays uses it; a
--                               deduplication ticket of the last 40 days), used by the release of the
--                               purge and by the preview, so the artifacts counted are the artifacts
--                               released;
--   * `retention_whatif`      : the proposed criteria through `retention_decide`, with the previous
--                               policy chosen as the stamp trigger of 0171 would choose it if the
--                               proposal were saved now.
-- Nothing here writes. `retention_whatif` is callable by the runtime; the rest is internal.

-- ---------------------------------------------------------------------------------------------
-- The pre-filter on plain criteria
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.retention_assets_for(
    p_organization_id text,
    p_after text,
    p_limit integer,
    p_asset_id text,
    p_max_age_days integer,
    p_keep_versions integer
)
RETURNS TABLE (r_asset_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moment timestamptz := clock_timestamp();
    age_cutoff timestamptz;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_max_age_days IS NOT NULL THEN
        age_cutoff := moment - make_interval(secs => p_max_age_days::double precision * 86400);
    END IF;
    RETURN QUERY
    SELECT s.asset_id
    FROM tarantula.asset_configuration_state s
    WHERE s.organization_id = p_organization_id
        AND (p_after IS NULL OR s.asset_id > p_after)
        AND (p_asset_id IS NULL OR s.asset_id = p_asset_id)
        -- A number of versions: an asset with no more than that has nothing outside it.
        AND (p_keep_versions IS NULL OR s.versions_count > p_keep_versions)
        -- An age: an asset with no version older than the cutoff has nothing past it.
        AND (p_max_age_days IS NULL OR EXISTS (
            SELECT 1 FROM tarantula.config_versions old_version
            WHERE old_version.organization_id = s.organization_id AND old_version.asset_id = s.asset_id
                AND old_version.created_at < age_cutoff))
    ORDER BY s.asset_id
    LIMIT p_limit;
END
$$;
REVOKE ALL ON FUNCTION tarantula.retention_assets_for(text, text, integer, text, integer, integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION tarantula.retention_candidate_assets(
    p_organization_id text,
    p_after text DEFAULT NULL,
    p_limit integer DEFAULT NULL,
    p_asset_id text DEFAULT NULL
)
RETURNS TABLE (r_asset_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    policy tarantula.retention_policies%ROWTYPE;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT * INTO policy FROM tarantula.retention_policies p
    WHERE p.organization_id = p_organization_id AND p.enabled;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- Inside the grace a policy that follows a disabled one removes nothing yet (M1 of 0171).
    IF policy.updated_at + tarantula.retention_policy_grace() > clock_timestamp() AND NOT policy.previous_enabled THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT a.r_asset_id
    FROM tarantula.retention_assets_for(p_organization_id, p_after, p_limit, p_asset_id,
        policy.max_age_days, policy.keep_versions) a;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The decision on plain criteria (the body of `retention_candidates` of 0171)
-- ---------------------------------------------------------------------------------------------

-- Returns every version of the assets that can have one that meets the criteria (age and/or number,
-- by arrival order), with:
--   r_shielded      a protection or a live reference keeps it whatever the criteria say;
--   r_due           due NOW: meets the criteria, is not shielded and, while `p_probation` (the policy
--                   is younger than the grace), is also due under the previous policy (which, when it
--                   was not enabled, makes nothing due);
--   r_due_steady    due once the grace is over (`r_due` without the probation);
--   r_all_due(_steady) every version of the asset is due: what lets the current version of an asset
--                   whose restore window is over leave with the rest.
-- Errors: PTA20 the transaction's organization context is not the organization; 22023 no criterion.
CREATE FUNCTION tarantula.retention_decide(
    p_organization_id text,
    p_asset_id text,
    p_max_age_days integer,
    p_keep_versions integer,
    p_probation boolean,
    p_previous_enabled boolean,
    p_previous_max_age_days integer,
    p_previous_keep_versions integer
)
RETURNS TABLE (
    r_version_id bytea,
    r_asset_id text,
    r_logical_bytes bigint,
    r_created_at timestamptz,
    r_is_current boolean,
    r_asset_gone boolean,
    r_shielded boolean,
    r_due boolean,
    r_due_steady boolean,
    r_all_due boolean,
    r_all_due_steady boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    window_days integer;
    moment timestamptz := clock_timestamp();
    age_cutoff timestamptz;
    previous_age_cutoff timestamptz;
    gone_cutoff timestamptz;
    prior_global text;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_max_age_days IS NULL AND p_keep_versions IS NULL THEN
        RAISE EXCEPTION 'a retention decision needs a criterion' USING ERRCODE = '22023';
    END IF;
    SELECT s.asset_purge_after_days INTO window_days FROM tarantula.inventory_settings s WHERE s.singleton;
    IF window_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    -- A fixed number of seconds: calendar days would shift with the session time zone.
    IF p_max_age_days IS NOT NULL THEN
        age_cutoff := moment - make_interval(secs => p_max_age_days::double precision * 86400);
    END IF;
    IF p_probation AND p_previous_max_age_days IS NOT NULL THEN
        previous_age_cutoff := moment - make_interval(secs => p_previous_max_age_days::double precision * 86400);
    END IF;
    gone_cutoff := moment - make_interval(secs => window_days::double precision * 86400);

    -- `assets` admits a member acting as a user or the global administrator; the scheduler is neither.
    -- Raised for this one statement only and restored right after (the pattern of ingestion).
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    WITH history AS (
        SELECT v.id AS version_id, v.asset_id AS asset_id, v.logical_bytes AS logical_bytes,
            v.created_at AS created_at,
            -- The kept number counts ARRIVAL order (M3 of 0171): the order the SERVER confirmed the
            -- versions, which a device with a wrong clock cannot change.
            row_number() OVER (PARTITION BY v.asset_id ORDER BY v.sequence_number DESC) AS place,
            (asset.deleted_at IS NOT NULL AND asset.deleted_at <= gone_cutoff) AS asset_gone,
            COALESCE(state.current_version_id = v.id, false) AS is_current,
            (EXISTS (SELECT 1 FROM tarantula.config_version_protections shield
                     WHERE shield.organization_id = v.organization_id AND shield.version_id = v.id)
             OR EXISTS (SELECT 1 FROM tarantula.config_version_references held
                     WHERE held.organization_id = v.organization_id AND held.version_id = v.id
                         AND (held.expires_at IS NULL OR held.expires_at > moment))) AS shielded
        FROM tarantula.config_versions v
        JOIN tarantula.assets asset ON asset.organization_id = v.organization_id AND asset.id = v.asset_id
        LEFT JOIN tarantula.asset_configuration_state state
            ON state.organization_id = v.organization_id AND state.asset_id = v.asset_id
        WHERE v.organization_id = p_organization_id
            AND v.asset_id IN (SELECT a.r_asset_id FROM tarantula.retention_assets_for(
                p_organization_id, NULL, NULL, p_asset_id, p_max_age_days, p_keep_versions) a)
    ), judged AS (
        -- DEC-027, for a live and a deleted asset alike: with both criteria a version leaves only
        -- when its age is exceeded AND it is outside the kept number.
        SELECT h.*,
            ((p_max_age_days IS NULL OR h.created_at < age_cutoff)
                AND (p_keep_versions IS NULL OR h.place > p_keep_versions)) AS meets
        FROM history h
    ), graded AS (
        SELECT j.*,
            (NOT j.shielded AND j.meets) AS due_steady,
            (NOT j.shielded AND j.meets
                AND (NOT p_probation OR (
                    p_previous_enabled
                    AND (p_previous_max_age_days IS NULL OR j.created_at < previous_age_cutoff)
                    AND (p_previous_keep_versions IS NULL OR j.place > p_previous_keep_versions)))
            ) AS due
        FROM judged j
    ), whole AS (
        SELECT g.*,
            bool_and(g.due) OVER (PARTITION BY g.asset_id) AS asset_all_due,
            bool_and(g.due_steady) OVER (PARTITION BY g.asset_id) AS asset_all_due_steady
        FROM graded g
    )
    SELECT w.version_id, w.asset_id, w.logical_bytes, w.created_at, w.is_current, w.asset_gone,
        w.shielded, w.due, w.due_steady, w.asset_all_due, w.asset_all_due_steady
    FROM whole w
    WHERE w.meets;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.retention_decide(text, text, integer, integer, boolean, boolean, integer, integer) FROM PUBLIC;

-- The decision of the policy in force (same signature and result as 0171): the rows due NOW. The
-- current version of a live asset is never due; that of a gone one only with the rest.
CREATE OR REPLACE FUNCTION tarantula.retention_candidates(p_organization_id text, p_asset_id text DEFAULT NULL)
RETURNS TABLE (
    r_version_id bytea,
    r_asset_id text,
    r_logical_bytes bigint,
    r_created_at timestamptz,
    r_is_current boolean,
    r_asset_gone boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    policy tarantula.retention_policies%ROWTYPE;
    probation boolean;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT * INTO policy FROM tarantula.retention_policies p
    WHERE p.organization_id = p_organization_id AND p.enabled;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- M1 of 0171: while a change of the policy is younger than the grace, a version is due only if it
    -- is due under the new policy AND under the last policy that was in force for the whole grace
    -- (which may be "disabled": then nothing is due). A looser policy loses nothing by this: what it
    -- removes, the previous one removed already.
    probation := policy.updated_at + tarantula.retention_policy_grace() > clock_timestamp();
    IF probation AND NOT policy.previous_enabled THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT d.r_version_id, d.r_asset_id, d.r_logical_bytes, d.r_created_at, d.r_is_current, d.r_asset_gone
    FROM tarantula.retention_decide(p_organization_id, p_asset_id, policy.max_age_days, policy.keep_versions,
        probation, policy.previous_enabled, policy.previous_max_age_days, policy.previous_keep_versions) d
    WHERE d.r_due AND (NOT d.r_is_current OR (d.r_asset_gone AND d.r_all_due));
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Why an artifact stays (shared by the release of the purge and by the preview)
-- ---------------------------------------------------------------------------------------------

-- True when the artifact must NOT be released: a version outside `p_doomed` still uses it (the purge
-- calls it after the deletion, with no doomed set; the preview before, with the versions it counts),
-- or, for a live asset, a deduplication ticket of the last window handed it out again (a report may
-- still be on its way to use it, and the AGENT that got the ticket has already released its own copy).
-- The ticket that CREATED the artifact does not count (its report is the version that is leaving).
CREATE FUNCTION tarantula.retention_artifact_needed(
    p_organization_id text,
    p_artifact bytea,
    p_doomed bytea[],
    p_asset_gone boolean,
    p_moment timestamptz
)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (SELECT 1 FROM tarantula.config_versions v
            WHERE v.organization_id = p_organization_id
                AND (v.raw_artifact_id = p_artifact OR v.normalized_artifact_id = p_artifact
                    OR v.sanitized_artifact_id = p_artifact)
                AND NOT (v.id = ANY(COALESCE(p_doomed, '{}'::bytea[]))))
        OR (NOT p_asset_gone AND EXISTS (SELECT 1 FROM tarantula.artifact_upload_tickets t
            WHERE t.committed_artifact_id = p_artifact AND t.deduplicated
                AND t.committed_at > p_moment - tarantula.retention_in_transit_window()))
$$;
REVOKE ALL ON FUNCTION tarantula.retention_artifact_needed(text, bytea, bytea[], boolean, timestamptz) FROM PUBLIC;

-- The release of 0171, with the two reasons to keep an artifact moved to the function above.
CREATE OR REPLACE FUNCTION tarantula.retention_release_artifacts(p_organization_id text, p_artifacts bytea[], p_asset_gone boolean)
RETURNS TABLE (r_count bigint, r_bytes bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    target bytea;
    stored tarantula.config_artifacts%ROWTYPE;
    moment timestamptz := clock_timestamp();
    released bigint := 0;
    released_bytes bigint := 0;
BEGIN
    FOR target IN SELECT DISTINCT x FROM unnest(COALESCE(p_artifacts, '{}')) AS x ORDER BY x LOOP
        SELECT * INTO stored FROM tarantula.config_artifacts k
        WHERE k.organization_id = p_organization_id AND k.id = target AND k.state = 'committed';
        CONTINUE WHEN NOT FOUND;
        PERFORM pg_advisory_xact_lock(hashtextextended(
            'artifact|' || stored.organization_id || '|' || COALESCE(stored.asset_id, '') || '|'
            || stored.representation || '|' || encode(stored.sha256, 'hex'), 0));
        -- Still needed by a version that stays, or by a ticket that may still be used (not for a gone
        -- asset, which takes no report any more).
        CONTINUE WHEN tarantula.retention_artifact_needed(p_organization_id, stored.id, '{}', p_asset_gone, moment);
        UPDATE tarantula.config_artifacts SET state = 'purged', purged_at = moment WHERE id = stored.id;
        -- A report that still names this content finds a clear answer (`artifact_purged`) instead of
        -- waiting for an upload that will never come. A gone asset takes no report.
        IF NOT p_asset_gone AND stored.asset_id IS NOT NULL THEN
            INSERT INTO tarantula.config_artifact_purges (organization_id, asset_id, representation, sha256, purged_at)
            VALUES (stored.organization_id, stored.asset_id, stored.representation, stored.sha256, moment)
            ON CONFLICT (organization_id, asset_id, representation, sha256) DO UPDATE SET purged_at = EXCLUDED.purged_at;
        END IF;
        released := released + 1;
        released_bytes := released_bytes + stored.size_bytes;
    END LOOP;
    RETURN QUERY SELECT released, released_bytes;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The "what if": one row per asset where the proposal would remove or protect something
-- ---------------------------------------------------------------------------------------------

-- `r_versions` are the versions the proposal removes once its grace is over (the eventual effect, the
-- number to judge it by); `r_in_grace` is how many of them the grace of 24 hours still holds back
-- when the proposal is saved now (it is the stricter of two policies: the last matured one and the
-- proposal; with no policy in force, all of them); `r_protected` are versions the criteria select
-- that a protection or a reference keeps. `r_artifacts` and `r_artifact_bytes` are the artifacts the
-- release would turn into tombstones for the versions counted in `r_versions` (a gone asset that
-- loses all its history also loses what its collections left). Nothing is written.
-- Errors: PTA20 wrong organization context; 22023 no criterion or one out of its range.
CREATE FUNCTION tarantula.retention_whatif(
    p_organization_id text,
    p_max_age_days integer,
    p_keep_versions integer
)
RETURNS TABLE (
    r_asset_id text,
    r_asset_gone boolean,
    r_versions bigint,
    r_in_grace bigint,
    r_protected bigint,
    r_logical_bytes bigint,
    r_artifacts bigint,
    r_artifact_bytes bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_policy tarantula.retention_policies%ROWTYPE;
    moment timestamptz := clock_timestamp();
    previous_enabled boolean := false;
    previous_age integer;
    previous_keep integer;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF (p_max_age_days IS NULL AND p_keep_versions IS NULL)
        OR (p_max_age_days IS NOT NULL AND p_max_age_days NOT BETWEEN 1 AND 36500)
        OR (p_keep_versions IS NOT NULL AND p_keep_versions NOT BETWEEN 1 AND 1000000) THEN
        RAISE EXCEPTION 'invalid retention proposal' USING ERRCODE = '22023';
    END IF;
    -- The policy the stamp trigger (0171) would compare the proposal with if it were saved now.
    SELECT * INTO current_policy FROM tarantula.retention_policies p WHERE p.organization_id = p_organization_id;
    IF FOUND THEN
        IF current_policy.updated_at + tarantula.retention_policy_grace() <= moment THEN
            previous_enabled := current_policy.enabled;
            previous_age := current_policy.max_age_days;
            previous_keep := current_policy.keep_versions;
        ELSE
            previous_enabled := current_policy.previous_enabled;
            previous_age := current_policy.previous_max_age_days;
            previous_keep := current_policy.previous_keep_versions;
        END IF;
    END IF;
    RETURN QUERY
    WITH decided AS (
        SELECT d.*,
            (d.r_due_steady AND (NOT d.r_is_current OR (d.r_asset_gone AND d.r_all_due_steady))) AS removed,
            (d.r_due AND (NOT d.r_is_current OR (d.r_asset_gone AND d.r_all_due))) AS removed_now,
            -- A current version of a live asset is kept whatever the proposal says: not "protected".
            (d.r_shielded AND NOT (d.r_is_current AND NOT d.r_asset_gone)) AS kept_by_shield
        FROM tarantula.retention_decide(p_organization_id, NULL, p_max_age_days, p_keep_versions,
            true, previous_enabled, previous_age, previous_keep) d
    ), per_asset AS (
        SELECT x.r_asset_id AS asset_id,
            bool_or(x.r_asset_gone) AS gone,
            bool_or(x.r_all_due_steady) AS everything,
            count(*) FILTER (WHERE x.removed) AS versions,
            count(*) FILTER (WHERE x.removed AND NOT x.removed_now) AS in_grace,
            count(*) FILTER (WHERE x.kept_by_shield) AS protected,
            COALESCE(sum(x.r_logical_bytes) FILTER (WHERE x.removed), 0)::bigint AS logical_bytes,
            COALESCE(array_agg(x.r_version_id) FILTER (WHERE x.removed), '{}'::bytea[]) AS doomed
        FROM decided x
        GROUP BY x.r_asset_id
    )
    SELECT p.asset_id, p.gone, p.versions, p.in_grace, p.protected, p.logical_bytes,
        released.n, released.bytes
    FROM per_asset p
    CROSS JOIN LATERAL (
        SELECT count(*)::bigint AS n, COALESCE(sum(k.size_bytes), 0)::bigint AS bytes
        FROM tarantula.config_artifacts k
        WHERE k.organization_id = p_organization_id AND k.state = 'committed'
            AND k.id IN (
                SELECT v.raw_artifact_id FROM tarantula.config_versions v
                    WHERE v.organization_id = p_organization_id AND v.id = ANY(p.doomed)
                UNION SELECT v.normalized_artifact_id FROM tarantula.config_versions v
                    WHERE v.organization_id = p_organization_id AND v.id = ANY(p.doomed)
                UNION SELECT v.sanitized_artifact_id FROM tarantula.config_versions v
                    WHERE v.organization_id = p_organization_id AND v.id = ANY(p.doomed)
                -- A gone asset that loses all its history loses what its collections left too.
                UNION SELECT a.id FROM tarantula.config_artifacts a
                    WHERE p.gone AND p.everything AND a.organization_id = p_organization_id
                        AND a.asset_id = p.asset_id AND a.state = 'committed')
            AND NOT tarantula.retention_artifact_needed(p_organization_id, k.id, p.doomed, p.gone, moment)
    ) released
    WHERE p.versions > 0 OR p.protected > 0
    ORDER BY p.asset_id;
END
$$;
REVOKE ALL ON FUNCTION tarantula.retention_whatif(text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.retention_whatif(text, integer, integer) TO tarantula_runtime;
