-- 04-T5, review of the Senior (0230 is immutable: everything here replaces or adds).
--
--   * C1  The TOTP that confirms: attempts of one person are SERIAL and counted BEFORE the code is checked. `reauth_begin`
--         upserts the row of the person and takes `FOR UPDATE` on it (held until the reauthentication transaction ends, which
--         includes the check of the code), refuses while locked, and counts the attempt; `reauth_fail` locks at the 5th failure
--         in 15 minutes (the lock is 15 minutes); `reauth_clear` (0230) zeroes on a right code. `reauth_record_failure` of 0230
--         counted AFTER the check and read the lock without the row lock: parallel guesses could all be checked first. It is
--         taken from the runtime.
--   * C5  `changes_due`: an offline job that was handed out is listed only when ITS WINDOW has ended (before that nothing can be
--         decided about it, and a thousand of them starved the changes behind them); the list pages by cursor
--         (`updated_at`, `id`) and can be asked for one organization (a suite, a console), NULL = every one.
--   * M4  `reconciled` leaves the UPDATE grant of the runtime: nothing reconciles yet (an uncertain change leaves it by a person,
--         or by the late report of its AGENT), and the guard would let a bare `reconciled = true` complete an uncertain change.
--
-- (0230 replaced `jobs_collection_shape` with DROP + ADD, which validates the table under lock; this migration does not touch
-- it. If it is touched again: `ADD ... NOT VALID` and `VALIDATE CONSTRAINT`.)

CREATE FUNCTION tarantula.reauth_begin(p_org text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_row tarantula.reauth_throttles%ROWTYPE;
    v_now timestamptz := clock_timestamp();
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'the organization or the person of the context is not the requested one' USING ERRCODE = 'PTA20';
    END IF;
    INSERT INTO tarantula.reauth_throttles (organization_id, user_id, failures, window_started_at)
    VALUES (p_org, tarantula.current_user_id(), 0, v_now)
    ON CONFLICT (organization_id, user_id) DO NOTHING;
    SELECT * INTO v_row FROM tarantula.reauth_throttles
    WHERE organization_id = p_org AND user_id = tarantula.current_user_id() FOR UPDATE;
    IF v_row.locked_until IS NOT NULL AND v_row.locked_until > v_now THEN
        RETURN ceil(extract(epoch FROM v_row.locked_until - v_now))::integer;
    END IF;
    IF v_row.window_started_at < v_now - interval '15 minutes' OR v_row.locked_until IS NOT NULL THEN
        v_row.failures := 0;
        v_row.window_started_at := v_now;
    END IF;
    UPDATE tarantula.reauth_throttles
    SET failures = v_row.failures + 1, window_started_at = v_row.window_started_at, locked_until = NULL
    WHERE organization_id = p_org AND user_id = tarantula.current_user_id();
    RETURN 0;
END
$$;

-- The code was wrong: from the 5th counted attempt of the window on, the person is locked. Returns the seconds locked (0: not yet).
-- Runs in the transaction that holds the row (`reauth_begin`).
CREATE FUNCTION tarantula.reauth_fail(p_org text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_failures integer;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'the organization or the person of the context is not the requested one' USING ERRCODE = 'PTA20';
    END IF;
    SELECT failures INTO v_failures FROM tarantula.reauth_throttles
    WHERE organization_id = p_org AND user_id = tarantula.current_user_id() FOR UPDATE;
    IF v_failures IS NOT NULL AND v_failures >= 5 THEN
        UPDATE tarantula.reauth_throttles SET failures = 0, locked_until = clock_timestamp() + interval '15 minutes'
        WHERE organization_id = p_org AND user_id = tarantula.current_user_id();
    END IF;
    RETURN tarantula.reauth_locked_seconds(p_org);
END
$$;
REVOKE ALL ON FUNCTION tarantula.reauth_begin(text), tarantula.reauth_fail(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.reauth_begin(text), tarantula.reauth_fail(text) TO tarantula_runtime;
REVOKE EXECUTE ON FUNCTION tarantula.reauth_record_failure(text) FROM tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- C5: the work of the system, without the offline jobs that cannot be decided yet, by cursor
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.changes_due(integer);
CREATE FUNCTION tarantula.changes_due(p_limit integer, p_org text, p_after_at timestamptz, p_after_id text)
RETURNS TABLE (organization_id text, change_id text, updated_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    -- The list crosses organizations: only the system asks for it, never a person's session.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'a person does not list the work of the system' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT change.organization_id, change.id, change.updated_at
    FROM tarantula.changes change
    LEFT JOIN tarantula.jobs job ON job.organization_id = change.organization_id AND job.id = change.apply_job_id
    WHERE (p_org IS NULL OR change.organization_id = p_org)
        AND (p_after_at IS NULL OR (change.updated_at, change.id) > (p_after_at, p_after_id))
        AND (change.state IN ('authorized', 'verifying')
            OR (change.state IN ('prepared', 'started') AND job.id IS NOT NULL AND (
                (job.state = 'accepted' AND job.authorized_until <= clock_timestamp())
                -- Handed out and the lease is over: without offline writing that settles it; WITH it nothing can be decided
                -- until the window ends (an offline report may still come).
                OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp()
                    AND (NOT change.offline_ok OR job.authorized_until <= clock_timestamp()))
                OR (job.state = 'running' AND (job.lease_expires_at <= clock_timestamp()
                    OR job.started_at <= clock_timestamp() - make_interval(secs => tarantula.max_collection_job_seconds()))))))
    ORDER BY change.updated_at, change.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.changes_due(integer, text, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.changes_due(integer, text, timestamptz, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- M4
-- ---------------------------------------------------------------------------------------------

REVOKE UPDATE (reconciled) ON tarantula.changes FROM tarantula_runtime;
