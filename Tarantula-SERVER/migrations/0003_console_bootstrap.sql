CREATE TABLE tarantula.bootstrap_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    locked_until timestamptz,
    completed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO tarantula.bootstrap_state (singleton) VALUES (true);
REVOKE ALL ON tarantula.bootstrap_state FROM PUBLIC;

CREATE FUNCTION tarantula.bootstrap_status()
RETURNS TABLE(completed boolean, failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT state.completed_at IS NOT NULL OR EXISTS (
            SELECT 1 FROM tarantula.users WHERE is_global_administrator
        ),
        CASE WHEN state.locked_until IS NOT NULL AND state.locked_until <= clock_timestamp()
            THEN 0 ELSE state.failed_attempts END,
        GREATEST(0, COALESCE(EXTRACT(epoch FROM state.locked_until - clock_timestamp())::integer, 0))
    FROM tarantula.bootstrap_state state WHERE singleton
$$;

CREATE FUNCTION tarantula.bootstrap_failed_attempt()
RETURNS TABLE(failed_attempts integer, locked_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE state tarantula.bootstrap_state%ROWTYPE;
BEGIN
    SELECT * INTO state FROM tarantula.bootstrap_state WHERE singleton FOR UPDATE;
    IF state.locked_until IS NOT NULL AND state.locked_until > clock_timestamp() THEN
        RETURN QUERY SELECT state.failed_attempts, state.locked_until;
        RETURN;
    END IF;
    IF state.locked_until IS NOT NULL AND state.locked_until <= clock_timestamp() THEN
        state.failed_attempts := 0;
    END IF;
    state.failed_attempts := LEAST(state.failed_attempts + 1, 5);
    state.locked_until := CASE WHEN state.failed_attempts = 5
        THEN clock_timestamp() + interval '15 minutes' ELSE NULL END;
    UPDATE tarantula.bootstrap_state SET failed_attempts = state.failed_attempts,
        locked_until = state.locked_until, updated_at = clock_timestamp() WHERE singleton;
    RETURN QUERY SELECT state.failed_attempts, state.locked_until;
END
$$;

CREATE FUNCTION tarantula.bootstrap_finish(
    target_username text, target_email text, target_display_name text,
    target_password_hash text, target_totp_secret bytea, target_totp_step bigint
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE created_id text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:first-administrator'));
    IF EXISTS (SELECT 1 FROM tarantula.users WHERE is_global_administrator)
        OR EXISTS (SELECT 1 FROM tarantula.bootstrap_state WHERE singleton AND completed_at IS NOT NULL)
    THEN RAISE EXCEPTION 'bootstrap already completed' USING ERRCODE = '23505'; END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    INSERT INTO tarantula.users(username, email, display_name, password_hash,
        encrypted_totp_secret, last_totp_step, is_global_administrator)
    VALUES (target_username, NULLIF(target_email, ''), target_display_name,
        target_password_hash, target_totp_secret, target_totp_step, true)
    RETURNING id INTO created_id;
    PERFORM set_config('tarantula.user_id', created_id, true);
    INSERT INTO tarantula.bootstrap_state(singleton, failed_attempts, locked_until, completed_at, updated_at)
    VALUES (true, 0, NULL, clock_timestamp(), clock_timestamp())
    ON CONFLICT (singleton) DO UPDATE SET failed_attempts = 0, locked_until = NULL,
        completed_at = clock_timestamp(), updated_at = clock_timestamp();
    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome,
        correlation_id, details)
    VALUES (created_id, NULL, 'bootstrap.first_administrator_created', 'completed',
        gen_random_uuid()::text, '{}'::jsonb);
    RETURN created_id;
END
$$;

REVOKE ALL ON FUNCTION tarantula.bootstrap_status() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.bootstrap_failed_attempt() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.bootstrap_finish(text, text, text, text, bytea, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.bootstrap_status() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.bootstrap_failed_attempt() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.bootstrap_finish(text, text, text, text, bytea, bigint) TO tarantula_runtime;
