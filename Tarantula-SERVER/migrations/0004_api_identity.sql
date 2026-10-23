CREATE FUNCTION tarantula.login_identity(target_username text)
RETURNS TABLE(id text, password_hash text, encrypted_totp_secret bytea,
    last_totp_step bigint, is_global_administrator boolean, status text)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT account.id, account.password_hash, account.encrypted_totp_secret,
        account.last_totp_step, account.is_global_administrator, account.status
    FROM tarantula.users account
    WHERE account.username = lower(target_username)
    LIMIT 1
$$;

CREATE FUNCTION tarantula.login_throttle_status(target_username text)
RETURNS TABLE(failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT CASE WHEN throttle.locked_until <= clock_timestamp() THEN 0 ELSE throttle.failures END,
        GREATEST(0, COALESCE(EXTRACT(epoch FROM throttle.locked_until - clock_timestamp())::integer, 0))
    FROM tarantula.login_throttles throttle
    WHERE throttle.username = lower(target_username)
$$;

CREATE FUNCTION tarantula.login_failed_attempt(target_username text)
RETURNS TABLE(failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior tarantula.login_throttles%ROWTYPE;
BEGIN
    SELECT * INTO prior FROM tarantula.login_throttles
        WHERE username = lower(target_username) FOR UPDATE;
    IF FOUND AND prior.locked_until IS NOT NULL AND prior.locked_until > clock_timestamp() THEN
        RETURN QUERY SELECT prior.failures,
            GREATEST(0, EXTRACT(epoch FROM prior.locked_until - clock_timestamp())::integer);
        RETURN;
    END IF;
    INSERT INTO tarantula.login_throttles(username, failures, locked_until, updated_at)
    VALUES (lower(target_username), 1, NULL, clock_timestamp())
    ON CONFLICT (username) DO UPDATE SET
        failures = CASE WHEN tarantula.login_throttles.locked_until IS NOT NULL
            AND tarantula.login_throttles.locked_until <= clock_timestamp()
            THEN 1 ELSE tarantula.login_throttles.failures + 1 END,
        locked_until = CASE
            WHEN tarantula.login_throttles.locked_until IS NOT NULL
                AND tarantula.login_throttles.locked_until <= clock_timestamp() THEN NULL
            WHEN tarantula.login_throttles.failures + 1 >= 5
                THEN clock_timestamp() + interval '15 minutes'
            ELSE NULL END,
        updated_at = clock_timestamp();
    RETURN QUERY SELECT throttle.failures,
        GREATEST(0, COALESCE(EXTRACT(epoch FROM throttle.locked_until - clock_timestamp())::integer, 0))
    FROM tarantula.login_throttles throttle WHERE throttle.username = lower(target_username);
END
$$;

CREATE FUNCTION tarantula.login_clear_failures(target_username text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    DELETE FROM tarantula.login_throttles WHERE username = lower(target_username)
$$;

CREATE FUNCTION tarantula.consume_totp_step(target_user_id text, target_step bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    UPDATE tarantula.users SET last_totp_step = target_step, updated_at = clock_timestamp()
    WHERE id = target_user_id AND status = 'active' AND last_totp_step < target_step;
    RETURN FOUND;
END
$$;

CREATE FUNCTION tarantula.resolve_session(target_token_hash bytea)
RETURNS TABLE(user_id text, is_global_administrator boolean, account_status text,
    created_at timestamptz, last_activity_at timestamptz, expires_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT session.user_id, account.is_global_administrator, account.status,
        session.created_at, session.last_activity_at, session.expires_at
    FROM tarantula.sessions session
    JOIN tarantula.users account ON account.id = session.user_id
    WHERE session.token_hash = target_token_hash AND session.revoked_at IS NULL
$$;

REVOKE ALL ON FUNCTION tarantula.login_identity(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.login_throttle_status(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.login_failed_attempt(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.login_clear_failures(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.consume_totp_step(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.resolve_session(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.login_identity(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.login_throttle_status(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.login_failed_attempt(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.login_clear_failures(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.consume_totp_step(text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.resolve_session(bytea) TO tarantula_runtime;

DROP POLICY audit_events_insert_scope ON tarantula.audit_events;
CREATE POLICY audit_events_insert_scope ON tarantula.audit_events FOR INSERT WITH CHECK (
    actor_user_id = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id()
        OR (organization_id IS NULL AND action IN ('auth.login', 'auth.logout'))
    )
);
