CREATE OR REPLACE FUNCTION tarantula.login_identity(target_username text)
RETURNS TABLE(id text, password_hash text, encrypted_totp_secret bytea,
    last_totp_step bigint, is_global_administrator boolean, status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT account.id, account.password_hash, account.encrypted_totp_secret,
        account.last_totp_step, account.is_global_administrator, account.status
    FROM tarantula.users account
    WHERE account.username = lower(target_username)
    LIMIT 1;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.resolve_session(target_token_hash bytea)
RETURNS TABLE(user_id text, is_global_administrator boolean, account_status text,
    created_at timestamptz, last_activity_at timestamptz, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT session.user_id, account.is_global_administrator, account.status,
        session.created_at, session.last_activity_at, session.expires_at
    FROM tarantula.sessions session
    JOIN tarantula.users account ON account.id = session.user_id
    WHERE session.token_hash = target_token_hash AND session.revoked_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.consume_totp_step(target_user_id text, target_step bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id() THEN RETURN false; END IF;
    UPDATE tarantula.users SET last_totp_step = target_step
    WHERE id = target_user_id AND status = 'active' AND last_totp_step < target_step;
    RETURN FOUND;
END
$$;

DROP POLICY users_scope ON tarantula.users;
CREATE POLICY users_scope ON tarantula.users
    USING (
        tarantula.is_global_administrator()
        OR id = tarantula.current_user_id()
        OR EXISTS (
            SELECT 1 FROM tarantula.memberships membership
            WHERE membership.organization_id = tarantula.current_organization_id()
                AND membership.user_id = id AND membership.status = 'active'
        )
    )
    WITH CHECK (tarantula.is_global_administrator() OR id = tarantula.current_user_id());

REVOKE UPDATE ON tarantula.users FROM tarantula_runtime;
GRANT UPDATE (last_totp_step) ON tarantula.users TO tarantula_runtime;
