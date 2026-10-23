CREATE FUNCTION tarantula.rotate_own_totp(
    target_user_id text,
    target_encrypted_secret bytea,
    expected_last_step bigint,
    target_totp_step bigint,
    target_session_token_hash bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_last_step bigint;
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR target_session_token_hash IS DISTINCT FROM
            decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
        OR NOT EXISTS (
            SELECT 1 FROM tarantula.sessions session
            WHERE session.token_hash = target_session_token_hash
                AND session.user_id = target_user_id
                AND session.revoked_at IS NULL
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
            FOR UPDATE
        ) THEN
        RETURN false;
    END IF;

    SELECT last_totp_step INTO current_last_step
    FROM tarantula.users
    WHERE id = target_user_id AND status = 'active'
    FOR UPDATE;
    IF NOT FOUND OR current_last_step IS DISTINCT FROM expected_last_step
        OR target_totp_step <= expected_last_step THEN
        RETURN false;
    END IF;

    UPDATE tarantula.users
    SET encrypted_totp_secret = target_encrypted_secret,
        last_totp_step = target_totp_step,
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_user_id;

    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL;
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION tarantula.rotate_own_totp(text, bytea, bigint, bigint, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.rotate_own_totp(text, bytea, bigint, bigint, bytea) TO tarantula_runtime;

DROP POLICY audit_events_insert_scope ON tarantula.audit_events;
CREATE POLICY audit_events_insert_scope ON tarantula.audit_events FOR INSERT WITH CHECK (
    actor_user_id = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id()
        OR (organization_id IS NULL AND action IN ('auth.login', 'auth.logout', 'auth.password_changed', 'auth.totp_rotated'))
    )
);
