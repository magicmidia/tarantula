CREATE FUNCTION tarantula.change_own_password(
    target_user_id text,
    target_password_hash text,
    target_totp_step bigint,
    target_session_token_hash bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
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

    UPDATE tarantula.users
    SET password_hash = target_password_hash,
        last_totp_step = target_totp_step,
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_user_id AND status = 'active';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL;
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION tarantula.change_own_password(text, text, bigint, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.change_own_password(text, text, bigint, bytea) TO tarantula_runtime;

DROP POLICY audit_events_insert_scope ON tarantula.audit_events;
CREATE POLICY audit_events_insert_scope ON tarantula.audit_events FOR INSERT WITH CHECK (
    actor_user_id = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id()
        OR (organization_id IS NULL AND action IN ('auth.login', 'auth.logout', 'auth.password_changed'))
    )
);
