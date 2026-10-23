-- Phase B1d: findings of the independent review of 0033/0034 (DEC-098). 0033 and 0034 are already
-- applied in the laboratory, so every change is made here.
--
-- * `change_own_password` only moves the TOTP step FORWARD (a guard in SQL, not only in the API):
--   a login that consumed the same or a later step while the change waited for the remote service
--   can never be overwritten by an older step.
-- * `password_check_organizations` also requires a live session context.
-- * Sessions are marked by the DATABASE on insert (`password_change_pending`), and the runtime can
--   no longer update the mark: it may only touch `last_activity_at` and `revoked_at`, the two columns
--   the API writes.
-- * The stored endpoint never carries a port (DEC-110): `:443` is dropped, any other port is
--   cleared back to the default service, and the CHECK no longer accepts one.

-- ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tarantula.change_own_password(
    target_user_id text,
    target_password_hash text,
    target_totp_step bigint,
    target_session_token_hash bytea,
    target_remote_verified boolean
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR target_remote_verified IS NULL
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
    WHERE id = target_user_id AND status = 'active' AND last_totp_step < target_totp_step;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- After the trigger cleared it: true only when this very password was checked remotely.
    IF target_remote_verified THEN
        UPDATE tarantula.users SET password_remote_verified = true WHERE id = target_user_id;
    END IF;

    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL;
    RETURN true;
END
$$;

-- ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tarantula.password_check_organizations(target_user_id text)
RETURNS TABLE(id text, name text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR NOT tarantula.runtime_session_context_matches() THEN
        RAISE EXCEPTION 'password check organizations denied' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT o.id, o.name
    FROM tarantula.memberships m
    JOIN tarantula.organizations o ON o.id = m.organization_id
    JOIN tarantula.organization_password_check c ON c.organization_id = o.id
    WHERE m.user_id = target_user_id
        AND m.status = 'active' AND o.status = 'active' AND c.enabled
    ORDER BY lower(o.name), o.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The mark is computed on insert, whoever inserts; the runtime cannot rewrite it afterwards.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.mark_new_session() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    NEW.password_change_required := tarantula.password_change_pending(NEW.user_id);
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.mark_new_session() FROM PUBLIC;

CREATE TRIGGER sessions_mark_pending
    BEFORE INSERT ON tarantula.sessions
    FOR EACH ROW
    EXECUTE FUNCTION tarantula.mark_new_session();

REVOKE UPDATE ON tarantula.sessions FROM tarantula_runtime;
GRANT UPDATE (last_activity_at, revoked_at) ON tarantula.sessions TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The endpoint is stored without a port. The singleton is protected by forced RLS (its policies
-- need a live session), so the clean-up lifts the force for its own statement only.
-- ---------------------------------------------------------------------------------------------
ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY;
UPDATE tarantula.password_check_settings
SET endpoint = CASE
        WHEN endpoint ~ '^https://[^/:]+:443(/|$)' THEN regexp_replace(endpoint, '^(https://[^/:]+):443', '\1')
        ELSE NULL
    END,
    revision = revision + 1,
    updated_at = clock_timestamp()
WHERE endpoint ~ '^https://[^/]+:[0-9]+(/|$)';
ALTER TABLE tarantula.password_check_settings FORCE ROW LEVEL SECURITY;

ALTER TABLE tarantula.password_check_settings DROP CONSTRAINT password_check_settings_endpoint_check;
ALTER TABLE tarantula.password_check_settings ADD CONSTRAINT password_check_settings_endpoint_check
    CHECK (endpoint IS NULL OR (char_length(endpoint) <= 2048
        AND endpoint ~ '^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(/[A-Za-z0-9._~/-]*)?$'));
