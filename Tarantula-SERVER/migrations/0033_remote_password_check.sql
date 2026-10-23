-- DEC-053/063/098/108 (DEC-098 phase B1): remote k-anonymity password check.
--
-- * `users.password_remote_verified`: true only when the CURRENT password passed the remote check
--   when it was set. Accounts are created, bootstrapped and recovered with false. The flag is
--   written only by `change_own_password` (the runtime has no column privilege on it).
-- * `password_check_settings`: installation-wide endpoint and timeout (DEC-108), a singleton like
--   `instance_settings`; NULL endpoint = the default service, NULL timeout = the module default.
-- * `organization_password_check`: per-organization on/off switch (default off). A missing row means
--   "off, revision 1"; the first change creates the row at revision 2.
-- * `password_change_required(user)`: the session gate. Derived from the tables on every call, never
--   from session state, so it follows organization/membership/switch changes immediately.
--
-- Neither table is reachable by the runtime role: every access goes through the SECURITY DEFINER
-- routines below, which re-verify the live session, and FORCE ROW LEVEL SECURITY applies to them.

ALTER TABLE tarantula.users
    ADD COLUMN password_remote_verified boolean NOT NULL DEFAULT false;

-- ---------------------------------------------------------------------------------------------
-- Installation settings (global administrator only)
-- ---------------------------------------------------------------------------------------------
CREATE TABLE tarantula.password_check_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    -- Normalized by the SERVER (`Endpoint::parse`); the CHECK is only a backstop: https, DNS-looking
    -- host, optional port and path of unreserved characters.
    endpoint text
        CHECK (endpoint IS NULL OR (char_length(endpoint) <= 2048
            AND endpoint ~ '^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$')),
    timeout_ms integer CHECK (timeout_ms IS NULL OR timeout_ms BETWEEN 1 AND 30000),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by text REFERENCES tarantula.users(id)
);

INSERT INTO tarantula.password_check_settings (singleton) VALUES (true);

ALTER TABLE tarantula.password_check_settings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.password_check_settings FROM PUBLIC, tarantula_runtime;

CREATE POLICY password_check_settings_read ON tarantula.password_check_settings
    FOR SELECT
    USING (tarantula.runtime_session_context_matches());
CREATE POLICY password_check_settings_write ON tarantula.password_check_settings
    FOR UPDATE
    USING (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator())
    WITH CHECK (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator());
ALTER TABLE tarantula.password_check_settings FORCE ROW LEVEL SECURITY;

CREATE FUNCTION tarantula.read_password_check_settings()
RETURNS TABLE(endpoint text, timeout_ms integer, revision bigint,
    updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.runtime_session_context_matches() OR NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'password check settings denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT s.endpoint, s.timeout_ms, s.revision,
        floor(extract(epoch FROM s.updated_at))::bigint, s.updated_by
    FROM tarantula.password_check_settings s WHERE s.singleton;
END
$$;

-- `set_*` = false leaves the field unchanged; true with NULL clears it (back to the default).
-- `updated` is false on a stale revision.
CREATE FUNCTION tarantula.update_password_check_settings(
    expected_revision bigint,
    set_endpoint boolean,
    new_endpoint text,
    set_timeout boolean,
    new_timeout_ms integer
)
RETURNS TABLE(updated boolean, endpoint text, timeout_ms integer, revision bigint,
    updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    did_update boolean;
BEGIN
    IF NOT tarantula.runtime_session_context_matches() OR NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'password check settings denied' USING ERRCODE = '42501';
    END IF;
    IF expected_revision IS NULL OR expected_revision < 1 THEN
        RAISE EXCEPTION 'invalid password check settings request' USING ERRCODE = '22023';
    END IF;

    UPDATE tarantula.password_check_settings AS s
    SET endpoint = CASE WHEN set_endpoint THEN new_endpoint ELSE s.endpoint END,
        timeout_ms = CASE WHEN set_timeout THEN new_timeout_ms ELSE s.timeout_ms END,
        revision = s.revision + 1,
        updated_at = clock_timestamp(),
        updated_by = tarantula.current_user_id()
    WHERE s.singleton AND s.revision = expected_revision;
    did_update := FOUND;

    RETURN QUERY SELECT did_update, s.endpoint, s.timeout_ms, s.revision,
        floor(extract(epoch FROM s.updated_at))::bigint, s.updated_by
    FROM tarantula.password_check_settings s WHERE s.singleton;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Per-organization switch (global administrator or organization administrator)
-- ---------------------------------------------------------------------------------------------
CREATE TABLE tarantula.organization_password_check (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations(id),
    enabled boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by text REFERENCES tarantula.users(id)
);

ALTER TABLE tarantula.organization_password_check ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.organization_password_check FROM PUBLIC, tarantula_runtime;

CREATE POLICY organization_password_check_read ON tarantula.organization_password_check
    FOR SELECT
    USING (tarantula.can_access_organization(organization_id));
CREATE POLICY organization_password_check_insert ON tarantula.organization_password_check
    FOR INSERT
    WITH CHECK (tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id());
CREATE POLICY organization_password_check_update ON tarantula.organization_password_check
    FOR UPDATE
    USING (tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id())
    WITH CHECK (tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id());
ALTER TABLE tarantula.organization_password_check FORCE ROW LEVEL SECURITY;

-- Caller may manage the switch of `target`: global administrator (any organization), or an active
-- organization administrator of an ACTIVE organization. Mirrors the API's member-management rule.
CREATE FUNCTION tarantula.can_manage_organization_password_check(target_organization_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT tarantula.runtime_session_context_matches()
        AND target_organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations o
            WHERE o.id = target_organization_id
                AND (o.status = 'active' OR tarantula.is_global_administrator())
        )
        AND (
            tarantula.is_global_administrator()
            OR EXISTS (
                SELECT 1 FROM tarantula.memberships m
                WHERE m.organization_id = target_organization_id
                    AND m.user_id = tarantula.current_user_id()
                    AND m.status = 'active' AND m.role = 'organization_administrator'
            )
        )
$$;

CREATE FUNCTION tarantula.read_organization_password_check(target_organization_id text)
RETURNS TABLE(organization_id text, enabled boolean, revision bigint,
    updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.can_manage_organization_password_check(target_organization_id) THEN
        RAISE EXCEPTION 'organization password check denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT o.id, COALESCE(c.enabled, false), COALESCE(c.revision, 1),
        floor(extract(epoch FROM COALESCE(c.updated_at, o.created_at)))::bigint, c.updated_by
    FROM tarantula.organizations o
    LEFT JOIN tarantula.organization_password_check c ON c.organization_id = o.id
    WHERE o.id = target_organization_id;
END
$$;

-- `updated` is false on a stale revision. No row = revision 1: the first change inserts revision 2.
CREATE FUNCTION tarantula.set_organization_password_check(
    target_organization_id text,
    expected_revision bigint,
    new_enabled boolean
)
RETURNS TABLE(updated boolean, organization_id text, enabled boolean, revision bigint,
    updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    did_update boolean;
BEGIN
    IF NOT tarantula.can_manage_organization_password_check(target_organization_id) THEN
        RAISE EXCEPTION 'organization password check denied' USING ERRCODE = '42501';
    END IF;
    IF expected_revision IS NULL OR expected_revision < 1 OR new_enabled IS NULL THEN
        RAISE EXCEPTION 'invalid organization password check request' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:organization-password-check:' || target_organization_id));

    IF expected_revision = 1 AND NOT EXISTS (
        SELECT 1 FROM tarantula.organization_password_check c
        WHERE c.organization_id = target_organization_id
    ) THEN
        INSERT INTO tarantula.organization_password_check AS c (organization_id, enabled, revision, updated_by)
        VALUES (target_organization_id, new_enabled, 2, tarantula.current_user_id());
        did_update := true;
    ELSE
        UPDATE tarantula.organization_password_check AS c
        SET enabled = new_enabled,
            revision = c.revision + 1,
            updated_at = clock_timestamp(),
            updated_by = tarantula.current_user_id()
        WHERE c.organization_id = target_organization_id AND c.revision = expected_revision;
        did_update := FOUND;
    END IF;

    RETURN QUERY
    SELECT did_update, o.id, COALESCE(c.enabled, false), COALESCE(c.revision, 1),
        floor(extract(epoch FROM COALESCE(c.updated_at, o.created_at)))::bigint, c.updated_by
    FROM tarantula.organizations o
    LEFT JOIN tarantula.organization_password_check c ON c.organization_id = o.id
    WHERE o.id = target_organization_id;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- What change_password needs: does ANY active membership in an active organization have the check
-- on, and with which endpoint/timeout? Endpoint and timeout are returned only when required, so a
-- caller learns nothing about the installation setting otherwise.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.password_check_requirement()
RETURNS TABLE(required boolean, endpoint text, timeout_ms integer)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.runtime_session_context_matches() THEN
        RAISE EXCEPTION 'password check requirement denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT r.required, CASE WHEN r.required THEN s.endpoint END, CASE WHEN r.required THEN s.timeout_ms END
    FROM (
        SELECT EXISTS (
            SELECT 1
            FROM tarantula.memberships m
            JOIN tarantula.organizations o ON o.id = m.organization_id
            JOIN tarantula.organization_password_check c ON c.organization_id = o.id
            WHERE m.user_id = tarantula.current_user_id()
                AND m.status = 'active' AND o.status = 'active' AND c.enabled
        ) AS required
    ) r
    CROSS JOIN tarantula.password_check_settings s
    WHERE s.singleton;
END
$$;

-- The session gate (DEC-108 #3). Called by `authenticate` BEFORE any request context exists, so it
-- raises the global flag for its own reads (as `resolve_session` does) and restores it.
CREATE FUNCTION tarantula.password_change_required(target_user_id text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT account.status = 'active' AND NOT account.password_remote_verified AND EXISTS (
        SELECT 1
        FROM tarantula.memberships m
        JOIN tarantula.organizations o ON o.id = m.organization_id
        JOIN tarantula.organization_password_check c ON c.organization_id = o.id
        WHERE m.user_id = account.id
            AND m.status = 'active' AND o.status = 'active' AND c.enabled
    )
    INTO result
    FROM tarantula.users account
    WHERE account.id = target_user_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN COALESCE(result, false);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The flag describes the CURRENT password, so any change of the hash clears it, whoever makes the
-- change (the recovery routines of 0030 set a password that is never checked remotely, DEC-108 #4).
-- Only `change_own_password` sets it, in a second statement after the hash changed.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.clear_password_remote_verified() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    NEW.password_remote_verified := false;
    RETURN NEW;
END
$$;

CREATE TRIGGER users_password_changed
    BEFORE UPDATE OF password_hash ON tarantula.users
    FOR EACH ROW
    WHEN (NEW.password_hash IS DISTINCT FROM OLD.password_hash)
    EXECUTE FUNCTION tarantula.clear_password_remote_verified();

-- ---------------------------------------------------------------------------------------------
-- change_own_password records whether the new password passed the remote check.
-- ---------------------------------------------------------------------------------------------
DROP FUNCTION tarantula.change_own_password(text, text, bigint, bytea);

CREATE FUNCTION tarantula.change_own_password(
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
    WHERE id = target_user_id AND status = 'active';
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
-- Grants and audit scope
-- ---------------------------------------------------------------------------------------------
REVOKE ALL ON FUNCTION tarantula.read_password_check_settings() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.update_password_check_settings(bigint, boolean, text, boolean, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.can_manage_organization_password_check(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.read_organization_password_check(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.set_organization_password_check(text, bigint, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.password_check_requirement() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.password_change_required(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.change_own_password(text, text, bigint, bytea, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.read_password_check_settings() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.update_password_check_settings(bigint, boolean, text, boolean, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.can_manage_organization_password_check(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.read_organization_password_check(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.set_organization_password_check(text, bigint, boolean) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.password_check_requirement() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.password_change_required(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.change_own_password(text, text, bigint, bytea, boolean) TO tarantula_runtime;

-- A non-administrator's remote-unavailable denial has no organization, like the other own-account
-- events; it is the only new action allowed without one.
DROP POLICY audit_events_insert_scope ON tarantula.audit_events;
CREATE POLICY audit_events_insert_scope ON tarantula.audit_events FOR INSERT WITH CHECK (
    actor_user_id = tarantula.current_user_id()
    AND (
        tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id()
        OR (organization_id IS NULL AND action IN ('auth.login', 'auth.logout', 'auth.password_changed', 'auth.totp_rotated', 'password_change.denied_remote_unavailable'))
    )
);
