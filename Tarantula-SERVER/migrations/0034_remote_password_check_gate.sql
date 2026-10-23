-- DEC-110/111/112 and the review of DEC-098 phases A+B1 (phase B1c). 0033 is already applied in
-- the laboratory, so every change to it is made here.
--
-- * One rule for "the remote check applies to this account" (`remote_check_applies`, internal: no
--   grant to the runtime), used by the consultation requirement, the pending flag at login and the
--   session gate. Active account, ACTIVE membership, ACTIVE organization, switch on.
-- * DEC-111: the gate belongs to SESSIONS created after the check applied to the account
--   (`sessions.password_change_required`, set at login). Sessions opened before keep working until
--   they expire. The gate is the session mark AND the rule AND "password never verified", all
--   evaluated now, so switching the check off, suspending the organization, revoking the
--   membership or changing the password releases the session at once.
-- * `/auth/me` lists the organizations that require the check for a pending account, and the
--   organization switch reports how many accounts would owe a change.
-- * The verified flag is also forced to false on INSERT (the runtime may insert users).

ALTER TABLE tarantula.sessions
    ADD COLUMN password_change_required boolean NOT NULL DEFAULT false;

-- ---------------------------------------------------------------------------------------------
-- The single rule. Raises the global flag for its own reads (as `resolve_session` does) and
-- restores it; reachable only through the SECURITY DEFINER functions below.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.remote_check_applies(target_user_id text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.users account
        JOIN tarantula.memberships m ON m.user_id = account.id
        JOIN tarantula.organizations o ON o.id = m.organization_id
        JOIN tarantula.organization_password_check c ON c.organization_id = o.id
        WHERE account.id = target_user_id
            AND account.status = 'active'
            AND m.status = 'active' AND o.status = 'active' AND c.enabled
    ) INTO result;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN result;
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;
REVOKE ALL ON FUNCTION tarantula.remote_check_applies(text) FROM PUBLIC, tarantula_runtime;

-- The consultation requirement of `change_password` now uses the same rule.
CREATE OR REPLACE FUNCTION tarantula.password_check_requirement()
RETURNS TABLE(required boolean, endpoint text, timeout_ms integer)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.runtime_session_context_matches() THEN
        RAISE EXCEPTION 'password check requirement denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT r.required, CASE WHEN r.required THEN s.endpoint END, CASE WHEN r.required THEN s.timeout_ms END
    FROM (SELECT tarantula.remote_check_applies(tarantula.current_user_id()) AS required) r
    CROSS JOIN tarantula.password_check_settings s
    WHERE s.singleton;
END
$$;

-- The account owes a change if the check applies and its password was never checked remotely.
-- Called at login (before any request context exists), so it takes the user id.
CREATE FUNCTION tarantula.password_change_pending(target_user_id text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    unverified boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT NOT account.password_remote_verified INTO unverified
    FROM tarantula.users account WHERE account.id = target_user_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN COALESCE(unverified, false) AND tarantula.remote_check_applies(target_user_id);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

-- The session gate (DEC-111): the mark made at login AND the pending rule, evaluated now.
CREATE FUNCTION tarantula.session_password_change_required(target_token_hash bytea, target_user_id text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    marked boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT session.password_change_required INTO marked
    FROM tarantula.sessions session
    WHERE session.token_hash = target_token_hash AND session.user_id = target_user_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN COALESCE(marked, false) AND tarantula.password_change_pending(target_user_id);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

-- The old gate (0033) ignored the session; the rule now lives in the functions above.
DROP FUNCTION tarantula.password_change_required(text);

-- Organizations that require the check for the CALLER (shown by /auth/me while pending).
CREATE FUNCTION tarantula.password_check_organizations(target_user_id text)
RETURNS TABLE(id text, name text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id() THEN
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

-- Accounts of the organization that would owe a change if the check were on: ACTIVE accounts with
-- an ACTIVE membership whose password was never checked remotely. Same authority as the switch.
CREATE FUNCTION tarantula.organization_password_check_affected_accounts(target_organization_id text)
RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    total bigint;
BEGIN
    IF NOT tarantula.can_manage_organization_password_check(target_organization_id) THEN
        RAISE EXCEPTION 'organization password check denied' USING ERRCODE = '42501';
    END IF;
    SELECT count(*) INTO total
    FROM tarantula.memberships m
    JOIN tarantula.users account ON account.id = m.user_id
    WHERE m.organization_id = target_organization_id
        AND m.status = 'active' AND account.status = 'active'
        AND NOT account.password_remote_verified;
    RETURN total;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- A user inserted with the flag already true (the runtime has INSERT on the column) starts false.
-- ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tarantula.clear_password_remote_verified() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        NEW.password_remote_verified := false;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER users_password_changed ON tarantula.users;
CREATE TRIGGER users_password_changed
    BEFORE INSERT OR UPDATE OF password_hash ON tarantula.users
    FOR EACH ROW
    EXECUTE FUNCTION tarantula.clear_password_remote_verified();

-- ---------------------------------------------------------------------------------------------
REVOKE ALL ON FUNCTION tarantula.password_change_pending(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.session_password_change_required(bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.password_check_organizations(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.organization_password_check_affected_accounts(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.password_change_pending(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.session_password_change_required(bytea, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.password_check_organizations(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.organization_password_check_affected_accounts(text) TO tarantula_runtime;
