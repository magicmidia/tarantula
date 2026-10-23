-- F4b. Two flows run without an API session and therefore could not reach FORCE-RLS tables
-- when the database owner is not a superuser (the production configuration):
--   * `recover-account` (console) revoked the recovered user's sessions with a plain UPDATE,
--     which the sessions policies (0023) match only for a live API session -> 0 rows, silently.
--   * `consume_agent_enrollment_grant` (first AgentHello, no login) could not see its grant.
-- Both are fixed with narrow SECURITY DEFINER routines/policies; no policy is widened for
-- tarantula_runtime.

-- Console recovery: the sessions of a SUSPENDED account are already unusable (every session
-- consumer requires an active account), so revoking them grants a caller no new power and cannot
-- be used to log out an active user. The routine therefore refuses accounts that are not suspended.
-- Like the other definer routines it raises the global context only for its own statements.
CREATE FUNCTION tarantula.revoke_sessions_of_suspended_user(target_user_id text)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revoked integer := 0;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF target_user_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM tarantula.users account
        WHERE account.id = target_user_id AND account.status = 'suspended'
    ) THEN
        UPDATE tarantula.sessions
        SET revoked_at = COALESCE(revoked_at, clock_timestamp())
        WHERE user_id = target_user_id AND revoked_at IS NULL;
        GET DIAGNOSTICS revoked = ROW_COUNT;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN revoked;
END
$$;
REVOKE ALL ON FUNCTION tarantula.revoke_sessions_of_suspended_user(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.revoke_sessions_of_suspended_user(text) TO tarantula_runtime;

-- Enrollment consumption: the grant table forces RLS and its policy requires an organization
-- context plus a live session, which a not-yet-enrolled AGENT cannot have. As with `sessions`
-- (0023), the table owner role -- i.e. SECURITY DEFINER routines owned by the migration role,
-- never tarantula_runtime -- may reach the rows; the routine's own checks (single-use token
-- hash, organization match, expiry, fingerprint pairing) remain the authorization.
CREATE POLICY agent_enrollment_grants_owner_role ON tarantula.agent_enrollment_grants
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_enrollment_grants'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_enrollment_grants'::regclass));

-- The routine also reads `organizations` (FORCE RLS, scoped by the caller context). The applied
-- body is kept unchanged as a non-callable implementation; the public name becomes a thin
-- wrapper that raises the global context for the duration of the call, as other definer routines do.
ALTER FUNCTION tarantula.consume_agent_enrollment_grant(bytea, bytea, bytea, text)
    RENAME TO consume_agent_enrollment_grant_impl;
REVOKE ALL ON FUNCTION tarantula.consume_agent_enrollment_grant_impl(bytea, bytea, bytea, text)
    FROM PUBLIC, tarantula_runtime;

CREATE FUNCTION tarantula.consume_agent_enrollment_grant(
    target_token_sha256 bytea,
    target_agent_instance_id bytea,
    target_certificate_sha256 bytea,
    target_organization_id text
)
RETURNS TABLE(agent_instance_id bytea, session_epoch bigint, organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
        SELECT enrolled.agent_instance_id, enrolled.session_epoch, enrolled.organization_id
        FROM tarantula.consume_agent_enrollment_grant_impl(
            target_token_sha256, target_agent_instance_id,
            target_certificate_sha256, target_organization_id
        ) enrolled;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.consume_agent_enrollment_grant(bytea, bytea, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.consume_agent_enrollment_grant(bytea, bytea, bytea, text) TO tarantula_runtime;

-- The same applies to the other routines of the AGENT path, which run on a mTLS identity and no
-- user session: schedule delivery reads FORCE-RLS tables (agent_status_schedules, organizations,
-- assets) and status ingestion writes agent_asset_status_events (FORCE RLS, no policy at all) and
-- updates assets. With a superuser owner this was invisible. Same technique: the applied bodies
-- stay as non-callable implementations and the public names become wrappers that raise the global
-- context for the duration of the call; the events table (only ever written by that routine)
-- gets the owner-role policy.
CREATE POLICY agent_asset_status_events_owner_role ON tarantula.agent_asset_status_events
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_asset_status_events'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_asset_status_events'::regclass));

ALTER FUNCTION tarantula.assigned_agent_status_schedules(bytea, bigint, text[])
    RENAME TO assigned_agent_status_schedules_impl;
REVOKE ALL ON FUNCTION tarantula.assigned_agent_status_schedules_impl(bytea, bigint, text[])
    FROM PUBLIC, tarantula_runtime;
CREATE FUNCTION tarantula.assigned_agent_status_schedules(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organizations text[]
)
RETURNS TABLE (
    organization_id text,
    schedule_id text,
    revision bigint,
    asset_id text,
    host text,
    port integer,
    interval_seconds bigint,
    next_due_at_unix_seconds bigint,
    expires_at_unix_seconds bigint,
    timeout_millis integer,
    status text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT * FROM tarantula.assigned_agent_status_schedules_impl(
        target_agent_id, target_session_epoch, target_organizations);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.assigned_agent_status_schedules(bytea, bigint, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.assigned_agent_status_schedules(bytea, bigint, text[]) TO tarantula_runtime;

ALTER FUNCTION tarantula.apply_agent_asset_status(bytea, text, bytea, text, text)
    RENAME TO apply_agent_asset_status_impl;
REVOKE ALL ON FUNCTION tarantula.apply_agent_asset_status_impl(bytea, text, bytea, text, text)
    FROM PUBLIC, tarantula_runtime;
CREATE FUNCTION tarantula.apply_agent_asset_status(
    target_agent_id bytea,
    target_organization_id text,
    target_event_id bytea,
    target_asset_id text,
    target_status text
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM tarantula.apply_agent_asset_status_impl(
        target_agent_id, target_organization_id, target_event_id, target_asset_id, target_status);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.apply_agent_asset_status(bytea, text, bytea, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.apply_agent_asset_status(bytea, text, bytea, text, text) TO tarantula_runtime;
