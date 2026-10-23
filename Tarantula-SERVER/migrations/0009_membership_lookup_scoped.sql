DROP FUNCTION tarantula.user_membership_target(text);
DROP FUNCTION tarantula.user_membership_target_by_id(text);

CREATE FUNCTION tarantula.user_membership_target(target_username text, target_organization_id text)
RETURNS TABLE(id text, username text, display_name text, status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF NOT tarantula.is_global_administrator() AND NOT EXISTS (
        SELECT 1 FROM tarantula.memberships membership
        WHERE membership.organization_id = target_organization_id
            AND membership.user_id = tarantula.current_user_id()
            AND membership.status = 'active'
            AND membership.role = 'organization_administrator'
    ) THEN
        RETURN;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT account.id, account.username, account.display_name, account.status
        FROM tarantula.users account
        WHERE account.username = lower(target_username)
        LIMIT 1;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

CREATE FUNCTION tarantula.user_membership_target_by_id(target_user_id text, target_organization_id text)
RETURNS TABLE(id text, username text, display_name text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF NOT tarantula.is_global_administrator() AND NOT EXISTS (
        SELECT 1 FROM tarantula.memberships membership
        WHERE membership.organization_id = target_organization_id
            AND membership.user_id = tarantula.current_user_id()
            AND membership.status = 'active'
            AND membership.role = 'organization_administrator'
    ) THEN
        RETURN;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT account.id, account.username, account.display_name
        FROM tarantula.users account
        WHERE account.id = target_user_id
        LIMIT 1;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;

REVOKE ALL ON FUNCTION tarantula.user_membership_target(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.user_membership_target_by_id(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.user_membership_target(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.user_membership_target_by_id(text, text) TO tarantula_runtime;
