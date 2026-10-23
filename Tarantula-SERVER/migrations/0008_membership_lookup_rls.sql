CREATE OR REPLACE FUNCTION tarantula.user_membership_target(target_username text)
RETURNS TABLE(id text, username text, display_name text, status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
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

CREATE OR REPLACE FUNCTION tarantula.user_membership_target_by_id(target_user_id text)
RETURNS TABLE(id text, username text, display_name text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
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
