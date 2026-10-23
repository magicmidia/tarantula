CREATE OR REPLACE FUNCTION tarantula.user_membership_target(target_username text)
RETURNS TABLE(id text, username text, display_name text, status text)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT account.id, account.username, account.display_name, account.status
    FROM tarantula.users account
    WHERE account.username = lower($1)
    LIMIT 1
$$;

CREATE OR REPLACE FUNCTION tarantula.user_membership_target_by_id(target_user_id text)
RETURNS TABLE(id text, username text, display_name text)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT account.id, account.username, account.display_name
    FROM tarantula.users account
    WHERE account.id = $1
    LIMIT 1
$$;
