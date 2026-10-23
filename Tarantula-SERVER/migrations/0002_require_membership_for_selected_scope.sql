CREATE OR REPLACE FUNCTION tarantula.can_access_organization(target_id text) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, tarantula AS $$
    SELECT tarantula.is_global_administrator()
        OR EXISTS (
            SELECT 1
            FROM tarantula.memberships membership
            WHERE membership.organization_id = target_id
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
$$;
