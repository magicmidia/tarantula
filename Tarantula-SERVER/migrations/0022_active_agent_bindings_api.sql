CREATE FUNCTION tarantula.list_active_agent_bindings(target_organization_id text)
RETURNS TABLE(agent_instance_id bytea, last_seen_at_unix_seconds bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT identity.agent_instance_id,
           floor(extract(epoch FROM identity.last_seen_at))::bigint
    FROM tarantula.agent_identities identity
    JOIN tarantula.agent_organization_bindings binding
      ON binding.agent_instance_id = identity.agent_instance_id
    JOIN tarantula.organizations organization
      ON organization.id = binding.organization_id
    WHERE binding.organization_id = target_organization_id
      AND identity.status = 'active'
      AND binding.status = 'active'
      AND organization.status = 'active'
      AND (
          tarantula.is_global_administrator()
          OR (
              target_organization_id = tarantula.current_organization_id()
              AND EXISTS (
                  SELECT 1
                  FROM tarantula.memberships membership
                  WHERE membership.organization_id = target_organization_id
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
              )
          )
      )
    ORDER BY identity.agent_instance_id
$$;

REVOKE ALL ON FUNCTION tarantula.list_active_agent_bindings(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.list_active_agent_bindings(text) TO tarantula_runtime;
