CREATE TABLE tarantula.agent_status_schedules (
    schedule_id text PRIMARY KEY CHECK (length(schedule_id) BETWEEN 1 AND 64),
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    asset_id text NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    interval_seconds bigint NOT NULL CHECK (interval_seconds > 0),
    next_due_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    timeout_millis integer NOT NULL CHECK (timeout_millis BETWEEN 1 AND 30000),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_by text NOT NULL REFERENCES tarantula.users(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (expires_at > next_due_at),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings(agent_instance_id, organization_id),
    FOREIGN KEY (organization_id, asset_id)
        REFERENCES tarantula.assets(organization_id, id)
);

CREATE INDEX agent_status_schedules_delivery
    ON tarantula.agent_status_schedules(agent_instance_id, organization_id, next_due_at, schedule_id)
    WHERE status = 'active';

ALTER TABLE tarantula.agent_status_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_status_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_status_schedules_read ON tarantula.agent_status_schedules
    FOR SELECT USING (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = agent_status_schedules.organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
            )
        )
    );
CREATE POLICY agent_status_schedules_insert ON tarantula.agent_status_schedules
    FOR INSERT WITH CHECK (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = agent_status_schedules.organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
            )
        )
    );
CREATE POLICY agent_status_schedules_update ON tarantula.agent_status_schedules
    FOR UPDATE USING (
        tarantula.is_global_administrator()
        OR (
            organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = agent_status_schedules.organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
            )
        )
    ) WITH CHECK (
        tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id()
    );

GRANT SELECT, INSERT, UPDATE ON tarantula.agent_status_schedules TO tarantula_runtime;

CREATE FUNCTION tarantula.is_active_agent_binding(target_agent_id bytea, target_organization_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.agent_identities identity
        JOIN tarantula.agent_organization_bindings binding
          ON binding.agent_instance_id = identity.agent_instance_id
        JOIN tarantula.organizations organization
          ON organization.id = binding.organization_id
        WHERE identity.agent_instance_id = target_agent_id
          AND binding.organization_id = target_organization_id
          AND identity.status = 'active'
          AND binding.status = 'active'
          AND organization.status = 'active'
    )
$$;

REVOKE ALL ON FUNCTION tarantula.is_active_agent_binding(bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.is_active_agent_binding(bytea, text) TO tarantula_runtime;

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
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    WITH effective AS (
        SELECT schedule.*,
               asset.management_ip,
               CASE WHEN schedule.status = 'active'
                          AND binding.status = 'active'
                          AND organization.status = 'active'
                          AND schedule.expires_at > clock_timestamp()
                          AND asset.management_ip IS NOT NULL
                          AND asset.status <> 'decommissioned'
                    THEN 'active' ELSE 'revoked' END AS effective_status
        FROM tarantula.agent_status_schedules schedule
        JOIN tarantula.agent_identities identity
          ON identity.agent_instance_id = schedule.agent_instance_id
         AND identity.status = 'active'
         AND identity.session_epoch = target_session_epoch
        LEFT JOIN tarantula.agent_organization_bindings binding
          ON binding.agent_instance_id = schedule.agent_instance_id
         AND binding.organization_id = schedule.organization_id
        LEFT JOIN tarantula.organizations organization
          ON organization.id = schedule.organization_id
        LEFT JOIN tarantula.assets asset
          ON asset.organization_id = schedule.organization_id
         AND asset.id = schedule.asset_id
        WHERE schedule.agent_instance_id = target_agent_id
          AND schedule.organization_id = ANY(target_organizations)
    )
    SELECT organization_id,
           schedule_id,
           revision,
           CASE WHEN effective_status = 'active' THEN asset_id ELSE '' END,
           CASE WHEN effective_status = 'active' THEN management_ip ELSE '' END,
           CASE WHEN effective_status = 'active' THEN port ELSE 0 END,
           CASE WHEN effective_status = 'active' THEN interval_seconds ELSE 0 END,
           CASE WHEN effective_status = 'active'
                THEN floor(extract(epoch FROM next_due_at))::bigint ELSE 0 END,
           CASE WHEN effective_status = 'active'
                THEN floor(extract(epoch FROM expires_at))::bigint ELSE 0 END,
           CASE WHEN effective_status = 'active' THEN timeout_millis ELSE 0 END,
           effective_status
    FROM effective
    ORDER BY organization_id, schedule_id
$$;

REVOKE ALL ON FUNCTION tarantula.assigned_agent_status_schedules(bytea, bigint, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.assigned_agent_status_schedules(bytea, bigint, text[])
    TO tarantula_runtime;
