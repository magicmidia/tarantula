CREATE SCHEMA tarantula;

CREATE FUNCTION tarantula.current_user_id() RETURNS text
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT NULLIF(current_setting('tarantula.user_id', true), '')
$$;

CREATE FUNCTION tarantula.current_organization_id() RETURNS text
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT NULLIF(current_setting('tarantula.organization_id', true), '')
$$;

CREATE FUNCTION tarantula.is_global_administrator() RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT COALESCE(current_setting('tarantula.global_administrator', true), 'false') = 'true'
$$;

CREATE TABLE tarantula.organizations (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    name text NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE tarantula.users (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    username text NOT NULL UNIQUE,
    email text,
    display_name text NOT NULL,
    password_hash text NOT NULL,
    encrypted_totp_secret bytea NOT NULL,
    last_totp_step bigint NOT NULL DEFAULT -1 CHECK (last_totp_step >= -1),
    is_global_administrator boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE tarantula.memberships (
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    user_id text NOT NULL REFERENCES tarantula.users(id),
    role text NOT NULL CHECK (role IN ('organization_administrator', 'operator', 'reader')),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, user_id)
);

CREATE INDEX memberships_by_user ON tarantula.memberships (user_id, organization_id)
    WHERE status = 'active';

CREATE TABLE tarantula.sessions (
    token_hash bytea PRIMARY KEY,
    user_id text NOT NULL REFERENCES tarantula.users(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_activity_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > created_at)
);

CREATE INDEX sessions_by_user ON tarantula.sessions (user_id, expires_at);

CREATE TABLE tarantula.audit_events (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    actor_user_id text REFERENCES tarantula.users(id),
    organization_id text REFERENCES tarantula.organizations(id),
    action text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('accepted', 'denied', 'completed', 'failed')),
    correlation_id text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX audit_events_by_organization_time
    ON tarantula.audit_events (organization_id, occurred_at DESC);

CREATE TABLE tarantula.bootstrap_attempts (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    failed_totp_attempts integer NOT NULL DEFAULT 0 CHECK (failed_totp_attempts BETWEEN 0 AND 5),
    locked_until timestamptz,
    completed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE tarantula.login_throttles (
    username text PRIMARY KEY,
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    locked_until timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION tarantula.can_access_organization(target_id text) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, tarantula AS $$
    SELECT tarantula.is_global_administrator()
        OR target_id = tarantula.current_organization_id()
        OR EXISTS (
            SELECT 1
            FROM tarantula.memberships membership
            WHERE membership.organization_id = target_id
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
$$;

ALTER TABLE tarantula.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY organizations_scope ON tarantula.organizations
    USING (tarantula.can_access_organization(id))
    WITH CHECK (tarantula.is_global_administrator());

ALTER TABLE tarantula.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.users FORCE ROW LEVEL SECURITY;
CREATE POLICY users_scope ON tarantula.users
    USING (
        tarantula.is_global_administrator()
        OR id = tarantula.current_user_id()
        OR EXISTS (
            SELECT 1
            FROM tarantula.memberships membership
            WHERE membership.organization_id = tarantula.current_organization_id()
                AND membership.user_id = id
                AND membership.status = 'active'
        )
    )
    WITH CHECK (tarantula.is_global_administrator());

ALTER TABLE tarantula.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY memberships_scope ON tarantula.memberships
    USING (
        tarantula.is_global_administrator()
        OR user_id = tarantula.current_user_id()
        OR organization_id = tarantula.current_organization_id()
    )
    WITH CHECK (
        tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id()
    );

ALTER TABLE tarantula.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY sessions_scope ON tarantula.sessions
    USING (
        tarantula.is_global_administrator()
        OR user_id = tarantula.current_user_id()
        OR token_hash = decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
    )
    WITH CHECK (user_id = tarantula.current_user_id());

ALTER TABLE tarantula.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_read_scope ON tarantula.audit_events
    FOR SELECT USING (
        tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id()
    );
CREATE POLICY audit_events_insert_scope ON tarantula.audit_events
    FOR INSERT WITH CHECK (
        actor_user_id = tarantula.current_user_id()
        AND (
            tarantula.is_global_administrator()
            OR organization_id = tarantula.current_organization_id()
        )
    );

CREATE TABLE tarantula.organization_idempotency (
    actor_user_id text NOT NULL REFERENCES tarantula.users(id),
    scope_key text NOT NULL DEFAULT '',
    organization_id text,
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash bytea NOT NULL,
    response_status smallint NOT NULL,
    response_body jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (actor_user_id, scope_key, operation, idempotency_key)
);

ALTER TABLE tarantula.organization_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.organization_idempotency FORCE ROW LEVEL SECURITY;
CREATE POLICY idempotency_scope ON tarantula.organization_idempotency
    USING (
        tarantula.is_global_administrator()
        OR actor_user_id = tarantula.current_user_id()
        OR organization_id = tarantula.current_organization_id()
    )
    WITH CHECK (actor_user_id = tarantula.current_user_id());

REVOKE ALL ON SCHEMA tarantula FROM PUBLIC;
GRANT USAGE ON SCHEMA tarantula TO tarantula_runtime;
GRANT SELECT, INSERT, UPDATE ON tarantula.organizations TO tarantula_runtime;
GRANT SELECT, INSERT, UPDATE ON tarantula.users TO tarantula_runtime;
GRANT SELECT, INSERT, UPDATE ON tarantula.memberships TO tarantula_runtime;
GRANT SELECT, INSERT, UPDATE ON tarantula.sessions TO tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.audit_events TO tarantula_runtime;
GRANT SELECT, INSERT, UPDATE ON tarantula.organization_idempotency TO tarantula_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA tarantula TO tarantula_runtime;

REVOKE ALL ON tarantula.bootstrap_attempts, tarantula.login_throttles FROM PUBLIC;
