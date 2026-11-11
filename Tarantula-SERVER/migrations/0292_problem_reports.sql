-- 04-T11 (DEC-105/129 P-46, CONTRATO-OND-04): the problem report, a SANITIZED diagnostic package that a
-- person generates from the screen and downloads.
--
--   * The package is built in Rust from the state of the organization of the context (never another one)
--     and stored here as `content` (JSON `tarantula.problem-report/v1`, at most 1 MiB) with a time to live
--     of 24 hours counted by the central clock. At most 200 packages per organization: the oldest falls
--     when a new one is stored. Nothing here is a secret, a configuration of equipment, an evidence, a
--     certificate, an internal address of an asset or the e-mail of another user: the builder never reads
--     them (and a test plants them and sweeps the package).
--   * Reading: the AUTHOR reads their own report; whoever holds `problem_report.read_all` (administrators)
--     reads all of the organization; the global administrator reads any. The API says it (404 for a
--     report that is not yours, so its existence is not told); the policy repeats it (an operator
--     reading another author's row through the database sees nothing).
--   * Writing is `problem_report_create`, a SECURITY DEFINER routine with a fixed search_path that needs
--     the organization context (PTA20), a member of the organization with a role that creates reports
--     (administrator or operator) or the global administrator, and an ACTIVE organization (PTA30). A row
--     is immutable (UPDATE refused for the owner too) and leaves only by expiry or by the ceiling,
--     through the routines (the maintenance flag), never by a loose DELETE.
--
-- Error codes: PTA20 context, PTA30 suspended organization, 42501 role that does not create, 22023
-- malformed arguments.

CREATE TABLE tarantula.problem_reports (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    author_id text NOT NULL REFERENCES tarantula.users (id),
    -- The AGENT whose log went into the package, when one was chosen.
    agent_instance_id bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    size_bytes integer NOT NULL CHECK (size_bytes BETWEEN 2 AND 1048576),
    content bytea NOT NULL CHECK (octet_length(content) BETWEEN 2 AND 1048576),
    UNIQUE (organization_id, id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id),
    CONSTRAINT problem_reports_ttl CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
    CONSTRAINT problem_reports_size CHECK (size_bytes = octet_length(content))
);
CREATE INDEX problem_reports_by_organization ON tarantula.problem_reports (organization_id, created_at, id);

CREATE FUNCTION tarantula.problem_reports_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'a problem report is never rewritten' USING ERRCODE = '42501';
    END IF;
    IF current_setting('tarantula.problem_report_maintenance', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'a problem report leaves only by expiry or by the ceiling' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER problem_reports_frozen BEFORE UPDATE OR DELETE ON tarantula.problem_reports
    FOR EACH ROW EXECUTE FUNCTION tarantula.problem_reports_frozen();
REVOKE ALL ON FUNCTION tarantula.problem_reports_frozen() FROM PUBLIC;

CREATE FUNCTION tarantula.problem_report_readable(target_organization_id text, target_author_id text) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, tarantula AS $$
    SELECT tarantula.is_global_administrator()
        OR (
            target_organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = target_organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'
                    AND (membership.role = 'organization_administrator'
                        OR (membership.role = 'operator' AND target_author_id = membership.user_id))))
$$;
REVOKE ALL ON FUNCTION tarantula.problem_report_readable(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.problem_report_readable(text, text) TO tarantula_runtime;

ALTER TABLE tarantula.problem_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.problem_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY problem_reports_read ON tarantula.problem_reports FOR SELECT
    USING (tarantula.problem_report_readable(organization_id, author_id));
CREATE POLICY problem_reports_owner_role ON tarantula.problem_reports
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.problem_reports'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.problem_reports'::regclass));
REVOKE ALL ON tarantula.problem_reports FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.problem_reports TO tarantula_runtime;

-- Stores a package the caller built. 200 per organization: the oldest falls. Returns the id.
CREATE FUNCTION tarantula.problem_report_create(p_organization_id text, p_agent bytea, p_content bytea) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    actor text := tarantula.current_user_id();
    moment timestamptz := clock_timestamp();
    new_id text;
    excess integer;
BEGIN
    IF p_organization_id IS NULL OR p_content IS NULL OR octet_length(p_content) NOT BETWEEN 2 AND 1048576
        OR (p_agent IS NOT NULL AND octet_length(p_agent) <> 16) THEN
        RAISE EXCEPTION 'invalid problem report' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF actor IS NULL OR NOT (
        tarantula.is_global_administrator()
        OR EXISTS (SELECT 1 FROM tarantula.memberships m
            WHERE m.organization_id = p_organization_id AND m.user_id = actor AND m.status = 'active'
                AND m.role IN ('organization_administrator', 'operator'))) THEN
        RAISE EXCEPTION 'this role does not create problem reports' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = p_organization_id AND o.status = 'active') THEN
        RAISE EXCEPTION 'the organization is not active' USING ERRCODE = 'PTA30';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:problem-report:' || p_organization_id, 0));
    INSERT INTO tarantula.problem_reports (organization_id, author_id, agent_instance_id, created_at, expires_at, size_bytes, content)
    VALUES (p_organization_id, actor, p_agent, moment, moment + interval '24 hours', octet_length(p_content), p_content)
    RETURNING id INTO new_id;
    SELECT count(*) - 200 INTO excess FROM tarantula.problem_reports r WHERE r.organization_id = p_organization_id;
    IF excess > 0 THEN
        PERFORM set_config('tarantula.problem_report_maintenance', 'on', true);
        DELETE FROM tarantula.problem_reports r
        WHERE r.id IN (SELECT old.id FROM tarantula.problem_reports old
            WHERE old.organization_id = p_organization_id ORDER BY old.created_at, old.id LIMIT excess);
        PERFORM set_config('tarantula.problem_report_maintenance', 'off', true);
    END IF;
    RETURN new_id;
END
$$;
REVOKE ALL ON FUNCTION tarantula.problem_report_create(text, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.problem_report_create(text, bytea, bytea) TO tarantula_runtime;

-- The scheduler's purge of what expired (24 h by the central clock), at most `p_limit` per call. A
-- suspended organization is left alone (DEC-067: no destructive work).
CREATE FUNCTION tarantula.problem_report_purge_expired(p_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    removed integer := 0;
    prior_global text := COALESCE(current_setting('tarantula.global_administrator', true), 'false');
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid purge request' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM set_config('tarantula.problem_report_maintenance', 'on', true);
    DELETE FROM tarantula.problem_reports r
    WHERE r.id IN (
        SELECT old.id FROM tarantula.problem_reports old
        WHERE old.expires_at <= clock_timestamp()
            AND EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = old.organization_id AND o.status = 'active')
        ORDER BY old.expires_at, old.id LIMIT p_limit FOR UPDATE SKIP LOCKED);
    GET DIAGNOSTICS removed = ROW_COUNT;
    PERFORM set_config('tarantula.problem_report_maintenance', 'off', true);
    PERFORM set_config('tarantula.global_administrator', prior_global, true);
    RETURN removed;
END
$$;
REVOKE ALL ON FUNCTION tarantula.problem_report_purge_expired(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.problem_report_purge_expired(integer) TO tarantula_runtime;
