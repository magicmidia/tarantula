-- 05-T4 (DEC-071/074/126 #4; contract ond05/05-T4): the port check, on the SERVER. ONE address, up to 16 TCP ports, from
-- an AGENT, ONLY inside a discovery scope (H4: the `asset` form also needs a scope that serves the asset).
--
--   * `port_checks` is the domain of ONE job (`jobs.kind = 'port.check'`). What was asked is immutable; the state is
--     a PROJECTION of the state of the job (`jobs_port_check_sync`, which also writes the audit of the transition,
--     once); a final row is frozen; the runtime has only SELECT.
--   * Layer 2 of S4-1/S4-9: the INSERT trigger recomputes the containment (IPv4, outside the fixed denial list,
--     inside a private range, inside an `allow` of the CURRENT revision of an ENABLED scope and outside its `exclude`;
--     the AGENT of the scope; and, in the `asset` form, that the asset is live, that its inventory address IS the
--     address and that the AGENT of the scope serves the asset), for the owner of the schema too.
--   * `port_check_create` re-checks the grant under lock (the caller's, active, covering the scope or the asset),
--     applies the limits (2 open per organization, 6 per minute per person) and inserts.
--   * `port_check_dispatch_candidates` is the OWN routine of this kind (it never replaces `dispatch_candidates`): it
--     takes the negotiated minor and filters IN the query (`agent_outdated`), hands out at most the room asked.
--   * `port_check_record_result` keeps the AGENT's answer while the check runs, only if the ports and the address are
--     the ones asked and the lease and the fencing token are current.
--   * `port_check_expire` closes, item by item: not started in 10 minutes, authorization ended, scope moved, AGENT
--     lost, past the deadline.
-- Nothing here keeps a banner or any byte received from the target: only `open`, `closed`, `filtered`,
-- `unreachable` and a latency.

CREATE TABLE tarantula.port_checks (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    mode text NOT NULL CHECK (mode IN ('scope', 'asset')),
    scope_id text NOT NULL,
    scope_revision bigint NOT NULL,
    asset_id text,
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    job_id text NOT NULL CHECK (char_length(job_id) BETWEEN 1 AND 64),
    ip inet NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    ports integer[] NOT NULL CHECK (cardinality(ports) BETWEEN 1 AND 16),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'expired')),
    wait_reason text CHECK (wait_reason IS NULL OR wait_reason IN ('agent_outdated', 'waiting_agent', 'organization_suspended')),
    failure_code text CHECK (failure_code IS NULL OR failure_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    results jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(results) = 'array' AND jsonb_array_length(results) <= 16),
    grant_id text NOT NULL CHECK (char_length(grant_id) BETWEEN 1 AND 64),
    authorized_until timestamptz NOT NULL,
    requested_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, job_id),
    FOREIGN KEY (organization_id, scope_id, scope_revision)
        REFERENCES tarantula.discovery_scope_revisions (organization_id, scope_id, revision),
    FOREIGN KEY (organization_id, job_id) REFERENCES tarantula.jobs (organization_id, id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    CONSTRAINT port_checks_mode_asset CHECK ((mode = 'asset') = (asset_id IS NOT NULL)),
    CONSTRAINT port_checks_finished CHECK ((state IN ('completed', 'failed', 'cancelled', 'expired')) = (finished_at IS NOT NULL)),
    CONSTRAINT port_checks_failure_code CHECK ((state = 'failed') = (failure_code IS NOT NULL)),
    CONSTRAINT port_checks_wait_while_queued CHECK (wait_reason IS NULL OR state = 'queued')
);
CREATE INDEX port_checks_by_organization ON tarantula.port_checks (organization_id, seq DESC);
CREATE INDEX port_checks_by_agent ON tarantula.port_checks (organization_id, agent_instance_id, state, seq);
CREATE INDEX port_checks_by_person ON tarantula.port_checks (organization_id, requested_by, created_at DESC);

CREATE FUNCTION tarantula.port_checks_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revision_row tarantula.discovery_scope_revisions%ROWTYPE;
    asset_row tarantula.assets%ROWTYPE;
    newest bigint;
    port integer;
    job_kind text;
    organization_status text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a port check is history and is never deleted' USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'INSERT' THEN
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT * INTO revision_row FROM tarantula.discovery_scope_revisions
        WHERE organization_id = NEW.organization_id AND scope_id = NEW.scope_id AND revision = NEW.scope_revision;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'the scope revision does not exist in this organization' USING ERRCODE = '23503';
        END IF;
        SELECT max(x.revision) INTO newest FROM tarantula.discovery_scope_revisions x
        WHERE x.organization_id = NEW.organization_id AND x.scope_id = NEW.scope_id;
        IF revision_row.state <> 'enabled' OR revision_row.revision <> newest THEN
            RAISE EXCEPTION 'a port check is asked on the current revision of an enabled scope' USING ERRCODE = '42501';
        END IF;
        IF NEW.agent_instance_id <> revision_row.agent_instance_id THEN
            RAISE EXCEPTION 'a port check belongs to the AGENT of its scope' USING ERRCODE = '42501';
        END IF;
        -- S4-1 / S4-3 / S4-9: the fixed denial list, a private range, inside an `allow`, outside every `exclude`.
        IF tarantula.discovery_hard_denied(NEW.ip) THEN
            RAISE EXCEPTION 'an address of the fixed denial list is never checked' USING ERRCODE = '42501';
        END IF;
        IF NOT tarantula.discovery_private(NEW.ip) THEN
            RAISE EXCEPTION 'only a private address is checked' USING ERRCODE = '42501';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM unnest(revision_row.allow) AS entry WHERE NEW.ip <<= entry)
            OR EXISTS (SELECT 1 FROM unnest(revision_row.exclude) AS entry WHERE NEW.ip <<= entry) THEN
            RAISE EXCEPTION 'an address outside the scope is never checked' USING ERRCODE = '42501';
        END IF;
        FOREACH port IN ARRAY NEW.ports LOOP
            IF port NOT BETWEEN 1 AND 65535 THEN
                RAISE EXCEPTION 'a TCP port is 1 to 65535' USING ERRCODE = '42501';
            END IF;
        END LOOP;
        IF NEW.mode = 'asset' THEN
            SELECT * INTO asset_row FROM tarantula.assets
            WHERE organization_id = NEW.organization_id AND id = NEW.asset_id AND deleted_at IS NULL;
            IF NOT FOUND OR asset_row.status = 'decommissioned' OR asset_row.management_ip IS DISTINCT FROM host(NEW.ip) THEN
                RAISE EXCEPTION 'the address of the asset form is the one of the inventory' USING ERRCODE = '42501';
            END IF;
            IF NOT tarantula.agent_serves_asset(NEW.agent_instance_id, NEW.organization_id, NEW.asset_id) THEN
                RAISE EXCEPTION 'the AGENT of the scope serves the asset' USING ERRCODE = '42501';
            END IF;
        END IF;
        SELECT job.kind INTO job_kind FROM tarantula.jobs job WHERE job.organization_id = NEW.organization_id AND job.id = NEW.job_id;
        IF job_kind IS DISTINCT FROM 'port.check' THEN
            RAISE EXCEPTION 'a port check is the domain of a port.check job' USING ERRCODE = '23503';
        END IF;
        SELECT status INTO organization_status FROM tarantula.organizations WHERE id = NEW.organization_id;
        IF organization_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'a port check is accepted in an active organization' USING ERRCODE = '42501';
        END IF;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        NEW.state := 'queued';
        NEW.wait_reason := COALESCE(NEW.wait_reason, 'waiting_agent');
        NEW.failure_code := NULL;
        NEW.results := '[]'::jsonb;
        NEW.started_at := NULL;
        NEW.finished_at := NULL;
        NEW.created_at := clock_timestamp();
        NEW.updated_at := NEW.created_at;
        NEW.revision := 1;
        RETURN NEW;
    END IF;

    -- UPDATE: identity never changes; a final check is frozen; only the legal edges move the state.
    IF NEW.id <> OLD.id OR NEW.seq <> OLD.seq OR NEW.organization_id <> OLD.organization_id OR NEW.mode <> OLD.mode
        OR NEW.scope_id <> OLD.scope_id OR NEW.scope_revision <> OLD.scope_revision
        OR NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.agent_instance_id <> OLD.agent_instance_id
        OR NEW.job_id <> OLD.job_id OR NEW.ip <> OLD.ip OR NEW.ports <> OLD.ports OR NEW.grant_id <> OLD.grant_id
        OR NEW.authorized_until <> OLD.authorized_until OR NEW.requested_by <> OLD.requested_by
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'what a port check was asked is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'failed', 'cancelled', 'expired') THEN
        RAISE EXCEPTION 'a finished port check is frozen' USING ERRCODE = '42501';
    END IF;
    IF NEW.state <> OLD.state AND (OLD.state, NEW.state) NOT IN (
        ('queued', 'running'), ('queued', 'failed'), ('queued', 'cancelled'), ('queued', 'expired'),
        ('running', 'completed'), ('running', 'failed'), ('running', 'cancelled')) THEN
        RAISE EXCEPTION 'invalid port check transition % -> %', OLD.state, NEW.state USING ERRCODE = '42501';
    END IF;
    IF NEW.state <> 'queued' THEN
        NEW.wait_reason := NULL;
    END IF;
    IF NEW.results IS DISTINCT FROM OLD.results AND OLD.state <> 'running' THEN
        RAISE EXCEPTION 'the results of a check are written while it runs' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'running' AND OLD.state = 'queued' THEN
        NEW.started_at := clock_timestamp();
    END IF;
    IF NEW.state IN ('completed', 'failed', 'cancelled', 'expired') THEN
        NEW.finished_at := clock_timestamp();
    END IF;
    NEW.updated_at := clock_timestamp();
    NEW.revision := OLD.revision + 1;
    RETURN NEW;
END
$$;
CREATE TRIGGER port_checks_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.port_checks
    FOR EACH ROW EXECUTE FUNCTION tarantula.port_checks_guard();
CREATE TRIGGER port_checks_truncate BEFORE TRUNCATE ON tarantula.port_checks
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.discovery_truncate_refused();

-- ---------------------------------------------------------------------------------------------
-- The state of a check is a projection of the state of its job
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.jobs_port_check_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    valid_until timestamptz;
    organization_status text;
BEGIN
    IF NEW.state = 'dispatched' OR (OLD.state = 'dispatched' AND NEW.state = 'running') THEN
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT c.authorized_until INTO valid_until FROM tarantula.port_checks c
        WHERE c.organization_id = OLD.organization_id AND c.job_id = OLD.id;
        SELECT status INTO organization_status FROM tarantula.organizations WHERE id = OLD.organization_id;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        IF valid_until IS NULL OR valid_until <= clock_timestamp() THEN
            RAISE EXCEPTION 'a port check is never handed out or started after the validity it was accepted with' USING ERRCODE = '42501';
        END IF;
        IF NEW.state = 'dispatched' AND organization_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'a port check is not handed out in a suspended organization' USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER jobs_port_check_guard BEFORE UPDATE ON tarantula.jobs
    FOR EACH ROW WHEN (OLD.kind = 'port.check' AND (NEW.state IS DISTINCT FROM OLD.state OR NEW.fencing_token IS DISTINCT FROM OLD.fencing_token))
    EXECUTE FUNCTION tarantula.jobs_port_check_guard();

CREATE FUNCTION tarantula.jobs_port_check_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    target text;
    code text;
    check_row tarantula.port_checks%ROWTYPE;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO check_row FROM tarantula.port_checks WHERE organization_id = NEW.organization_id AND job_id = NEW.id;
    IF NOT FOUND OR check_row.state IN ('completed', 'failed', 'cancelled', 'expired') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    END IF;
    IF NEW.state = 'running' THEN
        target := 'running';
    ELSIF NEW.state = 'dispatched' THEN
        UPDATE tarantula.port_checks SET wait_reason = NULL WHERE id = check_row.id AND wait_reason IS NOT NULL;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    ELSIF NEW.state = 'completed' THEN
        target := 'completed';
    ELSIF NEW.state = 'failed' THEN
        target := 'failed';
        code := COALESCE(NEW.failure_code, 'agent_failed');
    ELSIF NEW.state = 'cancelled' THEN
        IF NEW.closed_reason = 'authorization_expired' THEN
            target := 'failed';
            code := 'authorization_expired';
        ELSIF NEW.closed_reason = 'scope_changed' THEN
            target := 'failed';
            code := 'scope_changed';
        ELSIF NEW.closed_reason = 'not_started' THEN
            target := 'expired';
        ELSE
            target := 'cancelled';
        END IF;
    ELSE
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    END IF;
    IF check_row.state = target THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    END IF;
    UPDATE tarantula.port_checks SET state = target, failure_code = code WHERE id = check_row.id;
    IF target <> 'running' THEN
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, NEW.organization_id, 'port_check.' || target,
                CASE target WHEN 'failed' THEN 'failed' ELSE 'completed' END, gen_random_uuid()::text,
                jsonb_strip_nulls(jsonb_build_object('check_id', check_row.id, 'target_ip', host(check_row.ip),
                    'port_count', cardinality(check_row.ports), 'grant_id', check_row.grant_id, 'code', code)));
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;
CREATE TRIGGER jobs_port_check_sync AFTER UPDATE ON tarantula.jobs
    FOR EACH ROW WHEN (OLD.kind = 'port.check' AND NEW.state IS DISTINCT FROM OLD.state)
    EXECUTE FUNCTION tarantula.jobs_port_check_sync();

-- ---------------------------------------------------------------------------------------------
-- Row security: FORCED
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.port_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.port_checks FORCE ROW LEVEL SECURITY;
CREATE POLICY port_checks_read ON tarantula.port_checks FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id()
        AND EXISTS (SELECT 1 FROM tarantula.organizations organization
                    JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                    WHERE organization.id = port_checks.organization_id AND organization.status = 'active'
                        AND membership.user_id = tarantula.current_user_id() AND membership.status = 'active')));
CREATE POLICY port_checks_owner_role ON tarantula.port_checks
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.port_checks'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.port_checks'::regclass));
REVOKE ALL ON tarantula.port_checks FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.port_checks TO tarantula_runtime;

CREATE POLICY audit_events_port_check_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND action IN ('port_check.completed', 'port_check.failed', 'port_check.cancelled', 'port_check.expired')
        AND outcome IN ('completed', 'failed')
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass));

-- ---------------------------------------------------------------------------------------------
-- Creating a check (the job is accepted by the caller in the same transaction)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.port_check_create(
    p_organization_id text, p_check_id text, p_mode text, p_scope_id text, p_asset_id text, p_job_id text, p_ip inet,
    p_ports integer[], p_grant_id text, p_authorized_until timestamptz)
RETURNS TABLE (check_id text, scope_revision bigint, created_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revision_row tarantula.discovery_scope_revisions%ROWTYPE;
    asset_row tarantula.assets%ROWTYPE;
    grant_row record;
    covered boolean;
    recent integer;
    open_checks integer;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL OR p_ip IS NULL OR p_job_id IS NULL OR p_grant_id IS NULL
        OR p_mode NOT IN ('scope', 'asset') THEN
        RAISE EXCEPTION 'invalid port check request' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:port-checks:' || p_organization_id, 0));
    SELECT * INTO revision_row FROM tarantula.discovery_scope_revisions
    WHERE scope_id = p_scope_id AND organization_id = p_organization_id ORDER BY revision DESC LIMIT 1;
    IF NOT FOUND OR revision_row.state <> 'enabled' THEN
        RAISE EXCEPTION 'no such enabled scope in this organization' USING ERRCODE = 'PTA41';
    END IF;
    SELECT g.* INTO grant_row FROM tarantula.operator_grants g
    WHERE g.id = p_grant_id AND g.organization_id = p_organization_id AND g.user_id = tarantula.current_user_id()
        AND g.capability = 'discovery.run' AND g.status = 'active' FOR SHARE;
    IF NOT FOUND OR grant_row.valid_until < p_authorized_until THEN
        RAISE EXCEPTION 'the grant does not cover this check' USING ERRCODE = 'PTA40';
    END IF;
    IF p_mode = 'scope' THEN
        -- The grant of a TAG or of an ASSET never covers a scope.
        covered := grant_row.scope_kind = 'organization'
            OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id IS NOT DISTINCT FROM revision_row.site_id);
    ELSE
        SELECT * INTO asset_row FROM tarantula.assets WHERE organization_id = p_organization_id AND id = p_asset_id AND deleted_at IS NULL;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'no such asset in this organization' USING ERRCODE = 'PTA41';
        END IF;
        covered := grant_row.scope_kind = 'organization'
            OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id IS NOT DISTINCT FROM asset_row.site_id)
            OR (grant_row.scope_kind = 'tag' AND asset_row.tags @> jsonb_build_array(grant_row.scope_tag))
            OR (grant_row.scope_kind = 'asset' AND grant_row.scope_asset_id = asset_row.id);
    END IF;
    IF NOT covered THEN
        RAISE EXCEPTION 'the grant does not cover this check' USING ERRCODE = 'PTA40';
    END IF;
    SELECT count(*) INTO open_checks FROM tarantula.port_checks c
    WHERE c.organization_id = p_organization_id AND c.state IN ('queued', 'running');
    SELECT count(*) INTO recent FROM tarantula.port_checks c
    WHERE c.organization_id = p_organization_id AND c.requested_by = tarantula.current_user_id()
        AND c.created_at > clock_timestamp() - interval '1 minute';
    IF open_checks >= 2 OR recent >= 6 THEN
        RAISE EXCEPTION 'the limit of port checks is reached' USING ERRCODE = 'PTA42';
    END IF;
    RETURN QUERY
    INSERT INTO tarantula.port_checks AS c(id, organization_id, mode, scope_id, scope_revision, asset_id, agent_instance_id,
        job_id, ip, ports, grant_id, authorized_until, requested_by)
    VALUES (p_check_id, p_organization_id, p_mode, p_scope_id, revision_row.revision, p_asset_id,
        revision_row.agent_instance_id, p_job_id, p_ip, p_ports, p_grant_id, p_authorized_until,
        tarantula.current_user_id())
    RETURNING c.id, c.scope_revision, c.created_at;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Dispatch: the checks an AGENT may be given now (the minor is filtered IN the query)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.port_check_dispatch_candidates(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer, p_negotiated_minor integer, p_required_minor integer)
RETURNS TABLE (check_id text, job_id text, mode text, scope_id text, scope_revision bigint, asset_id text, ip text,
               ports integer[], attempt integer, authorized_until_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
    picked integer := 0;
    candidate record;
    reason text;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 16 OR p_negotiated_minor IS NULL OR p_required_minor IS NULL THEN
        RAISE EXCEPTION 'invalid dispatch request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active' INTO organization_active FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    FOR candidate IN
        SELECT c.id AS check_id, c.job_id, c.mode, c.scope_id, c.scope_revision, c.asset_id, host(c.ip) AS ip, c.ports,
               c.wait_reason AS current_reason, c.authorized_until, job.attempt,
               (SELECT max(newest.revision) FROM tarantula.discovery_scope_revisions newest
                WHERE newest.organization_id = c.organization_id AND newest.scope_id = c.scope_id) = c.scope_revision AS scope_is_current
        FROM tarantula.port_checks c
        JOIN tarantula.jobs job ON job.organization_id = c.organization_id AND job.id = c.job_id
        WHERE c.organization_id = p_organization_id AND c.agent_instance_id = p_agent AND c.state = 'queued'
            AND job.cancel_requested_at IS NULL
            AND (job.state = 'accepted' OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp()))
        ORDER BY c.seq
        FOR UPDATE OF job SKIP LOCKED
    LOOP
        IF candidate.authorized_until <= clock_timestamp() OR NOT candidate.scope_is_current THEN
            CONTINUE;
        END IF;
        reason := CASE
            WHEN NOT organization_active THEN 'organization_suspended'
            WHEN p_negotiated_minor < p_required_minor THEN 'agent_outdated'
            ELSE NULL END;
        IF reason IS DISTINCT FROM candidate.current_reason THEN
            UPDATE tarantula.port_checks SET wait_reason = reason WHERE id = candidate.check_id AND state = 'queued';
        END IF;
        IF reason IS NULL AND picked < p_limit THEN
            picked := picked + 1;
            check_id := candidate.check_id;
            job_id := candidate.job_id;
            mode := candidate.mode;
            scope_id := candidate.scope_id;
            scope_revision := candidate.scope_revision;
            asset_id := candidate.asset_id;
            ip := candidate.ip;
            ports := candidate.ports;
            attempt := candidate.attempt;
            authorized_until_unix := floor(extract(epoch FROM candidate.authorized_until))::bigint;
            RETURN NEXT;
        END IF;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The AGENT's answer: only for the check, the address and the ports that were asked, under a current lease
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.port_check_record_result(
    p_agent bytea, p_organization_id text, p_job_id text, p_fencing_token bigint, p_check_id text, p_ip text, p_results jsonb)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    check_row tarantula.port_checks%ROWTYPE;
    item jsonb;
    asked integer[];
    seen integer[] := '{}';
    port integer;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_results IS NULL OR jsonb_typeof(p_results) <> 'array' OR jsonb_array_length(p_results) > 16 THEN
        RETURN 'rejected';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT c.* INTO check_row FROM tarantula.port_checks c
    JOIN tarantula.jobs job ON job.organization_id = c.organization_id AND job.id = c.job_id
    WHERE c.organization_id = p_organization_id AND c.job_id = p_job_id AND c.state = 'running'
        AND job.agent_instance_id = p_agent AND job.fencing_token = p_fencing_token
    FOR UPDATE OF c;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'stale';
    END IF;
    -- The address and the ports are the ones asked, each once and nothing else; the vocabulary is closed.
    IF p_check_id IS DISTINCT FROM check_row.id OR p_ip IS DISTINCT FROM host(check_row.ip) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'rejected';
    END IF;
    asked := check_row.ports;
    FOR item IN SELECT * FROM jsonb_array_elements(p_results) LOOP
        IF jsonb_typeof(item) <> 'object' OR jsonb_typeof(item -> 'port') <> 'number'
            OR (item ->> 'state') NOT IN ('open', 'closed', 'filtered', 'unreachable')
            OR (item ->> 'port') !~ '^[0-9]{1,5}$' THEN
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            RETURN 'rejected';
        END IF;
        port := (item ->> 'port')::integer;
        IF NOT (port = ANY (asked)) OR port = ANY (seen) THEN
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            RETURN 'rejected';
        END IF;
        seen := seen || port;
    END LOOP;
    IF cardinality(seen) <> cardinality(asked) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'rejected';
    END IF;
    UPDATE tarantula.port_checks SET results = p_results WHERE id = check_row.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN 'ok';
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The supervisor (item by item: one bad row never stops the others)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.port_check_expire(p_limit integer)
RETURNS TABLE (organization_id text, check_id text, job_id text, reason text, attempt integer, fencing_token bigint, job_state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    due record;
    moved record;
    why text;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'a person does not run the supervisor' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR due IN
        SELECT c.id AS check_id, c.organization_id, c.job_id, job.state AS job_state,
               CASE
                   WHEN job.state = 'running' AND job.cancel_requested_at IS NOT NULL AND job.lease_expires_at <= clock_timestamp()
                       THEN 'cancel_unanswered'
                   WHEN job.state = 'running' AND job.lease_expires_at <= clock_timestamp() THEN 'agent_lost'
                   WHEN job.state = 'running' THEN 'deadline_exceeded'
                   WHEN job.state IN ('accepted', 'dispatched') AND c.authorized_until <= clock_timestamp() THEN 'authorization_expired'
                   WHEN job.state = 'dispatched' AND job.cancel_requested_at IS NOT NULL THEN 'cancel_unanswered'
                   WHEN job.state = 'accepted' AND c.created_at + interval '10 minutes' <= clock_timestamp() THEN 'not_started'
                   ELSE 'scope_changed' END AS why
        FROM tarantula.port_checks c
        JOIN tarantula.jobs job ON job.organization_id = c.organization_id AND job.id = c.job_id
        JOIN tarantula.discovery_scope_revisions revision_row ON revision_row.organization_id = c.organization_id
            AND revision_row.scope_id = c.scope_id AND revision_row.revision = c.scope_revision
        WHERE c.state IN ('queued', 'running')
            AND ((job.state = 'running' AND (job.lease_expires_at <= clock_timestamp()
                    OR job.started_at <= clock_timestamp() - interval '2 minutes'))
                OR (job.state IN ('accepted', 'dispatched') AND c.authorized_until <= clock_timestamp()
                    AND (job.state = 'accepted' OR job.lease_expires_at <= clock_timestamp()))
                OR (job.state = 'dispatched' AND job.cancel_requested_at IS NOT NULL AND job.lease_expires_at <= clock_timestamp())
                OR (job.state = 'accepted' AND (c.created_at + interval '10 minutes' <= clock_timestamp()
                    OR revision_row.state <> 'enabled'
                    OR revision_row.revision <> (SELECT max(newest.revision) FROM tarantula.discovery_scope_revisions newest
                                                 WHERE newest.organization_id = revision_row.organization_id AND newest.scope_id = revision_row.scope_id))))
        ORDER BY c.updated_at, c.id
        LIMIT p_limit
    LOOP
        BEGIN
            why := due.why;
            IF due.job_state = 'running' AND why <> 'cancel_unanswered' THEN
                UPDATE tarantula.jobs j SET state = 'failed', failure_code = why, lease_holder = NULL, lease_expires_at = NULL
                WHERE j.organization_id = due.organization_id AND j.id = due.job_id AND j.state = 'running'
                RETURNING j.attempt, j.fencing_token, j.state INTO moved;
            ELSE
                UPDATE tarantula.jobs j SET state = 'cancelled', closed_reason = why, lease_holder = NULL, lease_expires_at = NULL
                WHERE j.organization_id = due.organization_id AND j.id = due.job_id AND j.state IN ('accepted', 'dispatched', 'running')
                RETURNING j.attempt, j.fencing_token, j.state INTO moved;
            END IF;
            IF moved.attempt IS NOT NULL THEN
                organization_id := due.organization_id;
                check_id := due.check_id;
                job_id := due.job_id;
                reason := why;
                attempt := moved.attempt;
                fencing_token := moved.fencing_token;
                job_state := moved.state;
                RETURN NEXT;
            END IF;
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'port check supervisor: check % not closed (%)', due.check_id, SQLSTATE;
        END;
        moved := NULL;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

REVOKE ALL ON FUNCTION tarantula.port_checks_guard(), tarantula.jobs_port_check_guard(), tarantula.jobs_port_check_sync(),
    tarantula.port_check_create(text, text, text, text, text, text, inet, integer[], text, timestamptz),
    tarantula.port_check_dispatch_candidates(bytea, bigint, text, integer, integer, integer),
    tarantula.port_check_record_result(bytea, text, text, bigint, text, text, jsonb),
    tarantula.port_check_expire(integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    tarantula.port_check_create(text, text, text, text, text, text, inet, integer[], text, timestamptz),
    tarantula.port_check_dispatch_candidates(bytea, bigint, text, integer, integer, integer),
    tarantula.port_check_record_result(bytea, text, text, bigint, text, text, jsonb),
    tarantula.port_check_expire(integer)
    TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The approved management address of the assets a package assigns (the AGENT compares the `asset` form with it)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.port_check_asset_addresses(p_agent bytea, p_epoch bigint, p_organization_id text, p_asset_ids text[])
RETURNS TABLE (asset_id text, address text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    authority record;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL OR p_asset_ids IS NULL
        OR cardinality(p_asset_ids) > 20000 THEN
        RAISE EXCEPTION 'invalid package request' USING ERRCODE = '22023';
    END IF;
    SELECT a.is_active INTO authority FROM tarantula.operation_package_authority(p_agent, p_epoch, p_organization_id) a;
    IF NOT FOUND OR NOT authority.is_active THEN
        RETURN;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT asset.id, asset.management_ip
    FROM tarantula.assets asset
    WHERE asset.organization_id = p_organization_id AND asset.id = ANY (p_asset_ids)
        AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
        AND asset.management_ip ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
        AND tarantula.agent_serves_asset(p_agent, p_organization_id, asset.id);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.port_check_asset_addresses(bytea, bigint, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.port_check_asset_addresses(bytea, bigint, text, text[]) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The scopes that may contain the address of an asset (H4): enabled, of an AGENT that SERVES the asset
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.port_check_asset_scopes(p_organization_id text, p_asset_id text)
RETURNS TABLE (scope_id text, site_id text, allow text[], exclude text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT r.scope_id, r.site_id, ARRAY(SELECT a::text FROM unnest(r.allow) a), ARRAY(SELECT e::text FROM unnest(r.exclude) e)
    FROM (SELECT DISTINCT ON (x.scope_id) x.* FROM tarantula.discovery_scope_revisions x
          WHERE x.organization_id = p_organization_id ORDER BY x.scope_id, x.revision DESC) r
    WHERE r.state = 'enabled' AND tarantula.agent_serves_asset(r.agent_instance_id, p_organization_id, p_asset_id)
    ORDER BY r.scope_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.port_check_asset_scopes(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.port_check_asset_scopes(text, text) TO tarantula_runtime;
