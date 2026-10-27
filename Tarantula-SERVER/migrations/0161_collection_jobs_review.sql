-- 03-T13, review of the Senior (0160 is immutable: everything here replaces or adds).
--
--   * A1  `asset_rest_trust`: the TLS anchor of a REST asset (the SHA-256 of its device certificate)
--         is DATA OF THE ASSET set by an administrator, never a field of a collection request. It is
--         bound to the management address it was approved for: a change of `assets.management_ip`
--         revokes it (trigger below, whoever edits the asset) and the administrator approves again.
--         `dispatch_candidates` hands the AGENT the anchor of the asset, or nothing (the job then
--         fails early with `rest_trust_missing`; nothing ever trusts "any certificate").
--   * M1  A collection job never STARTS after `authorized_until` (the guard refuses the transition to
--         `running`; the Rust update says so too).
--   * M2  A handed-out job whose cancellation was asked and whose AGENT never answered is closed as
--         cancelled by the supervisor once the lease is over (`cancel_unanswered`).
--   * M4  A late report of the SAME AGENT, with the token of the lease it ran under, for a job that
--         became uncertain and was never handed out again, is accepted: `accept_late_job_report` is
--         the only door (it runs as the owner and says so to the guard through a transaction-local
--         setting); the ticket of such a job is issued too. Nothing is ever repeated: the fencing
--         token is still the one of the first (and only) execution.
--   * M6  A running collection job has a ceiling of total run time (`max_collection_job_seconds`):
--         the lease is no longer renewed past it and the supervisor makes the job uncertain.
--   * 11  `dispatch_candidates` reads the assignment in ONE statement; `job_wait_reason` is one
--         statement; the supervisor has the indexes it needs.

-- ---------------------------------------------------------------------------------------------
-- The ceiling of a run (one place for the SQL; the sweeper, the guard and the tests read it)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.max_collection_job_seconds() RETURNS integer
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$ SELECT 3600 $$;
REVOKE ALL ON FUNCTION tarantula.max_collection_job_seconds() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.max_collection_job_seconds() TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- A1: the TLS anchor of a REST asset
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.asset_rest_trust (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    -- SHA-256 of the DER certificate the device presents (a pin); no CA is trusted.
    certificate_sha256 bytea NOT NULL CHECK (octet_length(certificate_sha256) = 32),
    state text NOT NULL DEFAULT 'approved' CHECK (state IN ('approved', 'revoked')),
    -- The management address the pin was approved for: the pin is worth nothing for another one.
    bound_ip text NOT NULL CHECK (char_length(bound_ip) BETWEEN 1 AND 64),
    approved_by text NOT NULL REFERENCES tarantula.users (id),
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_reason text CHECK (revoked_reason IN ('administrator', 'management_ip_changed')),
    revoked_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, asset_id),
    -- A purged asset takes its anchor with it.
    FOREIGN KEY (organization_id, asset_id)
        REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT asset_rest_trust_revocation_recorded CHECK (
        (state = 'revoked') = (revoked_reason IS NOT NULL AND revoked_at IS NOT NULL))
);

-- Approving (or approving again, or changing the pin) names the acting administrator, taken from the
-- session context and not from the request; a revision only grows.
CREATE FUNCTION tarantula.asset_rest_trust_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.revision <= OLD.revision THEN
        RAISE EXCEPTION 'the revision of a REST anchor only grows' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'approved' AND (
        OLD.state <> 'approved'
        OR NEW.certificate_sha256 IS DISTINCT FROM OLD.certificate_sha256
        OR NEW.bound_ip IS DISTINCT FROM OLD.bound_ip) AND NEW.approved_by IS DISTINCT FROM tarantula.current_user_id() THEN
        RAISE EXCEPTION 'the approver must be the acting user' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_rest_trust_guard BEFORE UPDATE ON tarantula.asset_rest_trust
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_rest_trust_guard();
REVOKE ALL ON FUNCTION tarantula.asset_rest_trust_guard() FROM PUBLIC;

ALTER TABLE tarantula.asset_rest_trust ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_rest_trust FORCE ROW LEVEL SECURITY;
-- Administrators only, like the host keys: a REST anchor decides where a credential is sent.
CREATE POLICY asset_rest_trust_read ON tarantula.asset_rest_trust FOR SELECT
    USING (tarantula.is_organization_administrator(organization_id));
CREATE POLICY asset_rest_trust_insert ON tarantula.asset_rest_trust FOR INSERT
    WITH CHECK (
        tarantula.is_organization_administrator(organization_id)
        AND state = 'approved' AND approved_by = tarantula.current_user_id());
CREATE POLICY asset_rest_trust_update ON tarantula.asset_rest_trust FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.asset_rest_trust FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.asset_rest_trust TO tarantula_runtime;
GRANT INSERT (organization_id, asset_id, certificate_sha256, bound_ip, approved_by) ON tarantula.asset_rest_trust TO tarantula_runtime;
GRANT UPDATE (certificate_sha256, state, bound_ip, approved_by, approved_at, revoked_reason, revoked_at, revision, updated_at)
    ON tarantula.asset_rest_trust TO tarantula_runtime;

-- Two actions written by routines that run as the owner (never by the runtime role): the
-- revocation of an anchor by a change of address, and the acceptance of a late report.
CREATE POLICY audit_events_review_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        action IN ('asset.rest_trust.revoked', 'job.late_report')
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass));

-- Whoever changes the management address of an asset (an operator editing the inventory, an import, a
-- console) revokes the anchor: the administrator approves again for the new address. The routine runs
-- as the owner because the person who edits the asset is not necessarily an administrator.
CREATE FUNCTION tarantula.assets_revoke_rest_trust() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revoked integer;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.asset_rest_trust trust
    SET state = 'revoked', revoked_reason = 'management_ip_changed', revoked_at = clock_timestamp(),
        revision = trust.revision + 1, updated_at = clock_timestamp()
    WHERE trust.organization_id = NEW.organization_id AND trust.asset_id = NEW.id AND trust.state = 'approved';
    GET DIAGNOSTICS revoked = ROW_COUNT;
    IF revoked > 0 THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (tarantula.current_user_id(), NEW.organization_id, 'asset.rest_trust.revoked', 'completed',
            gen_random_uuid()::text, jsonb_build_object('asset_id', NEW.id, 'reason', 'management_ip_changed'));
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION tarantula.assets_revoke_rest_trust() FROM PUBLIC;
CREATE TRIGGER assets_revoke_rest_trust AFTER UPDATE OF management_ip ON tarantula.assets
    FOR EACH ROW WHEN (OLD.management_ip IS DISTINCT FROM NEW.management_ip)
    EXECUTE FUNCTION tarantula.assets_revoke_rest_trust();

-- ---------------------------------------------------------------------------------------------
-- The job guards: M1 (no start after the authorization), M6 (no renewal past the ceiling) and M4
-- (a late report of the AGENT that ran it, through the routine below only)
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.jobs_collection_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.collection_id IS DISTINCT FROM OLD.collection_id
        OR NEW.authorized_until IS DISTINCT FROM OLD.authorized_until OR NEW.grant_id IS DISTINCT FROM OLD.grant_id THEN
        RAISE EXCEPTION 'the asset, the collection and the authorization of a job are immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.agent_instance_id IS DISTINCT FROM OLD.agent_instance_id AND (
        NEW.agent_instance_id IS NULL OR NEW.fencing_token <> OLD.fencing_token + 1) THEN
        RAISE EXCEPTION 'the AGENT of a job changes only at a dispatch' USING ERRCODE = '42501';
    END IF;
    IF NEW.fencing_token <> OLD.fencing_token AND NEW.asset_id IS NOT NULL AND (
        NEW.agent_instance_id IS NULL
        OR NEW.lease_holder IS DISTINCT FROM encode(NEW.agent_instance_id, 'hex')) THEN
        RAISE EXCEPTION 'a collection job is dispatched to an AGENT, and the holder is that AGENT' USING ERRCODE = '42501';
    END IF;
    IF NEW.closed_reason IS DISTINCT FROM OLD.closed_reason AND (
        OLD.closed_reason IS NOT NULL OR NEW.state <> 'cancelled' OR OLD.state = 'cancelled') THEN
        RAISE EXCEPTION 'a closing reason is recorded once, with the cancellation it explains' USING ERRCODE = '42501';
    END IF;
    -- M1: accepted work keeps the authorization it was accepted with, and is never STARTED after it.
    IF NEW.state = 'running' AND OLD.state <> 'running' AND NEW.asset_id IS NOT NULL
        AND NEW.authorized_until <= clock_timestamp() THEN
        RAISE EXCEPTION 'the authorization of the job ended before the start' USING ERRCODE = '42501';
    END IF;
    -- M6: a run has a ceiling; past it the lease is not renewed any more.
    IF NEW.state = 'running' AND OLD.state = 'running' AND NEW.asset_id IS NOT NULL
        AND NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at AND NEW.lease_expires_at IS NOT NULL
        AND OLD.started_at <= clock_timestamp() - make_interval(secs => tarantula.max_collection_job_seconds()) THEN
        RAISE EXCEPTION 'a collection job that ran past its ceiling is not renewed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

-- The state machine of 0091 with ONE addition: an uncertain job may become completed or failed
-- WITHOUT a person when `accept_late_job_report` (running as the owner) says it is the late report of
-- the AGENT that ran it. Everything else is the text of 0091.
CREATE OR REPLACE FUNCTION tarantula.jobs_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moved boolean := NEW.state <> OLD.state;
    instant timestamptz := clock_timestamp();
    late boolean := OLD.state = 'uncertain' AND NEW.state IN ('completed', 'failed')
        AND current_setting('tarantula.late_report', true) = OLD.id
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.jobs'::regclass);
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.kind <> OLD.kind
        OR NEW.payload <> OLD.payload OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
        OR NEW.accepted_at <> OLD.accepted_at THEN
        RAISE EXCEPTION 'the identity of a job is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'failed', 'cancelled') THEN
        RAISE EXCEPTION 'a finished job is frozen' USING ERRCODE = '42501';
    END IF;

    IF moved THEN
        IF (OLD.state, NEW.state) NOT IN (
            ('accepted', 'dispatched'), ('accepted', 'cancelled'),
            ('dispatched', 'running'), ('dispatched', 'failed'), ('dispatched', 'cancelled'),
            ('running', 'completed'), ('running', 'failed'), ('running', 'uncertain'), ('running', 'cancelled'),
            ('uncertain', 'completed'), ('uncertain', 'failed'), ('uncertain', 'cancelled'), ('uncertain', 'accepted')
        ) THEN
            RAISE EXCEPTION 'invalid job transition % -> %', OLD.state, NEW.state USING ERRCODE = '42501';
        END IF;
    ELSIF OLD.state = 'uncertain' THEN
        RAISE EXCEPTION 'an uncertain job leaves that state only by an explicit resolution' USING ERRCODE = '42501';
    END IF;

    -- Fencing: only a dispatch moves the token, by exactly one, and takes over a lease only
    -- when the previous one is over.
    IF NEW.fencing_token <> OLD.fencing_token THEN
        IF NEW.state <> 'dispatched' OR NEW.fencing_token <> OLD.fencing_token + 1 THEN
            RAISE EXCEPTION 'only a dispatch advances the fencing token, by one' USING ERRCODE = '42501';
        END IF;
        IF NOT moved AND (OLD.lease_expires_at IS NULL OR OLD.lease_expires_at > instant) THEN
            RAISE EXCEPTION 'a live lease cannot be taken over' USING ERRCODE = '42501';
        END IF;
        IF NEW.lease_holder IS NULL OR NEW.lease_expires_at <= instant THEN
            RAISE EXCEPTION 'a dispatch needs a live lease' USING ERRCODE = '42501';
        END IF;
        IF NOT moved AND OLD.cancel_requested_at IS NOT NULL THEN
            RAISE EXCEPTION 'a job whose cancellation was requested is not dispatched again' USING ERRCODE = '42501';
        END IF;
        NEW.dispatched_at := instant;
    ELSIF moved AND NEW.state = 'dispatched' THEN
        RAISE EXCEPTION 'a dispatch advances the fencing token' USING ERRCODE = '42501';
    ELSIF NEW.lease_holder IS DISTINCT FROM OLD.lease_holder AND NEW.lease_holder IS NOT NULL THEN
        RAISE EXCEPTION 'the lease changes hands only with a new fencing token' USING ERRCODE = '42501';
    ELSIF NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at AND NEW.lease_expires_at IS NOT NULL THEN
        -- Same token, same holder: the only legitimate change is a renewal of a RUNNING job whose
        -- lease is still alive, by at most an hour from now.
        IF moved OR OLD.state <> 'running' OR OLD.lease_expires_at <= instant
            OR NEW.lease_expires_at > instant + interval '3600 seconds' THEN
            RAISE EXCEPTION 'a lease is renewed only while it is alive, for at most an hour' USING ERRCODE = '42501';
        END IF;
    END IF;

    -- Starting needs the dispatch lease still alive and no pending cancellation.
    IF moved AND NEW.state = 'running' THEN
        IF OLD.lease_expires_at <= instant THEN
            RAISE EXCEPTION 'the lease expired before the start' USING ERRCODE = '42501';
        END IF;
        IF OLD.cancel_requested_at IS NOT NULL THEN
            RAISE EXCEPTION 'a cancellation was requested before the start' USING ERRCODE = '42501';
        END IF;
        NEW.started_at := instant;
    END IF;

    IF moved AND NEW.state = 'cancelled' AND OLD.state <> 'accepted' AND OLD.state <> 'uncertain'
        AND OLD.cancel_requested_at IS NULL
        AND NOT (OLD.state = 'dispatched' AND OLD.lease_expires_at <= instant) THEN
        RAISE EXCEPTION 'a job that may be running is cancelled only after the request' USING ERRCODE = '42501';
    END IF;
    IF NEW.cancel_requested_at IS DISTINCT FROM OLD.cancel_requested_at AND NOT (
        OLD.cancel_requested_at IS NULL AND NEW.cancel_requested_at IS NOT NULL
        AND OLD.state IN ('dispatched', 'running') AND NEW.state = OLD.state) THEN
        RAISE EXCEPTION 'the cancellation request is made once, while a worker may hold the job' USING ERRCODE = '42501';
    END IF;

    -- Progress only moves forward, and only while running (completion closes it at 100).
    IF NEW.progress <> OLD.progress AND NOT (
        OLD.state = 'running' AND NEW.state IN ('running', 'completed') AND NEW.progress > OLD.progress) THEN
        IF NOT (OLD.state = 'uncertain' AND NEW.state = 'accepted' AND NEW.progress = 0) THEN
            RAISE EXCEPTION 'progress only moves forward while the job runs' USING ERRCODE = '42501';
        END IF;
    END IF;

    IF NEW.result_code IS DISTINCT FROM OLD.result_code AND NEW.state <> 'completed' THEN
        RAISE EXCEPTION 'a result code belongs to completion' USING ERRCODE = '42501';
    END IF;
    IF NEW.failure_code IS DISTINCT FROM OLD.failure_code AND NEW.state <> 'failed' THEN
        RAISE EXCEPTION 'a failure code belongs to failure' USING ERRCODE = '42501';
    END IF;

    IF late THEN
        -- The late report of the AGENT that ran it: no person decides, so no person is recorded, and
        -- nothing else about the job changes (the attempt stays the one it ran under).
        IF NEW.attempt <> OLD.attempt OR NEW.resolved_by IS NOT NULL OR NEW.resolution_note IS NOT NULL
            OR NEW.fencing_token <> OLD.fencing_token THEN
            RAISE EXCEPTION 'a late report only closes the job it ran' USING ERRCODE = '42501';
        END IF;
    ELSIF OLD.state = 'uncertain' THEN
        -- Resolution of uncertainty: explicit and attributed, then recorded.
        IF NEW.resolved_by IS NULL OR NEW.resolved_by IS DISTINCT FROM tarantula.current_user_id()
            OR NEW.resolution_note IS NULL OR btrim(NEW.resolution_note) = '' THEN
            RAISE EXCEPTION 'an uncertain job needs an explicit, attributed resolution' USING ERRCODE = '42501';
        END IF;
        NEW.resolved_at := instant;
        IF NEW.state = 'accepted' THEN
            IF NEW.attempt <> OLD.attempt + 1 THEN
                RAISE EXCEPTION 'a retry is a new attempt' USING ERRCODE = '42501';
            END IF;
            IF OLD.cancel_requested_at IS NOT NULL THEN
                RAISE EXCEPTION 'a job whose cancellation was requested cannot be retried' USING ERRCODE = '42501';
            END IF;
            IF instant < OLD.retry_not_before THEN
                RAISE EXCEPTION 'the previous holder may still be acting: retry only after its lease' USING ERRCODE = '42501';
            END IF;
            NEW.progress := 0;
            NEW.dispatched_at := NULL;
            NEW.started_at := NULL;
            NEW.uncertain_since := NULL;
            NEW.retry_not_before := NULL;
            -- The decision stays in the audit trail; the row starts the new attempt clean.
            NEW.resolved_by := NULL;
            NEW.resolved_at := NULL;
            NEW.resolution_note := NULL;
        ELSIF NEW.attempt <> OLD.attempt THEN
            RAISE EXCEPTION 'only a retry changes the attempt' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF NEW.resolved_by IS DISTINCT FROM OLD.resolved_by OR NEW.resolved_at IS DISTINCT FROM OLD.resolved_at
            OR NEW.resolution_note IS DISTINCT FROM OLD.resolution_note OR NEW.attempt <> OLD.attempt THEN
            RAISE EXCEPTION 'only the resolution of an uncertain job changes these fields' USING ERRCODE = '42501';
        END IF;
        IF NEW.state = 'uncertain' THEN
            NEW.uncertain_since := instant;
            NEW.retry_not_before := GREATEST(instant, OLD.lease_expires_at);
            NEW.resolved_by := NULL;
            NEW.resolved_at := NULL;
            NEW.resolution_note := NULL;
        END IF;
    END IF;

    IF NEW.state IN ('completed', 'failed', 'cancelled') THEN
        NEW.finished_at := instant;
    END IF;
    NEW.updated_at := instant;
    NEW.revision := OLD.revision + 1;
    RETURN NEW;
END
$$;

-- The late report (M4). The AGENT of the session, holding the fencing token of the ONE execution the
-- job had, closes a job the supervisor made uncertain while the AGENT was away. It is not a retry and
-- nothing runs again: the job is still the job of that execution. Anything else (another AGENT, an
-- older or newer token, a job that is not uncertain, a job a person already decided) answers nothing.
CREATE FUNCTION tarantula.accept_late_job_report(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_job_id text, p_fencing_token bigint,
    p_outcome text, p_code text)
RETURNS TABLE (out_attempt integer, out_token bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    moved_attempt integer;
    moved_token bigint;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_job_id IS NULL OR char_length(p_job_id) NOT BETWEEN 1 AND 64 OR p_fencing_token IS NULL
        OR p_outcome IS NULL OR p_outcome NOT IN ('completed', 'failed')
        OR (p_outcome = 'failed' AND (p_code IS NULL OR p_code !~ '^[a-z][a-z0-9_]{0,47}$')) THEN
        RAISE EXCEPTION 'invalid late report' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM set_config('tarantula.late_report', p_job_id, true);
    UPDATE tarantula.jobs job
    SET state = p_outcome,
        result_code = CASE WHEN p_outcome = 'completed' THEN 'collected' END,
        failure_code = CASE WHEN p_outcome = 'failed' THEN p_code END
    WHERE job.organization_id = p_organization_id AND job.id = p_job_id AND job.asset_id IS NOT NULL
        AND job.state = 'uncertain' AND job.fencing_token = p_fencing_token
        AND job.agent_instance_id = p_agent
    RETURNING job.attempt, job.fencing_token INTO moved_attempt, moved_token;
    PERFORM set_config('tarantula.late_report', '', true);
    IF moved_attempt IS NOT NULL THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'job.late_report', 'completed', gen_random_uuid()::text,
            jsonb_build_object('job_id', p_job_id, 'agent_id', encode(p_agent, 'hex'), 'outcome', p_outcome));
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF moved_attempt IS NOT NULL THEN
        out_attempt := moved_attempt;
        out_token := moved_token;
        RETURN NEXT;
    END IF;
END
$$;
REVOKE ALL ON FUNCTION tarantula.accept_late_job_report(bytea, bigint, text, text, bigint, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.accept_late_job_report(bytea, bigint, text, text, bigint, text, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Dispatch: one statement, and the anchor of the asset
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.dispatch_candidates(bytea, bigint, text, integer);
CREATE FUNCTION tarantula.dispatch_candidates(p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer)
RETURNS TABLE (job_id text, asset_id text, host text, attempt integer, payload jsonb, rest_sha256 bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 16 THEN
        RAISE EXCEPTION 'invalid dispatch request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- The session, the identity and the binding are checked once for the whole poll.
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    IF organization_active IS TRUE THEN
        RETURN QUERY
        SELECT job.id, job.asset_id, asset.management_ip, job.attempt, job.payload,
               CASE WHEN trust.state = 'approved' AND trust.bound_ip = asset.management_ip
                    THEN trust.certificate_sha256 END
        FROM tarantula.jobs job
        JOIN tarantula.assets asset ON asset.organization_id = job.organization_id AND asset.id = job.asset_id
        LEFT JOIN tarantula.asset_rest_trust trust
            ON trust.organization_id = job.organization_id AND trust.asset_id = job.asset_id
        WHERE job.organization_id = p_organization_id AND job.asset_id IS NOT NULL
            AND job.cancel_requested_at IS NULL
            AND job.authorized_until > clock_timestamp()
            AND (job.state = 'accepted' OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp()))
            AND asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
            -- The AGENT serves the asset in its current package (an ACTIVE status schedule, D1).
            AND EXISTS (
                SELECT 1 FROM tarantula.agent_status_schedules schedule
                WHERE schedule.agent_instance_id = p_agent AND schedule.organization_id = job.organization_id
                    AND schedule.asset_id = job.asset_id AND schedule.status = 'active'
                    AND schedule.expires_at > clock_timestamp())
        ORDER BY job.accepted_at, job.id
        LIMIT p_limit
        FOR UPDATE OF job SKIP LOCKED;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.dispatch_candidates(bytea, bigint, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.dispatch_candidates(bytea, bigint, text, integer) TO tarantula_runtime;

-- The visible reason a job waits, in ONE statement.
CREATE OR REPLACE FUNCTION tarantula.job_wait_reason(p_organization_id text, p_asset_id text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
    asset_usable boolean;
    covered boolean;
    online boolean;
    reason text;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RETURN NULL;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active',
           COALESCE(asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned' AND asset.deleted_at IS NULL, FALSE),
           COALESCE(cover.covered, FALSE), COALESCE(cover.online, FALSE)
    INTO organization_active, asset_usable, covered, online
    FROM tarantula.organizations organization
    LEFT JOIN tarantula.assets asset ON asset.organization_id = organization.id AND asset.id = p_asset_id
    LEFT JOIN LATERAL (
        SELECT count(*) > 0 AS covered,
               COALESCE(bool_or(identity.last_seen_at > clock_timestamp() - interval '120 seconds'), FALSE) AS online
        FROM tarantula.agent_status_schedules schedule
        JOIN tarantula.agent_identities identity ON identity.agent_instance_id = schedule.agent_instance_id
        JOIN tarantula.agent_organization_bindings binding
            ON binding.agent_instance_id = schedule.agent_instance_id AND binding.organization_id = schedule.organization_id
        WHERE schedule.organization_id = organization.id AND schedule.asset_id = p_asset_id
            AND schedule.status = 'active' AND schedule.expires_at > clock_timestamp()
            AND identity.status = 'active' AND binding.status = 'active') cover ON TRUE
    WHERE organization.id = p_organization_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    reason := CASE
        WHEN organization_active IS DISTINCT FROM TRUE THEN 'organization_suspended'
        WHEN asset_usable IS DISTINCT FROM TRUE THEN 'asset_unavailable'
        WHEN covered IS DISTINCT FROM TRUE THEN 'no_agent_assigned'
        WHEN online IS DISTINCT FROM TRUE THEN 'agent_offline'
        ELSE 'awaiting_agent' END;
    RETURN reason;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The supervisor: M2 (a cancellation nobody answered) and M6 (the ceiling of a run)
-- ---------------------------------------------------------------------------------------------

CREATE INDEX jobs_open_authorization ON tarantula.jobs (authorized_until)
    WHERE asset_id IS NOT NULL AND state IN ('accepted', 'dispatched');
CREATE INDEX jobs_running_since ON tarantula.jobs (started_at)
    WHERE asset_id IS NOT NULL AND state = 'running';

CREATE OR REPLACE FUNCTION tarantula.expired_collection_jobs(p_limit integer)
RETURNS TABLE (organization_id text, job_id text, reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT job.organization_id, job.id,
           CASE
               WHEN job.state = 'running' AND job.lease_expires_at <= clock_timestamp() THEN 'lease_expired'
               WHEN job.state = 'running' THEN 'max_duration'
               WHEN job.cancel_requested_at IS NOT NULL THEN 'cancel_unanswered'
               ELSE 'authorization_expired' END
    FROM tarantula.jobs job
    WHERE job.asset_id IS NOT NULL
        AND ((job.state = 'running'
                AND (job.lease_expires_at <= clock_timestamp()
                    OR job.started_at <= clock_timestamp() - make_interval(secs => tarantula.max_collection_job_seconds())))
            OR (job.state = 'dispatched' AND job.cancel_requested_at IS NOT NULL
                AND job.lease_expires_at <= clock_timestamp())
            OR (job.state IN ('accepted', 'dispatched') AND job.authorized_until <= clock_timestamp()
                AND (job.state = 'accepted' OR job.lease_expires_at <= clock_timestamp())))
    ORDER BY job.updated_at, job.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The ticket of a job: the running one under a live lease, or the uncertain one of the same AGENT
-- and the same token (M4: its late report needs its artifacts)
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.issue_job_artifact_ticket(
    target_agent_id bytea,
    target_organization_id text,
    target_job_id text,
    target_fencing_token bigint,
    target_representation text,
    target_sha256 bytea,
    target_size bigint,
    target_max_size bigint,
    target_block_size integer,
    target_token_sha256 bytea,
    target_ttl_seconds integer
)
RETURNS TABLE (ticket_id bytea, artifact_id bytea, expires_at_unix bigint, already_committed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    job_asset text;
    asset_present boolean;
    existing bytea;
    new_ticket bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    new_artifact bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    expires timestamptz;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL
        OR octet_length(convert_to(target_organization_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR target_job_id IS NULL OR target_fencing_token IS NULL
        OR target_representation IS NULL OR target_representation NOT IN ('raw', 'normalized', 'sanitized')
        OR target_sha256 IS NULL OR octet_length(target_sha256) <> 32
        OR target_size IS NULL OR target_size < 1
        OR target_block_size IS NULL OR target_block_size NOT BETWEEN 4096 AND 1048576
        OR target_token_sha256 IS NULL OR octet_length(target_token_sha256) <> 32
        OR target_ttl_seconds IS NULL OR target_ttl_seconds NOT BETWEEN 60 AND 604800 THEN
        RAISE EXCEPTION 'invalid artifact ticket request' USING ERRCODE = '22023';
    END IF;
    IF target_max_size IS NULL OR target_size > target_max_size THEN
        RAISE EXCEPTION 'artifact exceeds the configured ceiling' USING ERRCODE = 'PTA13';
    END IF;
    IF target_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.artifact_agent_bound(target_agent_id, target_organization_id) THEN
        RAISE EXCEPTION 'agent identity or organization binding is inactive' USING ERRCODE = 'PTA01';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    -- The asset of the ticket is the JOB's, never a field the AGENT sends.
    SELECT job.asset_id INTO job_asset
    FROM tarantula.jobs job
    WHERE job.organization_id = target_organization_id AND job.id = target_job_id
        AND job.asset_id IS NOT NULL
        AND job.fencing_token = target_fencing_token
        AND job.agent_instance_id = target_agent_id
        AND ((job.state = 'running'
                AND job.lease_holder = encode(target_agent_id, 'hex')
                AND job.lease_expires_at > clock_timestamp())
            -- A job made uncertain while this AGENT was away: it may still deliver what it collected.
            OR job.state = 'uncertain');
    IF job_asset IS NOT NULL THEN
        SELECT TRUE INTO asset_present FROM tarantula.assets asset
        WHERE asset.organization_id = target_organization_id AND asset.id = job_asset AND asset.deleted_at IS NULL;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF job_asset IS NULL THEN
        RAISE EXCEPTION 'the lease of the job is not current' USING ERRCODE = 'PTA29';
    END IF;
    IF asset_present IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'the asset is not available in the organization' USING ERRCODE = 'PTA03';
    END IF;

    expires := clock_timestamp() + make_interval(secs => target_ttl_seconds);
    PERFORM pg_advisory_xact_lock(hashtextextended(
        'artifact|' || target_organization_id || '|' || job_asset || '|'
        || target_representation || '|' || encode(target_sha256, 'hex'), 0));
    SELECT stored.id INTO existing FROM tarantula.config_artifacts stored
    WHERE stored.organization_id = target_organization_id
        AND stored.asset_id IS NOT DISTINCT FROM job_asset
        AND stored.representation = target_representation
        AND stored.sha256 = target_sha256 AND stored.state = 'committed' AND stored.size_bytes = target_size;
    IF existing IS NULL THEN
        INSERT INTO tarantula.artifact_upload_tickets (
            id, organization_id, agent_instance_id, asset_id, representation, token_sha256, artifact_id,
            expected_sha256, expected_size, block_size, expires_at)
        VALUES (new_ticket, target_organization_id, target_agent_id, job_asset, target_representation,
            target_token_sha256, new_artifact, target_sha256, target_size, target_block_size, expires);
    ELSE
        UPDATE tarantula.config_artifacts SET reference_count = reference_count + 1 WHERE id = existing;
        INSERT INTO tarantula.artifact_upload_tickets (
            id, organization_id, agent_instance_id, asset_id, representation, token_sha256, artifact_id,
            expected_sha256, expected_size, block_size, expires_at, state, committed_at,
            central_commit_id, committed_artifact_id, deduplicated)
        VALUES (new_ticket, target_organization_id, target_agent_id, job_asset, target_representation,
            target_token_sha256, new_artifact, target_sha256, target_size, target_block_size, expires,
            'committed', clock_timestamp(),
            decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
            existing, TRUE);
    END IF;
    RETURN QUERY SELECT new_ticket, new_artifact, floor(extract(epoch FROM expires))::bigint, existing IS NOT NULL;
END
$$;
