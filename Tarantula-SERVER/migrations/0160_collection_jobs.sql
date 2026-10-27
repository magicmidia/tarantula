-- 03-T13 (DEC-067/070/071/074, DEC-126 #4, DEC-036): manual and batch collection jobs, their
-- dispatch to an AGENT and the conferences that tie a collection result to the job that asked for it.
--
--   * `collection_requests`: one row per `POST /organizations/{o}/collections` (the receipt id). A
--     request is a single asset or a batch (a filter resolved to asset ids at acceptance); each asset
--     becomes ONE job (`jobs.collection_id`). The row is immutable history.
--   * `jobs` learns what a collection needs to be dispatched and checked: `asset_id`, `collection_id`,
--     `authorized_until` (the validity of the grant that authorized it: accepted work KEEPS the
--     authorization and the validity it was accepted with, DEC-071, and is never started after it),
--     `grant_id` (audit only), `agent_instance_id` (the AGENT of the current lease, written by the
--     dispatch together with the new fencing token) and `closed_reason` (why the SERVER, not a
--     person, closed a job). Rows without `asset_id` (jobs of other kinds) are never dispatched.
--   * Assignment (Gerente's decision): a job is handed only to an AGENT that serves the asset in its
--     CURRENT package, which today means an ACTIVE status schedule of that AGENT on the asset
--     (`agent_serves_asset`, the same source as `operation_package_snapshot`). A job nobody serves
--     WAITS (`job_wait_reason` says why); it is never failed for that. An organization that is
--     suspended issues an empty package, so its not-yet-dispatched jobs wait; jobs already handed out
--     or started are not touched and their results are ingested (nothing here reads the status).
--   * `dispatch_candidates` is the only way the runtime reads the next jobs of an AGENT (it
--     authenticates the AGENT's session itself); `job_wait_reason` and `expired_collection_jobs` are
--     the read side of the visible reason and of the supervisor.
--   * `issue_artifact_ticket(... job, token)` is the ticket of a RUNNING job: it checks the lease in
--     SQL and, because accepted work continues after the suspension of the organization (DEC-070), it
--     does not demand an active organization. The ten-argument routine of 0120 is untouched.
--   * `config_collections_job_guard`: a collection that names a collection job must name ITS asset,
--     be reported by the AGENT that holds the lease, and be the report of the current attempt
--     (`<job>:<attempt>`); this closes the requirement left open by 0151 (it only checked that the
--     job was of the organization).

ALTER TABLE tarantula.jobs
    ADD COLUMN asset_id text,
    ADD COLUMN collection_id text,
    ADD COLUMN agent_instance_id bytea REFERENCES tarantula.agent_identities (agent_instance_id),
    ADD COLUMN authorized_until timestamptz,
    ADD COLUMN grant_id text,
    ADD COLUMN closed_reason text;

ALTER TABLE tarantula.jobs
    ADD CONSTRAINT jobs_collection_shape CHECK (
        (collection_id IS NULL) = (asset_id IS NULL) AND (asset_id IS NULL) = (authorized_until IS NULL)),
    ADD CONSTRAINT jobs_agent_instance_len CHECK (agent_instance_id IS NULL OR octet_length(agent_instance_id) = 16),
    ADD CONSTRAINT jobs_closed_reason_code CHECK (closed_reason IS NULL OR closed_reason ~ '^[a-z][a-z0-9_]{0,47}$'),
    ADD CONSTRAINT jobs_asset_id_size CHECK (asset_id IS NULL OR char_length(asset_id) BETWEEN 1 AND 64);

CREATE TABLE tarantula.collection_requests (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    -- Arrival order (the cursor of the listing).
    seq bigint GENERATED ALWAYS AS IDENTITY,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    requested_by text NOT NULL REFERENCES tarantula.users (id),
    mode text NOT NULL CHECK (mode IN ('asset', 'batch')),
    -- What the person asked for (identifiers and filter values only, never a secret).
    request jsonb NOT NULL CHECK (jsonb_typeof(request) = 'object' AND octet_length(request::text) <= 8192),
    model_sha256 bytea NOT NULL CHECK (octet_length(model_sha256) = 32),
    flow text NOT NULL CHECK (char_length(flow) BETWEEN 1 AND 64),
    asset_count integer NOT NULL CHECK (asset_count BETWEEN 1 AND 500),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id)
);
CREATE INDEX collection_requests_by_organization ON tarantula.collection_requests (organization_id, seq DESC);

ALTER TABLE tarantula.jobs
    ADD CONSTRAINT jobs_collection_fk FOREIGN KEY (organization_id, collection_id)
        REFERENCES tarantula.collection_requests (organization_id, id);
CREATE INDEX jobs_by_collection ON tarantula.jobs (organization_id, collection_id, accepted_at, id)
    WHERE collection_id IS NOT NULL;
CREATE INDEX jobs_dispatchable ON tarantula.jobs (organization_id, accepted_at, id)
    WHERE asset_id IS NOT NULL AND state IN ('accepted', 'dispatched');
-- At most ONE open collection per asset (an uncertain job does not count: a person who looked at the
-- device may ask again). A second request answers `collection_in_progress`, it never queues behind.
CREATE UNIQUE INDEX jobs_one_open_collection_per_asset ON tarantula.jobs (organization_id, asset_id)
    WHERE asset_id IS NOT NULL AND state IN ('accepted', 'dispatched', 'running');

CREATE FUNCTION tarantula.collection_requests_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'a collection request is history and is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER collection_requests_frozen BEFORE UPDATE OR DELETE ON tarantula.collection_requests
    FOR EACH ROW EXECUTE FUNCTION tarantula.collection_requests_frozen();

ALTER TABLE tarantula.collection_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.collection_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY collection_requests_scope ON tarantula.collection_requests
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY collection_requests_insert_requester ON tarantula.collection_requests AS RESTRICTIVE FOR INSERT
    WITH CHECK (requested_by = tarantula.current_user_id());

REVOKE ALL ON tarantula.collection_requests FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.collection_requests TO tarantula_runtime;
GRANT INSERT (organization_id, requested_by, mode, request, model_sha256, flow, asset_count)
    ON tarantula.collection_requests TO tarantula_runtime;

GRANT INSERT (asset_id, collection_id, authorized_until, grant_id) ON tarantula.jobs TO tarantula_runtime;
GRANT UPDATE (agent_instance_id, closed_reason) ON tarantula.jobs TO tarantula_runtime;

-- What does not change after acceptance, and the one moment the AGENT of a lease may change: the
-- dispatch (the fencing token grows by one). A collection job is dispatched only to an AGENT, and
-- its lease holder is that AGENT's id in hexadecimal, so the holder text can never name someone else.
CREATE FUNCTION tarantula.jobs_collection_guard() RETURNS trigger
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
    RETURN NEW;
END
$$;
CREATE TRIGGER jobs_collection_guard BEFORE UPDATE ON tarantula.jobs
    FOR EACH ROW EXECUTE FUNCTION tarantula.jobs_collection_guard();

-- Two actions of the SERVER itself (no person acted): a job closed because the authorization it
-- was accepted with ended before it could start, and a result refused for a lease that is not current.
CREATE POLICY audit_events_insert_dispatch ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND (
            (action = 'job.expired' AND outcome = 'completed')
            OR (action = 'job.stale_report' AND outcome = 'denied')
        )
    );

-- ---------------------------------------------------------------------------------------------
-- The AGENT side: its session, what it serves, what it may be given next
-- ---------------------------------------------------------------------------------------------

-- The CURRENT session of an active identity whose binding to the organization is active. The status
-- of the organization is NOT looked at: accepted work goes on (DEC-070/071).
CREATE FUNCTION tarantula.agent_job_session(p_agent bytea, p_epoch bigint, p_organization_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.agent_identities identity
        JOIN tarantula.agent_organization_bindings binding ON binding.agent_instance_id = identity.agent_instance_id
        WHERE identity.agent_instance_id = p_agent AND identity.status = 'active'
            AND identity.session_epoch = p_epoch
            AND binding.organization_id = p_organization_id AND binding.status = 'active')
$$;
REVOKE ALL ON FUNCTION tarantula.agent_job_session(bytea, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_job_session(bytea, bigint, text) TO tarantula_runtime;

-- Does this AGENT serve the asset in its current package? Today: an ACTIVE status schedule of the
-- AGENT on the asset, for an active binding and organization, not expired, on an asset that has an
-- address and is neither decommissioned nor deleted (the rule of `assigned_agent_status_schedules`).
CREATE FUNCTION tarantula.agent_serves_asset(p_agent bytea, p_organization_id text, p_asset_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.agent_status_schedules schedule
        JOIN tarantula.agent_identities identity ON identity.agent_instance_id = schedule.agent_instance_id
        JOIN tarantula.agent_organization_bindings binding
            ON binding.agent_instance_id = schedule.agent_instance_id AND binding.organization_id = schedule.organization_id
        JOIN tarantula.organizations organization ON organization.id = schedule.organization_id
        JOIN tarantula.assets asset ON asset.organization_id = schedule.organization_id AND asset.id = schedule.asset_id
        WHERE schedule.agent_instance_id = p_agent AND schedule.organization_id = p_organization_id
            AND schedule.asset_id = p_asset_id AND schedule.status = 'active'
            AND schedule.expires_at > clock_timestamp()
            AND identity.status = 'active' AND binding.status = 'active' AND organization.status = 'active'
            AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned' AND asset.deleted_at IS NULL)
$$;
REVOKE ALL ON FUNCTION tarantula.agent_serves_asset(bytea, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_serves_asset(bytea, text, text) TO tarantula_runtime;

-- The jobs an AGENT may be given now, oldest first, locked for the caller's transaction (the rows
-- are `FOR UPDATE SKIP LOCKED`: two sessions do not take the same job). The caller sets the
-- organization context first (the routine refuses another one), then dispatches what it takes.
-- Nothing is returned for an AGENT whose session or binding is not current.
CREATE FUNCTION tarantula.dispatch_candidates(p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer)
RETURNS TABLE (job_id text, asset_id text, host text, attempt integer, payload jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 16 THEN
        RAISE EXCEPTION 'invalid dispatch request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT job.id, job.asset_id, asset.management_ip, job.attempt, job.payload
    FROM tarantula.jobs job
    JOIN tarantula.assets asset ON asset.organization_id = job.organization_id AND asset.id = job.asset_id
    WHERE job.organization_id = p_organization_id AND job.asset_id IS NOT NULL
        AND job.cancel_requested_at IS NULL
        AND job.authorized_until > clock_timestamp()
        AND (job.state = 'accepted' OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp()))
        AND asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL
        AND tarantula.agent_serves_asset(p_agent, p_organization_id, job.asset_id)
    ORDER BY job.accepted_at, job.id
    LIMIT p_limit
    FOR UPDATE OF job SKIP LOCKED;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.dispatch_candidates(bytea, bigint, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.dispatch_candidates(bytea, bigint, text, integer) TO tarantula_runtime;

-- The canonical bytes of a published model, for the AGENT's assignment (the registry is read by a
-- live person session; an AGENT session has none).
CREATE FUNCTION tarantula.dispatch_model(p_model_sha256 bytea) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT model.canonical FROM tarantula.device_models model WHERE model.model_sha256 = p_model_sha256
$$;
REVOKE ALL ON FUNCTION tarantula.dispatch_model(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.dispatch_model(bytea) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The visible reason a job waits (the organization of the context only)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.job_wait_reason(p_organization_id text, p_asset_id text) RETURNS text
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
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    SELECT (asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned' AND asset.deleted_at IS NULL) INTO asset_usable
    FROM tarantula.assets asset WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id;
    SELECT TRUE, COALESCE(bool_or(identity.last_seen_at > clock_timestamp() - interval '120 seconds'), FALSE)
    INTO covered, online
    FROM tarantula.agent_status_schedules schedule
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = schedule.agent_instance_id
    JOIN tarantula.agent_organization_bindings binding
        ON binding.agent_instance_id = schedule.agent_instance_id AND binding.organization_id = schedule.organization_id
    WHERE schedule.organization_id = p_organization_id AND schedule.asset_id = p_asset_id
        AND schedule.status = 'active' AND schedule.expires_at > clock_timestamp()
        AND identity.status = 'active' AND binding.status = 'active'
    HAVING count(*) > 0;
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
REVOKE ALL ON FUNCTION tarantula.job_wait_reason(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.job_wait_reason(text, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The supervisor: what ran past its time (all organizations)
-- ---------------------------------------------------------------------------------------------

-- A RUNNING job whose lease is over (the holder vanished: uncertain, never repeated by itself) and a
-- job that has not started whose authorization is over (closed, never dispatched). Ids only.
CREATE FUNCTION tarantula.expired_collection_jobs(p_limit integer)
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
           CASE WHEN job.state = 'running' THEN 'lease_expired' ELSE 'authorization_expired' END
    FROM tarantula.jobs job
    WHERE job.asset_id IS NOT NULL
        AND ((job.state = 'running' AND job.lease_expires_at <= clock_timestamp())
            OR (job.state IN ('accepted', 'dispatched') AND job.authorized_until <= clock_timestamp()
                AND (job.state = 'accepted' OR job.lease_expires_at <= clock_timestamp())))
    ORDER BY job.updated_at, job.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.expired_collection_jobs(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.expired_collection_jobs(integer) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The ticket of a running job (accepted work does not need an active organization)
-- ---------------------------------------------------------------------------------------------

-- PTA29: the job's lease is not the caller's current one (unknown job, other AGENT or asset, not
-- running, stale fencing token, expired lease). Same ticket rules as the ten-argument routine of
-- 0120 otherwise (PTA01 binding, PTA13 ceiling, PTA03 asset).
CREATE FUNCTION tarantula.issue_job_artifact_ticket(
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
        AND job.asset_id IS NOT NULL AND job.state = 'running'
        AND job.fencing_token = target_fencing_token
        AND job.agent_instance_id = target_agent_id
        AND job.lease_holder = encode(target_agent_id, 'hex')
        AND job.lease_expires_at > clock_timestamp();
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
            'committed', clock_timestamp(), decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
            existing, TRUE);
    END IF;
    RETURN QUERY SELECT new_ticket, new_artifact, floor(extract(epoch FROM expires))::bigint, existing IS NOT NULL;
END
$$;
REVOKE ALL ON FUNCTION tarantula.issue_job_artifact_ticket(bytea, text, text, bigint, text, bytea, bigint, bigint, integer, bytea, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.issue_job_artifact_ticket(bytea, text, text, bigint, text, bytea, bigint, bigint, integer, bytea, integer) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- A collection is the report of the job, the asset and the AGENT it names
-- ---------------------------------------------------------------------------------------------

-- PTA28. Jobs without an asset (other kinds) keep the old rule: they only have to be of the
-- organization, which `ingest_config_collection` already checks.
--
-- `observed_skewed` (DEC-036): the SERVER knows when it handed the job to the AGENT. An AGENT whose
-- clock is far BEHIND reports an instant before that, which would put the collection at the start
-- of the history. The caller (`dispatch::finish`) then orders the report by its ARRIVAL and says so
-- through the transaction-local setting `tarantula.report_skewed`; the row records it here.
ALTER TABLE tarantula.config_collections ADD COLUMN observed_skewed boolean NOT NULL DEFAULT false;

CREATE FUNCTION tarantula.config_collections_job_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    job_row tarantula.jobs%ROWTYPE;
BEGIN
    IF current_setting('tarantula.report_skewed', true) = 'true' THEN
        NEW.observed_skewed := TRUE;
    END IF;
    IF NEW.job_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT * INTO job_row FROM tarantula.jobs job
    WHERE job.organization_id = NEW.organization_id AND job.id = NEW.job_id;
    IF NOT FOUND OR job_row.asset_id IS NULL THEN
        RETURN NEW;
    END IF;
    IF job_row.asset_id <> NEW.asset_id
        OR job_row.agent_instance_id IS DISTINCT FROM NEW.agent_instance_id
        OR NEW.report_id <> job_row.id || ':' || job_row.attempt
        OR job_row.state NOT IN ('running', 'completed', 'failed') THEN
        RAISE EXCEPTION 'the report does not belong to the job, its asset, its AGENT or its attempt' USING ERRCODE = 'PTA28';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER config_collections_job_guard BEFORE INSERT ON tarantula.config_collections
    FOR EACH ROW EXECUTE FUNCTION tarantula.config_collections_job_guard();
