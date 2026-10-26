-- 03-T2 (DEC-071, T-08): jobs and their state machine, enforced by the database.
--
--   accepted -> dispatched -> running -> completed | failed | uncertain | cancelled
--
--   * A job is ACCEPTED when this row is durably committed and its id is returned as the receipt
--     (DEC-071). The broker and the AGENT are not involved; suspending the organization later does
--     not touch the row (nothing here reads the organization status).
--   * `fencing_token` grows by one at every dispatch. Whoever holds the lease must present the
--     token it got; a late worker with an older token is refused by the WHERE of the update and
--     by the guard below. A worker must `start` (which checks the token and a live lease) BEFORE
--     it touches the equipment, so a dispatch that expires without a start is safe to give to
--     another worker.
--   * A running job whose lease expired, or whose holder cannot tell what happened, becomes
--     UNCERTAIN. It is never repeated blindly: the only ways out are completed / failed /
--     cancelled / accepted (retry) through an explicit, attributed resolution
--     (`resolved_by` = the acting user, a note), and the guard refuses anything else, whoever asks.
--   * Cancelling an accepted job is immediate. Once a worker may be running it, the cancel is only
--     REQUESTED (`cancel_requested_at`); the holder (or the expired lease) closes it.
--   * The runtime cannot insert the state, the token or the lease (INSERT is granted by column, and
--     everything else takes its default), cannot name another user as the requester (restrictive
--     policy below) and cannot touch identity or payload (UPDATE by column); the guard, which runs
--     BEFORE UPDATE only, also rejects identity changes by the owner.
--   * An uncertain job records `uncertain_since` and `retry_not_before` (the end of the lease it
--     was running under): a retry before that instant is refused, because the previous holder may
--     still be acting until its lease is over. The AGENT must stop by itself when its own
--     monotonic clock passes the lease (CONTRATO-OND-03, "autofencing").

CREATE TABLE tarantula.jobs (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,2}$'),
    -- Identifiers and parameters only: never a secret (the payload is also copied into events).
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    requested_by text REFERENCES tarantula.users(id),
    state text NOT NULL DEFAULT 'accepted' CHECK (state IN (
        'accepted', 'dispatched', 'running', 'completed', 'failed', 'uncertain', 'cancelled')),
    attempt integer NOT NULL DEFAULT 1 CHECK (attempt BETWEEN 1 AND 1000),
    fencing_token bigint NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    lease_holder text CHECK (lease_holder IS NULL OR (
        char_length(lease_holder) BETWEEN 1 AND 128 AND lease_holder !~ '[[:cntrl:]]')),
    lease_expires_at timestamptz,
    progress smallint NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
    cancel_requested_at timestamptz,
    result_code text CHECK (result_code IS NULL OR result_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    failure_code text CHECK (failure_code IS NULL OR failure_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    resolved_by text REFERENCES tarantula.users(id),
    resolved_at timestamptz,
    resolution_note text CHECK (resolution_note IS NULL OR (
        char_length(resolution_note) BETWEEN 1 AND 500 AND resolution_note !~ '[[:cntrl:]]')),
    uncertain_since timestamptz,
    retry_not_before timestamptz,
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    dispatched_at timestamptz,
    started_at timestamptz,
    finished_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    CONSTRAINT jobs_payload_shape CHECK (jsonb_typeof(payload) = 'object' AND octet_length(payload::text) <= 65536),
    -- The lease exists exactly while a worker may be acting on the job.
    CONSTRAINT jobs_lease_by_state CHECK (
        (state IN ('dispatched', 'running')) = (lease_holder IS NOT NULL AND lease_expires_at IS NOT NULL)
        AND (lease_holder IS NULL) = (lease_expires_at IS NULL)),
    CONSTRAINT jobs_uncertain_marked CHECK (state <> 'uncertain' OR (uncertain_since IS NOT NULL AND retry_not_before IS NOT NULL)),
    CONSTRAINT jobs_finished_marked CHECK ((state IN ('completed', 'failed', 'cancelled')) = (finished_at IS NOT NULL)),
    UNIQUE (organization_id, id)
);
CREATE INDEX jobs_by_organization_state ON tarantula.jobs (organization_id, state, accepted_at);
CREATE INDEX jobs_running_leases ON tarantula.jobs (lease_expires_at) WHERE state IN ('dispatched', 'running');

CREATE FUNCTION tarantula.jobs_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moved boolean := NEW.state <> OLD.state;
    instant timestamptz := clock_timestamp();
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

    -- Resolution of uncertainty: explicit and attributed, then recorded.
    IF OLD.state = 'uncertain' THEN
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
CREATE TRIGGER jobs_guard BEFORE UPDATE ON tarantula.jobs
    FOR EACH ROW EXECUTE FUNCTION tarantula.jobs_guard();

ALTER TABLE tarantula.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY jobs_scope ON tarantula.jobs
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
-- Restrictive: on top of the policy above, a new job names no requester or the acting user itself.
CREATE POLICY jobs_insert_requester ON tarantula.jobs AS RESTRICTIVE FOR INSERT
    WITH CHECK (requested_by IS NULL OR requested_by = tarantula.current_user_id());

REVOKE ALL ON tarantula.jobs FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.jobs TO tarantula_runtime;
-- Everything else about a new job (state, token, lease, times) takes its default.
GRANT INSERT (organization_id, kind, payload, requested_by) ON tarantula.jobs TO tarantula_runtime;
GRANT UPDATE (state, attempt, fencing_token, lease_holder, lease_expires_at, progress, cancel_requested_at,
    result_code, failure_code, resolved_by, resolution_note) ON tarantula.jobs TO tarantula_runtime;
