-- 03-T2 (DEC-023/071/082): transactional outbox and idempotent inbox for the NATS JetStream bus.
--
--   * `outbox`: the application writes the event in the SAME transaction as the domain change and
--     its audit (`tarantula.outbox` INSERT, organization context). A publisher task then sends
--     what is pending and marks it published only after the broker's acknowledgement. A broker
--     outage leaves the rows pending; nothing is ever "failed" because of it (DEC-071).
--   * The runtime can INSERT and SELECT (own organization) but cannot UPDATE or DELETE: the
--     publisher, which works across organizations, goes through the SECURITY DEFINER routines
--     below, which only move a row forward (claim -> published, or a later retry). Payload,
--     identity and dedupe key never change after the insert.
--   * `inbox`: one row per (consumer, message id) already handled. A handler inserts its row and
--     applies its effect in ONE transaction, so a redelivered message finds the row and produces
--     no second effect. A message that keeps failing is recorded as `failed` (poison), with a
--     reason code and an audit event; it is never retried forever.
--   * Event payloads are limited to 64 KiB (DEC-082/T-07) and must carry identifiers, never
--     secrets: the payload travels to the broker and sits in its log.

CREATE TABLE tarantula.outbox (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    aggregate_type text NOT NULL CHECK (aggregate_type ~ '^[a-z][a-z0-9_]{0,47}$'),
    aggregate_id text NOT NULL CHECK (char_length(aggregate_id) BETWEEN 1 AND 128 AND aggregate_id !~ '[[:cntrl:]]'),
    -- Part of the NATS subject: dotted lower-case tokens only (no wildcard, space or control).
    event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,3}$'),
    -- Becomes the broker's message id (qualified by the organization): same key, same event.
    dedupe_key text NOT NULL CHECK (char_length(dedupe_key) BETWEEN 1 AND 128 AND dedupe_key ~ '^[A-Za-z0-9._:-]+$'),
    payload jsonb NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'published')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    -- Pending: when the publisher may try next (a claim pushes it forward as a lease).
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- A short reason CODE chosen by the publisher, never the text of a driver error (it could
    -- carry an address or a credential).
    last_error text CHECK (last_error IS NULL OR (char_length(last_error) <= 64 AND last_error ~ '^[a-z0-9_]+$')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    published_at timestamptz,
    CONSTRAINT outbox_payload_size CHECK (octet_length(payload::text) <= 65536),
    CONSTRAINT outbox_published_marked CHECK ((state = 'published') = (published_at IS NOT NULL)),
    UNIQUE (organization_id, dedupe_key)
);
CREATE INDEX outbox_due ON tarantula.outbox (next_attempt_at, id) WHERE state = 'pending';
CREATE INDEX outbox_published_at ON tarantula.outbox (published_at) WHERE state = 'published';

CREATE TABLE tarantula.inbox (
    consumer text NOT NULL CHECK (consumer ~ '^[a-z][a-z0-9_]{0,47}$'),
    message_id text NOT NULL CHECK (char_length(message_id) BETWEEN 3 AND 256),
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    state text NOT NULL CHECK (state IN ('processed', 'failed')),
    reason text CHECK (reason IS NULL OR (char_length(reason) <= 64 AND reason ~ '^[a-z0-9_]+$')),
    deliveries integer NOT NULL DEFAULT 1 CHECK (deliveries >= 1),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (consumer, message_id),
    CONSTRAINT inbox_failed_has_reason CHECK ((state = 'failed') = (reason IS NOT NULL)),
    -- The message id is "<organization>:<dedupe key>": a row can never claim another tenant's id.
    CONSTRAINT inbox_message_of_organization CHECK (starts_with(message_id, organization_id || ':'))
);
CREATE INDEX inbox_created_at ON tarantula.inbox (created_at);

-- Only the first publish of a row sets it published; the identity of the event is frozen.
CREATE FUNCTION tarantula.outbox_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.state <> 'published' THEN
            RAISE EXCEPTION 'a pending outbox event cannot be deleted' USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.state = 'published' THEN
        RAISE EXCEPTION 'a published outbox event is frozen' USING ERRCODE = '42501';
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id
        OR NEW.aggregate_type <> OLD.aggregate_type OR NEW.aggregate_id <> OLD.aggregate_id
        OR NEW.event_type <> OLD.event_type OR NEW.dedupe_key <> OLD.dedupe_key
        OR NEW.payload <> OLD.payload OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the identity of an outbox event is immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.attempts < OLD.attempts THEN
        RAISE EXCEPTION 'outbox attempts only grow' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER outbox_guard BEFORE UPDATE OR DELETE ON tarantula.outbox
    FOR EACH ROW EXECUTE FUNCTION tarantula.outbox_guard();

ALTER TABLE tarantula.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.outbox FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.inbox FORCE ROW LEVEL SECURITY;

CREATE POLICY outbox_scope ON tarantula.outbox
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY inbox_scope ON tarantula.inbox
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
-- The routines below run as the table owner, which FORCE RLS binds like everybody else: this is the
-- policy that admits them (the pattern of `credential_key_check`). The runtime is not the owner.
CREATE POLICY outbox_owner_role ON tarantula.outbox
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.outbox'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.outbox'::regclass));
CREATE POLICY inbox_owner_role ON tarantula.inbox
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.inbox'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.inbox'::regclass));

REVOKE ALL ON tarantula.outbox, tarantula.inbox FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.outbox TO tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.inbox TO tarantula_runtime;

-- The two system events without a human actor: a poison message (messaging) and a job that became
-- uncertain (the holder's report or an expired lease). The first policy of the table demands
-- `actor_user_id = current_user_id()`, which a NULL actor never satisfies; this one admits only the
-- NULL actor, in the organization of the context, for exactly these actions and the outcome each
-- one is recorded with. Anything a person does (accept, cancel, resolve) must carry its actor.
CREATE POLICY audit_events_insert_system ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND (
            (action = 'messaging.message_failed' AND outcome = 'failed')
            OR (action = 'job.uncertain' AND outcome = 'completed')
        )
    );

-- Takes up to `batch_size` pending events that are due, oldest first, and leases them: the claim
-- pushes `next_attempt_at` forward by `lease_seconds`, so a second publisher skips them and a
-- publisher that dies makes them due again after the lease. It counts the attempt.
CREATE FUNCTION tarantula.outbox_claim(batch_size integer, lease_seconds integer)
RETURNS TABLE(claimed_id bigint, claimed_organization_id text, claimed_event_type text,
              claimed_dedupe_key text, claimed_payload text, claimed_attempts integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 500
        OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 1 AND 3600 THEN
        RAISE EXCEPTION 'invalid outbox claim' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    WITH due AS (
        SELECT candidate.id FROM tarantula.outbox candidate
        WHERE candidate.state = 'pending' AND candidate.next_attempt_at <= clock_timestamp()
        ORDER BY candidate.next_attempt_at, candidate.id
        LIMIT batch_size
        FOR UPDATE SKIP LOCKED
    )
    UPDATE tarantula.outbox queued
    SET attempts = queued.attempts + 1,
        next_attempt_at = clock_timestamp() + make_interval(secs => lease_seconds)
    FROM due
    WHERE queued.id = due.id
    RETURNING queued.id, queued.organization_id, queued.event_type, queued.dedupe_key,
        queued.payload::text, queued.attempts;
END
$$;

-- Both marks name the attempt number the caller received from the claim: a publisher whose lease
-- was taken over (the row was claimed again, so `attempts` moved) changes nothing and gets false.
-- Limit: any caller of these routines can still mark a row it never claimed, as long as it names
-- the right attempt; a separate `tarantula_publisher` role is a future decision (CONTRATO-OND-03).
CREATE FUNCTION tarantula.outbox_mark_published(event_id bigint, claimed_attempts integer) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE changed integer;
BEGIN
    UPDATE tarantula.outbox SET state = 'published', published_at = clock_timestamp(), last_error = NULL
    WHERE id = event_id AND state = 'pending' AND attempts = claimed_attempts;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END
$$;

CREATE FUNCTION tarantula.outbox_mark_retry(event_id bigint, claimed_attempts integer, reason_code text, delay_seconds integer) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE changed integer;
BEGIN
    IF delay_seconds IS NULL OR delay_seconds NOT BETWEEN 0 AND 86400 THEN
        RAISE EXCEPTION 'invalid outbox retry delay' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.outbox
    SET next_attempt_at = clock_timestamp() + make_interval(secs => delay_seconds), last_error = reason_code
    WHERE id = event_id AND state = 'pending' AND attempts = claimed_attempts;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END
$$;

-- Drops published events older than the given age. Pending events are never touched.
CREATE FUNCTION tarantula.outbox_purge_published(older_than_seconds integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE removed integer;
BEGIN
    IF older_than_seconds IS NULL OR older_than_seconds < 3600 THEN
        RAISE EXCEPTION 'the outbox keeps published events for at least one hour' USING ERRCODE = '22023';
    END IF;
    DELETE FROM tarantula.outbox
    WHERE state = 'published' AND published_at < clock_timestamp() - make_interval(secs => older_than_seconds);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;

-- The inbox must outlive the broker's redelivery horizon (the stream keeps messages for 30 days),
-- or a very late duplicate would apply twice: the routine itself refuses anything under 35 days.
CREATE FUNCTION tarantula.inbox_purge(older_than_seconds integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE removed integer;
BEGIN
    IF older_than_seconds IS NULL OR older_than_seconds < 3024000 THEN
        RAISE EXCEPTION 'the inbox keeps handled messages for at least 35 days' USING ERRCODE = '22023';
    END IF;
    DELETE FROM tarantula.inbox WHERE created_at < clock_timestamp() - make_interval(secs => older_than_seconds);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;

REVOKE ALL ON FUNCTION tarantula.outbox_claim(integer, integer),
    tarantula.outbox_mark_published(bigint, integer),
    tarantula.outbox_mark_retry(bigint, integer, text, integer),
    tarantula.outbox_purge_published(integer),
    tarantula.inbox_purge(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.outbox_claim(integer, integer),
    tarantula.outbox_mark_published(bigint, integer),
    tarantula.outbox_mark_retry(bigint, integer, text, integer),
    tarantula.outbox_purge_published(integer),
    tarantula.inbox_purge(integer) TO tarantula_runtime;
