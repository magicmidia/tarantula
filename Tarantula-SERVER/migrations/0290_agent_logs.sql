-- 04-T11 (DEC-025/030/082/105/129 P-46, CONTRATO-OND-04): the structured log of the AGENT, received in
-- batches.
--
--   * `agent_log_entries` is what the AGENT reported, ALREADY sanitized twice (the AGENT, then the SERVER
--     in Rust: closed vocabulary, `tarantula_contracts::agent_log`). It holds no secret, no equipment
--     output and no free text: `code` is a stable code, `fields` a handful of short scalars. A row is
--     immutable (UPDATE is refused for the owner too) and leaves only through the routines below
--     (retention and the ceiling), never by a loose DELETE: the trigger asks for the maintenance flag
--     those routines raise for the length of their own transaction.
--   * `agent_log_batches` is the memory of the batches already received: the key (organization, AGENT,
--     batch id) is what makes a replay a no-op. It also carries the central instant of the receipt.
--   * `agent_log_state` holds, per (organization, AGENT), the counters the screen shows (`stored`,
--     `dropped` as the AGENT reported them, `rejected_batches`, `evicted`) and the window of the rate
--     limit (at most one batch per 10 s and 600 entries per minute).
--   * The runtime role only READS (and only entries/state). Reading is for the administrators and
--     operators of an ACTIVE organization, or the global administrator: a reader never reads a log (the
--     API says it; the policy repeats it). Writing is `agent_log_ingest`, a SECURITY DEFINER routine
--     with a fixed search_path that needs the organization context of the AGENT's frame (PTA20) and the
--     CURRENT session of an AGENT whose binding to that organization is active (PTA01): an entry of
--     another AGENT or organization cannot be written through it.
--   * Time is the central one: `received_at` is `clock_timestamp()` of the SERVER; the instant the AGENT
--     says (`observed_at`) is evidence and is never what retention or the order uses (DEC-036).
--   * Retention (P-46): 30 days by `received_at`, purged item by item by the retention scheduler. The
--     ceiling per (organization, AGENT) is 200 000 rows (provisional, not a measured capacity, DEC-015):
--     the oldest falls and `evicted` counts it, so the loss is visible. A SUSPENDED organization writes
--     and purges nothing (DEC-067: no new data, no destructive work); what exists stays readable only to
--     the global administrator until it is active again.
--
-- Error codes of the routines: PTA20 context, PTA01 session or binding not current, 22023 malformed
-- arguments. A suspended organization or a refused rate answer a TEXT (`suspended`, `rate_limited`) so
-- that the counter of the refusal is committed.

CREATE TABLE tarantula.agent_log_batches (
    organization_id text NOT NULL,
    agent_instance_id bytea NOT NULL,
    batch_id bytea NOT NULL CHECK (octet_length(batch_id) = 16),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    entry_count integer NOT NULL CHECK (entry_count BETWEEN 0 AND 200),
    PRIMARY KEY (organization_id, agent_instance_id, batch_id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id)
);
CREATE INDEX agent_log_batches_by_age ON tarantula.agent_log_batches (received_at);

CREATE TABLE tarantula.agent_log_entries (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL,
    agent_instance_id bytea NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Evidence only (the AGENT's own clock); null when it is not plausible.
    observed_at timestamptz,
    level text NOT NULL CHECK (level IN ('error', 'warn', 'info')),
    component text NOT NULL
        CHECK (component IN ('session', 'collector', 'scheduler', 'vault', 'storage', 'time', 'package', 'change')),
    code text NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{0,47}$'),
    fields jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(fields) = 'object' AND octet_length(fields::text) <= 512),
    batch_id bytea NOT NULL,
    FOREIGN KEY (organization_id, agent_instance_id, batch_id)
        REFERENCES tarantula.agent_log_batches (organization_id, agent_instance_id, batch_id)
);
-- The listing, the polling (`id > after`) and the purge (oldest first) all walk this order.
CREATE INDEX agent_log_entries_by_agent ON tarantula.agent_log_entries (organization_id, agent_instance_id, id);
CREATE INDEX agent_log_entries_by_batch ON tarantula.agent_log_entries (organization_id, agent_instance_id, batch_id);

CREATE TABLE tarantula.agent_log_state (
    organization_id text NOT NULL,
    agent_instance_id bytea NOT NULL,
    stored bigint NOT NULL DEFAULT 0 CHECK (stored >= 0),
    dropped bigint NOT NULL DEFAULT 0 CHECK (dropped >= 0),
    rejected_batches bigint NOT NULL DEFAULT 0 CHECK (rejected_batches >= 0),
    evicted bigint NOT NULL DEFAULT 0 CHECK (evicted >= 0),
    last_batch_at timestamptz,
    window_started_at timestamptz,
    window_entries integer NOT NULL DEFAULT 0 CHECK (window_entries >= 0),
    PRIMARY KEY (organization_id, agent_instance_id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id)
);

-- ---------------------------------------------------------------------------------------------
-- Triggers: the invariants hold for the owner too
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.agent_log_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'a received log entry is never rewritten' USING ERRCODE = '42501';
    END IF;
    IF current_setting('tarantula.agent_log_maintenance', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'a log entry leaves only by retention or by the ceiling' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER agent_log_entries_frozen BEFORE UPDATE OR DELETE ON tarantula.agent_log_entries
    FOR EACH ROW EXECUTE FUNCTION tarantula.agent_log_frozen();
CREATE TRIGGER agent_log_batches_frozen BEFORE UPDATE OR DELETE ON tarantula.agent_log_batches
    FOR EACH ROW EXECUTE FUNCTION tarantula.agent_log_frozen();
REVOKE ALL ON FUNCTION tarantula.agent_log_frozen() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Row security (FORCE everywhere)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.agent_log_readable(target_organization_id text) RETURNS boolean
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
                    AND membership.role IN ('organization_administrator', 'operator')))
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_readable(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_log_readable(text) TO tarantula_runtime;

ALTER TABLE tarantula.agent_log_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_log_entries FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_log_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_log_batches FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_log_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_log_state FORCE ROW LEVEL SECURITY;

CREATE POLICY agent_log_entries_read ON tarantula.agent_log_entries FOR SELECT
    USING (tarantula.agent_log_readable(organization_id));
CREATE POLICY agent_log_state_read ON tarantula.agent_log_state FOR SELECT
    USING (tarantula.agent_log_readable(organization_id));

CREATE POLICY agent_log_entries_owner_role ON tarantula.agent_log_entries
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_log_entries'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_log_entries'::regclass));
CREATE POLICY agent_log_batches_owner_role ON tarantula.agent_log_batches
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_log_batches'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_log_batches'::regclass));
CREATE POLICY agent_log_state_owner_role ON tarantula.agent_log_state
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_log_state'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_log_state'::regclass));

REVOKE ALL ON tarantula.agent_log_entries, tarantula.agent_log_batches, tarantula.agent_log_state
    FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.agent_log_entries, tarantula.agent_log_state TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Routines
-- ---------------------------------------------------------------------------------------------

-- The gate of the two routines the AGENT's session calls: the context is the organization of the
-- frame, and the session and the binding of the AGENT are current.
CREATE FUNCTION tarantula.agent_log_gate(p_agent bytea, p_epoch bigint, p_organization_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL THEN
        RAISE EXCEPTION 'invalid log request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_gate(bytea, bigint, text) FROM PUBLIC;

-- Whether the organization is active. The AGENT's session has no user, and the policy of `organizations`
-- admits only members or the global administrator: the check raises the global flag for the length of
-- the lookup and puts it back (the routines that call it already passed the gate).
CREATE FUNCTION tarantula.agent_log_organization_active(p_organization_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := COALESCE(current_setting('tarantula.global_administrator', true), 'false');
    active boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT o.status = 'active' INTO active FROM tarantula.organizations o WHERE o.id = p_organization_id;
    PERFORM set_config('tarantula.global_administrator', prior_global, true);
    RETURN COALESCE(active, false);
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_organization_active(text) FROM PUBLIC;

-- One batch of one organization of one AGENT. Answers `ok`, `duplicate` (the batch id was already
-- received: nothing is written), `suspended` (a suspended organization writes nothing) or
-- `rate_limited` (counted). The caller validated the shape of the entries in Rust; the table repeats
-- the vocabulary of the columns, so a row that is not of the schema aborts the transaction.
CREATE FUNCTION tarantula.agent_log_ingest(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_batch_id bytea, p_dropped bigint, p_entries jsonb
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moment timestamptz := clock_timestamp();
    current_state tarantula.agent_log_state%ROWTYPE;
    arrived integer;
    excess bigint;
    removed bigint := 0;
BEGIN
    PERFORM tarantula.agent_log_gate(p_agent, p_epoch, p_organization_id);
    IF p_batch_id IS NULL OR octet_length(p_batch_id) <> 16 OR p_dropped IS NULL OR p_dropped < 0
        OR p_dropped > 1000000000000 OR p_entries IS NULL OR jsonb_typeof(p_entries) <> 'array'
        OR jsonb_array_length(p_entries) > 200 THEN
        RAISE EXCEPTION 'invalid log batch' USING ERRCODE = '22023';
    END IF;
    arrived := jsonb_array_length(p_entries);
    IF NOT tarantula.agent_log_organization_active(p_organization_id) THEN
        RETURN 'suspended';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:agent-log:' || p_organization_id || ':' || encode(p_agent, 'hex'), 0));
    IF EXISTS (SELECT 1 FROM tarantula.agent_log_batches b
        WHERE b.organization_id = p_organization_id AND b.agent_instance_id = p_agent AND b.batch_id = p_batch_id) THEN
        RETURN 'duplicate';
    END IF;
    INSERT INTO tarantula.agent_log_state (organization_id, agent_instance_id)
    VALUES (p_organization_id, p_agent) ON CONFLICT DO NOTHING;
    SELECT * INTO current_state FROM tarantula.agent_log_state s
    WHERE s.organization_id = p_organization_id AND s.agent_instance_id = p_agent FOR UPDATE;

    IF current_state.last_batch_at IS NOT NULL AND moment - current_state.last_batch_at < interval '10 seconds' THEN
        UPDATE tarantula.agent_log_state s SET rejected_batches = s.rejected_batches + 1
        WHERE s.organization_id = p_organization_id AND s.agent_instance_id = p_agent;
        RETURN 'rate_limited';
    END IF;
    IF current_state.window_started_at IS NULL OR moment - current_state.window_started_at >= interval '60 seconds' THEN
        current_state.window_started_at := moment;
        current_state.window_entries := 0;
    END IF;
    IF current_state.window_entries + arrived > 600 THEN
        UPDATE tarantula.agent_log_state s SET rejected_batches = s.rejected_batches + 1
        WHERE s.organization_id = p_organization_id AND s.agent_instance_id = p_agent;
        RETURN 'rate_limited';
    END IF;

    INSERT INTO tarantula.agent_log_batches (organization_id, agent_instance_id, batch_id, received_at, entry_count)
    VALUES (p_organization_id, p_agent, p_batch_id, moment, arrived);
    INSERT INTO tarantula.agent_log_entries
        (organization_id, agent_instance_id, received_at, observed_at, level, component, code, fields, batch_id)
    SELECT p_organization_id, p_agent, moment,
        CASE WHEN e.ts_unix BETWEEN 1577836800 AND 4102444800 THEN to_timestamp(e.ts_unix) END,
        e.level, e.component, e.code, COALESCE(e.fields, '{}'::jsonb), p_batch_id
    FROM jsonb_to_recordset(p_entries) AS e (ts_unix bigint, level text, component text, code text, fields jsonb);

    -- The ceiling per (organization, AGENT): the oldest fall, counted.
    excess := current_state.stored + arrived - 200000;
    IF excess > 0 THEN
        PERFORM set_config('tarantula.agent_log_maintenance', 'on', true);
        WITH doomed AS (
            SELECT e.id FROM tarantula.agent_log_entries e
            WHERE e.organization_id = p_organization_id AND e.agent_instance_id = p_agent
            ORDER BY e.id LIMIT excess FOR UPDATE)
        DELETE FROM tarantula.agent_log_entries e USING doomed WHERE e.id = doomed.id;
        GET DIAGNOSTICS removed = ROW_COUNT;
        PERFORM set_config('tarantula.agent_log_maintenance', 'off', true);
    END IF;
    UPDATE tarantula.agent_log_state s SET
        stored = s.stored + arrived - removed,
        dropped = s.dropped + p_dropped,
        evicted = s.evicted + removed,
        last_batch_at = moment,
        window_started_at = current_state.window_started_at,
        window_entries = current_state.window_entries + arrived
    WHERE s.organization_id = p_organization_id AND s.agent_instance_id = p_agent;
    RETURN 'ok';
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_ingest(bytea, bigint, text, bytea, bigint, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_log_ingest(bytea, bigint, text, bytea, bigint, jsonb) TO tarantula_runtime;

-- A batch the SERVER refused (malformed, too large, an entry of another organization): counted, nothing
-- else is kept. A suspended organization counts nothing.
CREATE FUNCTION tarantula.agent_log_reject(p_agent bytea, p_epoch bigint, p_organization_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM tarantula.agent_log_gate(p_agent, p_epoch, p_organization_id);
    IF NOT tarantula.agent_log_organization_active(p_organization_id) THEN
        RETURN;
    END IF;
    INSERT INTO tarantula.agent_log_state (organization_id, agent_instance_id, rejected_batches)
    VALUES (p_organization_id, p_agent, 1)
    ON CONFLICT (organization_id, agent_instance_id)
    DO UPDATE SET rejected_batches = tarantula.agent_log_state.rejected_batches + 1;
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_reject(bytea, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_log_reject(bytea, bigint, text) TO tarantula_runtime;

-- Retention (P-46): who has something older than 30 days (by the central instant), in an ACTIVE
-- organization, at most 1000 pairs per call; the scheduler purges each pair apart, so a failure of
-- one never stops the others.
CREATE FUNCTION tarantula.agent_log_purge_targets() RETURNS TABLE (r_organization_id text, r_agent_instance_id bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    cutoff timestamptz := clock_timestamp() - interval '30 days';
    prior_global text := COALESCE(current_setting('tarantula.global_administrator', true), 'false');
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT DISTINCT due.organization_id, due.agent_instance_id
    FROM (
        SELECT e.organization_id, e.agent_instance_id FROM tarantula.agent_log_entries e WHERE e.received_at < cutoff
        UNION
        SELECT b.organization_id, b.agent_instance_id FROM tarantula.agent_log_batches b WHERE b.received_at < cutoff
    ) due
    WHERE EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = due.organization_id AND o.status = 'active')
    LIMIT 1000;
    PERFORM set_config('tarantula.global_administrator', prior_global, true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_purge_targets() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_log_purge_targets() TO tarantula_runtime;

-- Purges up to `p_limit` expired entries of one (organization, AGENT), oldest first, and the expired
-- batches that no entry names any more. Returns how many entries it removed (so the caller repeats while
-- it is the limit). The age is the CENTRAL one (`received_at` against `clock_timestamp()`), never the
-- AGENT's clock.
CREATE FUNCTION tarantula.agent_log_purge_one(p_organization_id text, p_agent bytea, p_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    cutoff timestamptz := clock_timestamp() - interval '30 days';
    removed integer := 0;
    prior_global text := COALESCE(current_setting('tarantula.global_administrator', true), 'false');
BEGIN
    IF p_organization_id IS NULL OR p_agent IS NULL OR octet_length(p_agent) <> 16
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid purge request' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF NOT EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = p_organization_id AND o.status = 'active') THEN
        PERFORM set_config('tarantula.global_administrator', prior_global, true);
        RETURN 0;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:agent-log:' || p_organization_id || ':' || encode(p_agent, 'hex'), 0));
    PERFORM set_config('tarantula.agent_log_maintenance', 'on', true);
    WITH doomed AS (
        SELECT e.id FROM tarantula.agent_log_entries e
        WHERE e.organization_id = p_organization_id AND e.agent_instance_id = p_agent AND e.received_at < cutoff
        ORDER BY e.id LIMIT p_limit FOR UPDATE SKIP LOCKED)
    DELETE FROM tarantula.agent_log_entries e USING doomed WHERE e.id = doomed.id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    DELETE FROM tarantula.agent_log_batches b
    WHERE b.ctid IN (
        SELECT old.ctid FROM tarantula.agent_log_batches old
        WHERE old.organization_id = p_organization_id AND old.agent_instance_id = p_agent
            AND old.received_at < cutoff
            AND NOT EXISTS (SELECT 1 FROM tarantula.agent_log_entries e
                WHERE e.organization_id = old.organization_id AND e.agent_instance_id = old.agent_instance_id
                    AND e.batch_id = old.batch_id)
        LIMIT p_limit);
    PERFORM set_config('tarantula.agent_log_maintenance', 'off', true);
    UPDATE tarantula.agent_log_state s SET stored = GREATEST(s.stored - removed, 0)
    WHERE s.organization_id = p_organization_id AND s.agent_instance_id = p_agent;
    PERFORM set_config('tarantula.global_administrator', prior_global, true);
    RETURN removed;
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_purge_one(text, bytea, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_log_purge_one(text, bytea, integer) TO tarantula_runtime;
