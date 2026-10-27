-- 03-T14 (DEC-006/014/026/036/041, P-40): generalized schedules.
--
--   * A schedule is a DEFINITION by revision. `schedules` is the identity (organization, kind, who
--     created it); `schedule_revisions` is the history, one immutable row per revision, and the
--     current definition is the row with the highest revision. Pause, resume, every edit and the
--     removal are NEW revisions, so the AGENT's floor ("never go back") and the If-Match of the API
--     have the same number. A REMOVED revision is a tombstone: final, kept, and the schedule id is
--     never reused. The database refuses a revision that is not exactly the next one (regressive or
--     gap), and refuses any revision after a removal.
--   * Kinds `config` (collect the configuration; a `config.collect` flow of a published model) and
--     `facts` (collect facts; a `facts.collect` flow). The `status` kind keeps its storage
--     (`agent_status_schedules`, 0021, with its revision and the seal of the signed package): it is
--     read through `schedule_catalog` together with the others, and written through its own
--     endpoints (documented in CONTRATO-OND-03, "Agendas generalizadas").
--   * The AUTHORIZATION of a schedule is the act of an administrator of the organization (P-40): it is
--     recorded in the revision (`authorized_by`, `authorized_at`, `authorized_until`) with an explicit
--     validity no longer than the organization's maximum (`schedule_policy`), and it is renewed by a new
--     revision. A scheduled execution never inherits a grant of an operator and no write operation is
--     schedulable: the kinds are the two collection kinds.
--   * `schedule_executions` is the history: one row per occurrence adopted from an AGENT (the job
--     id IS the deterministic occurrence id) or per manual run.
--   * `claim_scheduled_occurrence` turns an occurrence the AGENT executed OFFLINE, from its signed
--     package, into a collection job already `running` under a fencing token, so the artifacts, the
--     report and the ingestion of 03-T13/03-T12 apply to it unchanged. `ingest_facts_collection`
--     stores the facts of a `facts.collect` job. `collection_schedule_snapshot` is what the operation
--     package carries (definitions of the assets THIS AGENT serves, the models, the zone rules).
--   * Time zones: `schedule_zone_rules` extracts the offsets of an IANA zone over a window from the
--     time zone database of PostgreSQL, so that the AGENT, which has no such database, evaluates
--     the very same slots (`tarantula_contracts::schedule`).

-- ---------------------------------------------------------------------------------------------
-- Policy: the longest authorization an administrator may give a schedule
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.schedule_policy (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations (id),
    max_authorization_seconds bigint NOT NULL CHECK (max_authorization_seconds BETWEEN 3600 AND 31536000),
    -- A stored row starts at revision 2: no row means the default at revision 1.
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION tarantula.schedule_policy_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'the policy revision only advances by one' USING ERRCODE = '42501';
    END IF;
    NEW.updated_by := tarantula.current_user_id();
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER schedule_policy_guard BEFORE INSERT OR UPDATE ON tarantula.schedule_policy
    FOR EACH ROW EXECUTE FUNCTION tarantula.schedule_policy_guard();

ALTER TABLE tarantula.schedule_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedule_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY schedule_policy_read ON tarantula.schedule_policy FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = schedule_policy.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
CREATE POLICY schedule_policy_insert ON tarantula.schedule_policy FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY schedule_policy_update ON tarantula.schedule_policy FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.schedule_policy FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.schedule_policy TO tarantula_runtime;
GRANT UPDATE (max_authorization_seconds, revision) ON tarantula.schedule_policy TO tarantula_runtime;

-- The default when the organization has no row: 90 days (provisional; DEC-035 left the numbers open).
CREATE FUNCTION tarantula.schedule_default_max_authorization_seconds() RETURNS bigint
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$ SELECT 7776000::bigint $$;
REVOKE ALL ON FUNCTION tarantula.schedule_default_max_authorization_seconds() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_default_max_authorization_seconds() TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Definitions
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.schedules (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    kind text NOT NULL CHECK (kind IN ('config', 'facts')),
    created_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id)
);
CREATE INDEX schedules_by_organization ON tarantula.schedules (organization_id, id);

CREATE TABLE tarantula.schedule_revisions (
    organization_id text NOT NULL,
    schedule_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    state text NOT NULL CHECK (state IN ('active', 'paused', 'removed')),
    model_sha256 bytea NOT NULL CHECK (octet_length(model_sha256) = 32),
    flow text NOT NULL CHECK (char_length(flow) BETWEEN 1 AND 64),
    -- The target: ONE asset, or a filter (any of site, tag, model; all that are set must match).
    asset_id text CHECK (asset_id IS NULL OR char_length(asset_id) BETWEEN 1 AND 64),
    filter_site_id text CHECK (filter_site_id IS NULL OR char_length(filter_site_id) BETWEEN 1 AND 64),
    filter_tag text CHECK (filter_tag IS NULL OR (char_length(filter_tag) BETWEEN 1 AND 64 AND filter_tag !~ '[[:cntrl:]]')),
    filter_model text CHECK (filter_model IS NULL OR (char_length(filter_model) BETWEEN 1 AND 120 AND filter_model !~ '[[:cntrl:]]')),
    cadence text NOT NULL CHECK (cadence IN ('cron', 'interval')),
    cron_expression text CHECK (cron_expression IS NULL OR (char_length(cron_expression) BETWEEN 9 AND 128 AND cron_expression !~ '[[:cntrl:]]')),
    time_zone text CHECK (time_zone IS NULL OR (char_length(time_zone) BETWEEN 1 AND 64 AND time_zone ~ '^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$')),
    interval_seconds integer CHECK (interval_seconds IS NULL OR interval_seconds BETWEEN 60 AND 31622400),
    -- The phase of an interval: slots are anchor + k * interval (UTC). Kept across revisions.
    anchor_at timestamptz,
    -- The window the schedule lives in: no slot before `starts_at`, none at or after `ends_at`.
    starts_at timestamptz NOT NULL,
    ends_at timestamptz,
    authorized_by text NOT NULL REFERENCES tarantula.users (id),
    authorized_at timestamptz NOT NULL,
    -- First second WITHOUT the permission.
    authorized_until timestamptz NOT NULL,
    changed_by text NOT NULL REFERENCES tarantula.users (id),
    -- The instant this revision exists from (a slot at or before it belongs to an earlier revision).
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (schedule_id, revision),
    FOREIGN KEY (organization_id, schedule_id) REFERENCES tarantula.schedules (organization_id, id),
    CONSTRAINT schedule_revisions_target CHECK (
        (asset_id IS NOT NULL) <> (filter_site_id IS NOT NULL OR filter_tag IS NOT NULL OR filter_model IS NOT NULL)),
    CONSTRAINT schedule_revisions_cadence CHECK (
        (cadence = 'cron' AND cron_expression IS NOT NULL AND time_zone IS NOT NULL
            AND interval_seconds IS NULL AND anchor_at IS NULL)
        OR (cadence = 'interval' AND cron_expression IS NULL AND time_zone IS NULL
            AND interval_seconds IS NOT NULL AND anchor_at IS NOT NULL)),
    CONSTRAINT schedule_revisions_window CHECK (ends_at IS NULL OR ends_at > starts_at),
    CONSTRAINT schedule_revisions_authorization CHECK (authorized_until > authorized_at)
);
CREATE INDEX schedule_revisions_latest ON tarantula.schedule_revisions (organization_id, schedule_id, revision DESC);

-- The model must be published (a flow of the right capability is checked by the API, which can open
-- the model; the database checks that the hash exists).
CREATE FUNCTION tarantula.schedule_revisions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    schedule_org text;
    previous tarantula.schedule_revisions%ROWTYPE;
    maximum bigint;
    had_previous boolean;
    instant timestamptz := clock_timestamp();
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'a schedule revision is history and is never rewritten' USING ERRCODE = '42501';
    END IF;
    -- Serializes the revisions of one schedule (an advisory lock: the runtime has no UPDATE on `schedules`).
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:schedule:' || NEW.schedule_id, 0));
    SELECT organization_id INTO schedule_org FROM tarantula.schedules WHERE id = NEW.schedule_id;
    IF schedule_org IS DISTINCT FROM NEW.organization_id THEN
        RAISE EXCEPTION 'the schedule is not of this organization' USING ERRCODE = '23503';
    END IF;
    SELECT * INTO previous FROM tarantula.schedule_revisions
    WHERE schedule_id = NEW.schedule_id ORDER BY revision DESC LIMIT 1;
    had_previous := FOUND;
    IF NOT had_previous THEN
        IF NEW.revision <> 1 THEN
            RAISE EXCEPTION 'the first revision is 1' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF NEW.revision <> previous.revision + 1 THEN
            RAISE EXCEPTION 'a revision is exactly the next one (no regression, no gap)' USING ERRCODE = '42501';
        END IF;
        IF previous.state = 'removed' THEN
            RAISE EXCEPTION 'a removed schedule is final' USING ERRCODE = '42501';
        END IF;
        -- A schedule never changes target kind or interval phase by accident: the phase is kept
        -- unless the cadence itself changes.
        IF NEW.cadence = 'interval' AND previous.cadence = 'interval'
            AND NEW.interval_seconds = previous.interval_seconds AND NEW.anchor_at <> previous.anchor_at THEN
            RAISE EXCEPTION 'the phase of an interval is kept while the interval is' USING ERRCODE = '42501';
        END IF;
    END IF;
    IF NEW.changed_by IS DISTINCT FROM tarantula.current_user_id() THEN
        RAISE EXCEPTION 'a revision names the person who made it' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.device_models model WHERE model.model_sha256 = NEW.model_sha256) THEN
        RAISE EXCEPTION 'the model is not published' USING ERRCODE = '23503';
    END IF;
    -- The authorization: carried over unchanged, or given NOW by the person who makes this revision
    -- (an administrator: the policy of the table), for no longer than the organization's maximum.
    IF had_previous AND NEW.authorized_by = previous.authorized_by AND NEW.authorized_at = previous.authorized_at
        AND NEW.authorized_until = previous.authorized_until THEN
        NULL;
    ELSE
        IF NEW.authorized_by IS DISTINCT FROM tarantula.current_user_id() THEN
            RAISE EXCEPTION 'a schedule is authorized by the person who authorizes it now' USING ERRCODE = '42501';
        END IF;
        NEW.authorized_at := instant;
        SELECT COALESCE((SELECT policy.max_authorization_seconds FROM tarantula.schedule_policy policy
                         WHERE policy.organization_id = NEW.organization_id),
                        tarantula.schedule_default_max_authorization_seconds()) INTO maximum;
        IF NEW.authorized_until <= instant
            OR NEW.authorized_until > instant + make_interval(secs => maximum::double precision) THEN
            RAISE EXCEPTION 'the authorization is for a future instant within the organization maximum'
                USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.created_at := instant;
    RETURN NEW;
END
$$;
CREATE TRIGGER schedule_revisions_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.schedule_revisions
    FOR EACH ROW EXECUTE FUNCTION tarantula.schedule_revisions_guard();

ALTER TABLE tarantula.schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedules FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedule_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedule_revisions FORCE ROW LEVEL SECURITY;

CREATE POLICY schedules_read ON tarantula.schedules FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = schedules.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
CREATE POLICY schedules_insert ON tarantula.schedules FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id) AND created_by = tarantula.current_user_id());
CREATE POLICY schedule_revisions_read ON tarantula.schedule_revisions FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = schedule_revisions.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
CREATE POLICY schedule_revisions_insert ON tarantula.schedule_revisions FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));

REVOKE ALL ON tarantula.schedules, tarantula.schedule_revisions FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.schedules, tarantula.schedule_revisions TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- History of executions
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.schedule_executions (
    seq bigint GENERATED ALWAYS AS IDENTITY,
    organization_id text NOT NULL,
    schedule_id text NOT NULL,
    revision bigint NOT NULL,
    asset_id text NOT NULL,
    -- The job that carries the execution (for a scheduled one, the deterministic occurrence id).
    job_id text NOT NULL CHECK (char_length(job_id) BETWEEN 1 AND 64),
    source text NOT NULL CHECK (source IN ('scheduled', 'manual')),
    scheduled_at timestamptz,
    -- Slots of the same schedule and asset that were missed and coalesced into this execution.
    absorbed bigint NOT NULL DEFAULT 0 CHECK (absorbed >= 0),
    requested_by text REFERENCES tarantula.users (id),
    agent_instance_id bytea CHECK (agent_instance_id IS NULL OR octet_length(agent_instance_id) = 16),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, job_id),
    UNIQUE (seq),
    FOREIGN KEY (schedule_id, revision) REFERENCES tarantula.schedule_revisions (schedule_id, revision),
    CONSTRAINT schedule_executions_shape CHECK (
        (source = 'scheduled') = (scheduled_at IS NOT NULL)
        AND (source = 'manual') = (requested_by IS NOT NULL))
);
-- No foreign key to the asset on purpose: the purge of an asset (0151/0171) must not be blocked by
-- history that only names it.
CREATE INDEX schedule_executions_by_schedule ON tarantula.schedule_executions (organization_id, schedule_id, seq DESC);

CREATE FUNCTION tarantula.schedule_executions_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the history of executions is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER schedule_executions_frozen BEFORE UPDATE OR DELETE ON tarantula.schedule_executions
    FOR EACH ROW EXECUTE FUNCTION tarantula.schedule_executions_frozen();

ALTER TABLE tarantula.schedule_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedule_executions FORCE ROW LEVEL SECURITY;
CREATE POLICY schedule_executions_read ON tarantula.schedule_executions FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = schedule_executions.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
-- A manual run is written by an administrator in the request; a scheduled one only by the routine
-- that adopts the occurrence (the owner).
CREATE POLICY schedule_executions_insert_manual ON tarantula.schedule_executions FOR INSERT
    WITH CHECK (source = 'manual' AND requested_by = tarantula.current_user_id()
        AND tarantula.is_organization_administrator(organization_id));
CREATE POLICY schedule_executions_owner_role ON tarantula.schedule_executions FOR INSERT
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.schedule_executions'::regclass));
REVOKE ALL ON tarantula.schedule_executions FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.schedule_executions TO tarantula_runtime;
GRANT INSERT (organization_id, schedule_id, revision, asset_id, job_id, source, requested_by)
    ON tarantula.schedule_executions TO tarantula_runtime;

-- System audit written by the routines below (they run as the owner; the runtime cannot forge it).
CREATE POLICY audit_events_schedule_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        action IN ('schedule.occurrence_claimed', 'schedule.occurrence_refused')
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass));

-- ---------------------------------------------------------------------------------------------
-- The catalog: every kind in one listing (status schedules are read through it, never written)
-- ---------------------------------------------------------------------------------------------

CREATE VIEW tarantula.schedule_catalog WITH (security_invoker = true) AS
SELECT r.organization_id, r.schedule_id, s.kind::text AS kind, r.revision, r.name, r.state::text AS state,
       r.model_sha256, r.flow::text AS flow,
       r.asset_id, r.filter_site_id, r.filter_tag, r.filter_model,
       r.cadence::text AS cadence, r.cron_expression, r.time_zone, r.interval_seconds, r.anchor_at,
       r.starts_at, r.ends_at, r.authorized_by, r.authorized_at, r.authorized_until,
       s.created_by, s.created_at, r.created_at AS updated_at, false AS legacy
FROM tarantula.schedules s
JOIN tarantula.schedule_revisions r ON r.schedule_id = s.id
    AND r.revision = (SELECT max(newest.revision) FROM tarantula.schedule_revisions newest WHERE newest.schedule_id = s.id)
UNION ALL
SELECT st.organization_id, st.schedule_id, 'status'::text, st.revision, ('Status ' || st.asset_id)::text,
       CASE WHEN st.status = 'active' THEN 'active' ELSE 'paused' END::text,
       NULL::bytea, NULL::text,
       st.asset_id, NULL::text, NULL::text, NULL::text,
       'interval'::text, NULL::text, NULL::text, LEAST(st.interval_seconds, 31622400)::integer, st.next_due_at,
       st.created_at, NULL::timestamptz, st.created_by, st.created_at, st.expires_at,
       st.created_by, st.created_at, st.updated_at, true
FROM tarantula.agent_status_schedules st;
REVOKE ALL ON tarantula.schedule_catalog FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.schedule_catalog TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Zones: the offsets of an IANA zone over a window, from the database of PostgreSQL
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.schedule_zone_offset(p_zone text, p_at bigint) RETURNS integer
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT extract(epoch FROM (to_timestamp(p_at) AT TIME ZONE p_zone) - (to_timestamp(p_at) AT TIME ZONE 'UTC'))::integer
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_zone_offset(text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_zone_offset(text, bigint) TO tarantula_runtime;

CREATE FUNCTION tarantula.schedule_zone_known(p_zone text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT p_zone IS NOT NULL AND char_length(p_zone) <= 64
        AND p_zone ~ '^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$'
        AND EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = p_zone)
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_zone_known(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_zone_known(text) TO tarantula_runtime;

-- {"name", "valid_from", "valid_to", "initial_offset", "transitions": [[at, offset], ...]} for the
-- window [p_from, p_to] (epoch seconds). One bisection per transition (the offset changes at most once
-- per day in every zone of the database; a day with two changes would be missed, and none exists).
CREATE FUNCTION tarantula.schedule_zone_rules(p_zone text, p_from bigint, p_to bigint) RETURNS jsonb
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, tarantula AS $$
DECLARE
    cursor_at bigint := p_from;
    probe bigint;
    low bigint;
    high bigint;
    middle bigint;
    previous integer;
    initial integer;
    transitions jsonb := '[]'::jsonb;
    count integer := 0;
BEGIN
    IF NOT tarantula.schedule_zone_known(p_zone) THEN
        RAISE EXCEPTION 'unknown time zone' USING ERRCODE = '22023';
    END IF;
    IF p_from IS NULL OR p_to IS NULL OR p_to <= p_from OR p_to - p_from > 800 * 86400 THEN
        RAISE EXCEPTION 'invalid window' USING ERRCODE = '22023';
    END IF;
    initial := tarantula.schedule_zone_offset(p_zone, p_from);
    previous := initial;
    WHILE cursor_at < p_to LOOP
        probe := LEAST(cursor_at + 86400, p_to);
        IF tarantula.schedule_zone_offset(p_zone, probe) = previous THEN
            cursor_at := probe;
            CONTINUE;
        END IF;
        low := cursor_at;
        high := probe;
        WHILE high - low > 1 LOOP
            middle := (low + high) / 2;
            IF tarantula.schedule_zone_offset(p_zone, middle) = previous THEN
                low := middle;
            ELSE
                high := middle;
            END IF;
        END LOOP;
        previous := tarantula.schedule_zone_offset(p_zone, high);
        transitions := transitions || jsonb_build_array(jsonb_build_array(high, previous));
        count := count + 1;
        IF count > 128 THEN
            RAISE EXCEPTION 'too many transitions' USING ERRCODE = '22023';
        END IF;
        cursor_at := high;
    END LOOP;
    RETURN jsonb_build_object('name', p_zone, 'valid_from', p_from, 'valid_to', p_to,
                              'initial_offset', initial, 'transitions', transitions);
END
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_zone_rules(text, bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_zone_rules(text, bigint, bigint) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The assets of a revision (target resolved now), and who serves them
-- ---------------------------------------------------------------------------------------------

-- The assets the TARGET of a revision names today: not deleted, with a management address, not
-- decommissioned. For an asset target the asset itself; for a filter the assets matching ALL the
-- fields that are set. Ordered by id. The pin of the REST anchor (approved, bound to the current
-- address) comes with it. Runs in the organization of the context, as the owner (an AGENT session has
-- no person, so the inventory policies would hide the rows).
CREATE FUNCTION tarantula.schedule_target_assets(p_organization_id text, p_schedule_id text, p_revision bigint)
RETURNS TABLE (asset_id text, rest_sha256 bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT asset.id,
           CASE WHEN trust.state = 'approved' AND trust.bound_ip = asset.management_ip THEN trust.certificate_sha256 END
    FROM tarantula.schedule_revisions revision
    JOIN tarantula.assets asset ON asset.organization_id = revision.organization_id
    LEFT JOIN tarantula.asset_rest_trust trust
        ON trust.organization_id = asset.organization_id AND trust.asset_id = asset.id
    WHERE revision.organization_id = p_organization_id AND revision.schedule_id = p_schedule_id
        AND revision.revision = p_revision
        AND asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
        AND (revision.asset_id IS NULL OR asset.id = revision.asset_id)
        AND (revision.filter_site_id IS NULL OR asset.site_id = revision.filter_site_id)
        AND (revision.filter_tag IS NULL OR asset.tags ? revision.filter_tag)
        AND (revision.filter_model IS NULL OR lower(asset.model) = lower(revision.filter_model))
    ORDER BY asset.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_target_assets(text, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_target_assets(text, text, bigint) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- What the operation package carries (collection schedules, models, zone rules)
-- ---------------------------------------------------------------------------------------------

-- The entries of the document for one AGENT: the LATEST revision of every schedule of the
-- organization (a removal stays for 60 days as a tombstone) that has at least one asset this AGENT is
-- elected to serve. An asset served by several AGENTs (an ACTIVE status schedule each, as
-- `agent_serves_asset` says) belongs to the one with the lowest id, so two AGENTs do not collect the
-- same slot unless they are partitioned from each other (the SERVER then adopts the first claim).
-- INTERNAL: it reads under the elevation its caller (`collection_schedule_snapshot`) sets.
CREATE FUNCTION tarantula.collection_schedule_entries(p_agent bytea, p_organization_id text)
RETURNS TABLE (
    schedule_id text, revision bigint, kind text, state text, model_sha256 bytea, flow text, cadence text,
    cron_expression text, time_zone text, interval_seconds integer, anchor_unix bigint, starts_unix bigint,
    ends_unix bigint, effective_from_unix bigint, authorized_until_unix bigint, assets jsonb)
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    WITH serving AS (
        SELECT status_schedule.asset_id,
               (array_agg(status_schedule.agent_instance_id ORDER BY status_schedule.agent_instance_id))[1] AS elected
        FROM tarantula.agent_status_schedules status_schedule
        JOIN tarantula.agent_identities identity
            ON identity.agent_instance_id = status_schedule.agent_instance_id AND identity.status = 'active'
        JOIN tarantula.agent_organization_bindings binding
            ON binding.agent_instance_id = status_schedule.agent_instance_id
            AND binding.organization_id = status_schedule.organization_id AND binding.status = 'active'
        WHERE status_schedule.organization_id = p_organization_id AND status_schedule.status = 'active'
            AND status_schedule.expires_at > clock_timestamp()
        GROUP BY status_schedule.asset_id),
    latest AS (
        SELECT schedule.kind AS schedule_kind, revision.*
        FROM tarantula.schedules schedule
        JOIN tarantula.schedule_revisions revision ON revision.schedule_id = schedule.id
            AND revision.revision = (SELECT max(newest.revision) FROM tarantula.schedule_revisions newest WHERE newest.schedule_id = schedule.id)
        WHERE schedule.organization_id = p_organization_id
            AND (revision.state <> 'removed' OR revision.created_at > clock_timestamp() - interval '60 days')),
    eligible AS (
        SELECT latest.schedule_id AS eligible_schedule_id,
               jsonb_agg(jsonb_build_object(
                   'asset_id', asset.id,
                   'rest_tls_sha256', COALESCE(encode(CASE WHEN trust.state = 'approved' AND trust.bound_ip = asset.management_ip
                                                           THEN trust.certificate_sha256 END, 'hex'), ''))
                   ORDER BY asset.id) AS eligible_assets
        FROM latest
        JOIN tarantula.assets asset ON asset.organization_id = latest.organization_id
        JOIN serving ON serving.asset_id = asset.id AND serving.elected = p_agent
        LEFT JOIN tarantula.asset_rest_trust trust
            ON trust.organization_id = asset.organization_id AND trust.asset_id = asset.id
        WHERE asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
            AND (latest.asset_id IS NULL OR asset.id = latest.asset_id)
            AND (latest.filter_site_id IS NULL OR asset.site_id = latest.filter_site_id)
            AND (latest.filter_tag IS NULL OR asset.tags ? latest.filter_tag)
            AND (latest.filter_model IS NULL OR lower(asset.model) = lower(latest.filter_model))
        GROUP BY latest.schedule_id)
    SELECT latest.schedule_id, latest.revision, latest.schedule_kind, latest.state, latest.model_sha256, latest.flow,
           latest.cadence, latest.cron_expression, latest.time_zone, latest.interval_seconds,
           floor(extract(epoch FROM latest.anchor_at))::bigint,
           floor(extract(epoch FROM latest.starts_at))::bigint,
           COALESCE(floor(extract(epoch FROM latest.ends_at))::bigint, 0),
           floor(extract(epoch FROM latest.created_at))::bigint,
           floor(extract(epoch FROM latest.authorized_until))::bigint,
           eligible.eligible_assets
    FROM latest JOIN eligible ON eligible.eligible_schedule_id = latest.schedule_id
$$;
REVOKE ALL ON FUNCTION tarantula.collection_schedule_entries(bytea, text) FROM PUBLIC, tarantula_runtime;

-- Authorizes like `operation_package_snapshot`: NULL for a session that is not the current one of an
-- active identity bound to the organization; an organization that is not active gets an EMPTY
-- document (the AGENT cancels what it had). Zones are given only for the ACTIVE cron entries; one the
-- database no longer knows drops the entries that use it (fail closed, per entry).
CREATE FUNCTION tarantula.collection_schedule_snapshot(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_zone_from bigint, p_zone_to bigint)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
    schedule_docs jsonb;
    model_docs jsonb;
    zone_docs jsonb := '[]'::jsonb;
    unusable text[] := ARRAY[]::text[];
    zone_name text;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_zone_from IS NULL OR p_zone_to IS NULL THEN
        RAISE EXCEPTION 'invalid snapshot request' USING ERRCODE = '22023';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RETURN NULL;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    IF organization_active IS DISTINCT FROM TRUE THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN jsonb_build_object('schedules', '[]'::jsonb, 'models', '[]'::jsonb, 'zones', '[]'::jsonb);
    END IF;

    FOR zone_name IN SELECT DISTINCT entry.time_zone FROM tarantula.collection_schedule_entries(p_agent, p_organization_id) entry
        WHERE entry.cadence = 'cron' AND entry.state = 'active' ORDER BY 1 LOOP
        BEGIN
            zone_docs := zone_docs || jsonb_build_array(tarantula.schedule_zone_rules(zone_name, p_zone_from, p_zone_to));
        EXCEPTION WHEN OTHERS THEN
            unusable := unusable || zone_name;
        END;
    END LOOP;

    SELECT COALESCE(jsonb_agg(jsonb_build_object(
               'schedule_id', entry.schedule_id, 'revision', entry.revision, 'kind', entry.kind,
               'state', entry.state, 'model_sha256', encode(entry.model_sha256, 'hex'), 'flow', entry.flow,
               'cadence', entry.cadence, 'cron_expression', COALESCE(entry.cron_expression, ''),
               'time_zone', COALESCE(entry.time_zone, ''), 'interval_seconds', COALESCE(entry.interval_seconds, 0),
               'anchor_unix', COALESCE(entry.anchor_unix, 0), 'starts_unix', entry.starts_unix,
               'ends_unix', entry.ends_unix, 'effective_from_unix', entry.effective_from_unix,
               'authorized_until_unix', entry.authorized_until_unix,
               'assets', CASE WHEN entry.state = 'active' THEN entry.assets ELSE '[]'::jsonb END)
               ORDER BY entry.schedule_id), '[]'::jsonb)
    INTO schedule_docs
    FROM tarantula.collection_schedule_entries(p_agent, p_organization_id) entry
    WHERE entry.time_zone IS NULL OR entry.time_zone <> ALL (unusable);

    -- Only the hashes: a published model is immutable by its hash, the caller reads the bytes.
    SELECT COALESCE(jsonb_agg(DISTINCT encode(entry.model_sha256, 'hex') ORDER BY encode(entry.model_sha256, 'hex')), '[]'::jsonb)
    INTO model_docs
    FROM tarantula.collection_schedule_entries(p_agent, p_organization_id) entry
    WHERE entry.state = 'active' AND (entry.time_zone IS NULL OR entry.time_zone <> ALL (unusable));

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN jsonb_build_object('schedules', schedule_docs, 'models', model_docs, 'zones', zone_docs);
END
$$;
REVOKE ALL ON FUNCTION tarantula.collection_schedule_snapshot(bytea, bigint, text, bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.collection_schedule_snapshot(bytea, bigint, text, bigint, bigint) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Adopting an occurrence the AGENT executed offline
-- ---------------------------------------------------------------------------------------------

-- Outcomes: `claimed` (a new job, running, token 1), `resumed` (the same AGENT asks again for a job
-- it already holds: same token), `stale` (permanent: the occurrence is not one this AGENT may report;
-- the AGENT drops the local copy), `busy` (the asset has another open collection: try again) and
-- `unavailable` (the organization is suspended or the AGENT does not serve the asset yet: try again).
-- The legitimacy of the SLOT (that it belongs to the cadence of the revision) is checked in Rust
-- with the same code the AGENT used (`tarantula_contracts::schedule`), on the definition this routine
-- returns, BEFORE the transaction is committed (a slot that is not one rolls the adoption back); here: the revision exists and
-- is `active`, the slot lies inside the revision's life (after it was created, before its
-- authorization ended, inside its window, not in the future), the asset is in the target and served
-- by this AGENT, and the job id is the occurrence id.
CREATE FUNCTION tarantula.claim_scheduled_occurrence(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_occurrence_id text, p_schedule_id text,
    p_revision bigint, p_asset_id text, p_slot bigint, p_absorbed bigint, p_lease_seconds integer)
RETURNS TABLE (outcome text, out_token bigint, out_lease_seconds integer, out_cadence text, out_cron text,
               out_zone text, out_interval integer, out_anchor bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_user text := current_setting('tarantula.user_id', true);
    revision_row tarantula.schedule_revisions%ROWTYPE;
    schedule_kind text;
    existing tarantula.jobs%ROWTYPE;
    organization_active boolean;
    slot_at timestamptz;
    collection_key text;
    job_kind text;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_occurrence_id IS NULL OR p_occurrence_id !~ '^[0-9a-f]{32}$'
        OR p_schedule_id IS NULL OR char_length(p_schedule_id) NOT BETWEEN 1 AND 64
        OR p_revision IS NULL OR p_revision < 1
        OR p_asset_id IS NULL OR char_length(p_asset_id) NOT BETWEEN 1 AND 64
        OR p_slot IS NULL OR p_slot < 0 OR p_slot > 4102444800
        OR p_absorbed IS NULL OR p_absorbed < 0
        OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 10 AND 3600 THEN
        RAISE EXCEPTION 'invalid claim' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    slot_at := to_timestamp(p_slot);

    SELECT * INTO revision_row FROM tarantula.schedule_revisions
    WHERE organization_id = p_organization_id AND schedule_id = p_schedule_id AND revision = p_revision;
    SELECT kind INTO schedule_kind FROM tarantula.schedules
    WHERE organization_id = p_organization_id AND id = p_schedule_id;
    IF revision_row.schedule_id IS NULL OR revision_row.state <> 'active'
        OR p_slot <= floor(extract(epoch FROM revision_row.created_at))::bigint
        OR slot_at >= revision_row.authorized_until
        OR slot_at < revision_row.starts_at
        OR (revision_row.ends_at IS NOT NULL AND slot_at >= revision_row.ends_at)
        OR slot_at > clock_timestamp() + interval '300 seconds'
        OR NOT EXISTS (SELECT 1 FROM tarantula.schedule_target_assets(p_organization_id, p_schedule_id, p_revision) target
                       WHERE target.asset_id = p_asset_id) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'stale';
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    IF organization_active IS DISTINCT FROM TRUE OR NOT EXISTS (
        SELECT 1 FROM tarantula.agent_status_schedules status_schedule
        WHERE status_schedule.organization_id = p_organization_id AND status_schedule.agent_instance_id = p_agent
            AND status_schedule.asset_id = p_asset_id AND status_schedule.status = 'active'
            AND status_schedule.expires_at > clock_timestamp()) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := CASE WHEN organization_active IS DISTINCT FROM TRUE THEN 'unavailable' ELSE 'stale' END;
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT * INTO existing FROM tarantula.jobs WHERE id = p_occurrence_id;
    IF FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        IF existing.organization_id = p_organization_id AND existing.agent_instance_id = p_agent
            AND existing.state IN ('running', 'uncertain') THEN
            outcome := 'resumed';
            out_token := existing.fencing_token;
            out_lease_seconds := p_lease_seconds;
        ELSE
            outcome := 'stale';
        END IF;
        RETURN NEXT;
        RETURN;
    END IF;

    job_kind := CASE schedule_kind WHEN 'facts' THEN 'facts.collect' ELSE 'config.collect' END;
    BEGIN
        -- The request that carries the job is the schedule's, on behalf of the administrator who
        -- authorized it: the restrictive policy asks for the acting user, so it is set for this insert.
        PERFORM set_config('tarantula.user_id', revision_row.authorized_by, true);
        INSERT INTO tarantula.collection_requests (organization_id, requested_by, mode, request, model_sha256, flow, asset_count)
        VALUES (p_organization_id, revision_row.authorized_by, 'asset',
                jsonb_build_object('source', 'schedule', 'schedule_id', p_schedule_id, 'revision', p_revision,
                                   'asset_id', p_asset_id, 'slot_unix_seconds', p_slot),
                revision_row.model_sha256, revision_row.flow, 1)
        RETURNING id INTO collection_key;
        PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
        -- The authorization to REPORT is a short window from now (the guard of the start looks at it);
        -- the authorization the occurrence ran under is the revision's, checked above and recorded.
        INSERT INTO tarantula.jobs (id, organization_id, kind, payload, requested_by, asset_id, collection_id, authorized_until)
        VALUES (p_occurrence_id, p_organization_id, job_kind,
                jsonb_build_object('model_sha256', encode(revision_row.model_sha256, 'hex'), 'flow', revision_row.flow,
                                   'kind', job_kind, 'asset_id', p_asset_id,
                                   'schedule', jsonb_build_object(
                                       'id', p_schedule_id, 'revision', p_revision, 'slot_unix_seconds', p_slot,
                                       'absorbed', p_absorbed,
                                       'authorized_until_unix_seconds', floor(extract(epoch FROM revision_row.authorized_until))::bigint)),
                NULL, p_asset_id, collection_key, clock_timestamp() + interval '1 hour');
    EXCEPTION WHEN unique_violation THEN
        PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'busy';
        RETURN NEXT;
        RETURN;
    END;
    UPDATE tarantula.jobs
    SET state = 'dispatched', fencing_token = 1, lease_holder = encode(p_agent, 'hex'),
        lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds),
        agent_instance_id = p_agent
    WHERE id = p_occurrence_id;
    UPDATE tarantula.jobs SET state = 'running' WHERE id = p_occurrence_id;
    INSERT INTO tarantula.schedule_executions (organization_id, schedule_id, revision, asset_id, job_id, source,
                                               scheduled_at, absorbed, agent_instance_id)
    VALUES (p_organization_id, p_schedule_id, p_revision, p_asset_id, p_occurrence_id, 'scheduled',
            slot_at, p_absorbed, p_agent);
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, p_organization_id, 'schedule.occurrence_claimed', 'completed', gen_random_uuid()::text,
            jsonb_build_object('schedule_id', p_schedule_id, 'revision', p_revision, 'asset_id', p_asset_id,
                               'job_id', p_occurrence_id, 'agent_id', encode(p_agent, 'hex'), 'absorbed', p_absorbed));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    outcome := 'claimed';
    out_token := 1;
    out_lease_seconds := p_lease_seconds;
    out_cadence := revision_row.cadence;
    out_cron := revision_row.cron_expression;
    out_zone := revision_row.time_zone;
    out_interval := revision_row.interval_seconds;
    out_anchor := floor(extract(epoch FROM revision_row.anchor_at))::bigint;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION tarantula.claim_scheduled_occurrence(bytea, bigint, text, text, text, bigint, text, bigint, bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.claim_scheduled_occurrence(bytea, bigint, text, text, text, bigint, text, bigint, bigint, integer) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Facts of a `facts.collect` job
-- ---------------------------------------------------------------------------------------------

-- Called in the transaction that completes the job (`dispatch::finish`). The job must be a
-- completed facts job of THIS AGENT and asset; a fact keeps the value observed last (an older report
-- never replaces a newer observation) and an asset keeps at most 256 names. Returns how many facts
-- were stored or refreshed.
CREATE FUNCTION tarantula.ingest_facts_collection(
    p_agent bytea, p_organization_id text, p_job_id text, p_asset_id text, p_observed_at bigint, p_facts jsonb)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    collection_key bytea;
    observed timestamptz;
    fact record;
    stored_count integer := 0;
    changed integer;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_organization_id IS NULL OR p_job_id IS NULL
        OR p_asset_id IS NULL OR p_observed_at IS NULL OR p_facts IS NULL OR jsonb_typeof(p_facts) <> 'object'
        OR (SELECT count(*) FROM jsonb_object_keys(p_facts)) > 64 THEN
        RAISE EXCEPTION 'invalid facts report' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.jobs job
        JOIN tarantula.agent_organization_bindings binding
            ON binding.agent_instance_id = job.agent_instance_id AND binding.organization_id = job.organization_id
        WHERE job.organization_id = p_organization_id AND job.id = p_job_id AND job.kind = 'facts.collect'
            AND job.asset_id = p_asset_id AND job.agent_instance_id = p_agent AND job.state = 'completed'
            AND binding.status = 'active') THEN
        RAISE EXCEPTION 'the facts do not belong to a completed facts job of this agent' USING ERRCODE = 'PTA28';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.assets asset
                   WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id AND asset.deleted_at IS NULL) THEN
        RAISE EXCEPTION 'the asset is not available' USING ERRCODE = 'PTA03';
    END IF;
    -- The ids are a uuid or 32 hexadecimals: both give the 16 bytes the table keeps.
    collection_key := decode(replace(p_job_id, '-', ''), 'hex');
    -- An instant in the future is impossible (DEC-036): the arrival orders it.
    observed := LEAST(to_timestamp(p_observed_at), clock_timestamp());
    FOR fact IN SELECT entry.key AS fact_name, entry.value AS fact_value FROM jsonb_each(p_facts) entry LOOP
        IF fact.fact_name !~ '^[a-z][a-z0-9_.]{0,63}$' OR octet_length(fact.fact_value::text) > 16384 THEN
            RAISE EXCEPTION 'invalid fact' USING ERRCODE = '22023';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM tarantula.asset_facts known
                WHERE known.organization_id = p_organization_id AND known.asset_id = p_asset_id AND known.name = fact.fact_name)
            AND (SELECT count(*) FROM tarantula.asset_facts known
                WHERE known.organization_id = p_organization_id AND known.asset_id = p_asset_id) >= 256 THEN
            CONTINUE;
        END IF;
        INSERT INTO tarantula.asset_facts AS stored (organization_id, asset_id, name, value, observed_at, collection_id)
        VALUES (p_organization_id, p_asset_id, fact.fact_name, fact.fact_value, observed, collection_key)
        ON CONFLICT (organization_id, asset_id, name) DO UPDATE
        SET value = EXCLUDED.value, observed_at = EXCLUDED.observed_at, collection_id = EXCLUDED.collection_id
        WHERE stored.observed_at <= EXCLUDED.observed_at;
        GET DIAGNOSTICS changed = ROW_COUNT;
        stored_count := stored_count + changed;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN stored_count;
END
$$;
REVOKE ALL ON FUNCTION tarantula.ingest_facts_collection(bytea, text, text, text, bigint, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.ingest_facts_collection(bytea, text, text, text, bigint, jsonb) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- A refused claim leaves a trace (the session of an AGENT cannot write the audit trail itself)
-- ---------------------------------------------------------------------------------------------

-- `p_reason` is a closed list; the ids are those of the claim (a forged claim names what it names).
CREATE FUNCTION tarantula.record_schedule_claim_refused(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_schedule_id text, p_revision bigint,
    p_asset_id text, p_reason text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_organization_id IS NULL
        OR p_reason NOT IN ('not_a_slot', 'stale') THEN
        RAISE EXCEPTION 'invalid refusal' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, p_organization_id, 'schedule.occurrence_refused', 'denied', gen_random_uuid()::text,
            jsonb_build_object('schedule_id', left(COALESCE(p_schedule_id, ''), 64), 'revision', COALESCE(p_revision, 0),
                               'asset_id', left(COALESCE(p_asset_id, ''), 64), 'agent_id', encode(p_agent, 'hex'),
                               'reason', p_reason));
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_schedule_claim_refused(bytea, bigint, text, text, bigint, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_schedule_claim_refused(bytea, bigint, text, text, bigint, text, text) TO tarantula_runtime;
