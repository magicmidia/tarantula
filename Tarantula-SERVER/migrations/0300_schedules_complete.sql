-- 04-T12 (DEC-129 P-40/P-41/P-46, DEC-071/036/025): complete schedules and change windows.
--
--   1. A schedule can be of a kind the SERVER itself executes (`policy_evaluation`): its revisions carry
--      no model, no flow and no asset target. The revision guard (0180) is REPLACED, kind-aware, and the
--      three routines of 0180/0181/0182 that resolve "the assets of a revision" are REPLACED so that a
--      revision of a SERVER kind (which names no asset, so a naive filter would match EVERY asset) can never
--      reach the operation package, the claim of an occurrence or the authorization of a collection
--      (invariant: an SERVER schedule never becomes a job of equipment). Callers were checked before
--      replacing: `collection_schedule_entries` (collection_schedule_snapshot), `schedule_target_assets`
--      (schedule_authorization_gaps, the API's run), `schedule_asset_in_target` (claim_scheduled_occurrence);
--      the signatures, the privileges, the search_path and `PTA20` are the ones they had.
--   2. `schedule_server_runs`: the execution of a SERVER kind (and the daily purge of the status history,
--      P-46), deterministic id, one open run per schedule, coalescence, cancel between batches.
--   3. The status history (`agent_asset_status_events`) older than 90 days is purged item by item; the
--      receipts (`agent_event_receipts`, anti-replay) and `assets.observed_status*` are never touched.
--   4. Change windows (P-41): immutable revisions, a catalog, the windows that apply to an asset. A window only
--      SIGNALS: nothing here (or in the code that reads it) blocks a collection, a change or a correction.
--   5. A published policy keeps its periodic evaluation schedule (`frequency_seconds`) by a trigger on
--      `policy_state`, in the publisher's own transaction and never able to fail the publication.

-- ---------------------------------------------------------------------------------------------
-- 1. Kinds of the SERVER
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.schedules DROP CONSTRAINT schedules_kind_check;
ALTER TABLE tarantula.schedules
    ADD CONSTRAINT schedules_kind_check CHECK (kind IN ('config', 'facts', 'policy_evaluation'));
-- A schedule that a policy keeps for itself (its `frequency_seconds`), at most one per policy.
ALTER TABLE tarantula.schedules ADD COLUMN auto_policy_id text;
ALTER TABLE tarantula.schedules
    ADD CONSTRAINT schedules_auto_policy_fk FOREIGN KEY (organization_id, auto_policy_id)
        REFERENCES tarantula.policies (organization_id, id);
ALTER TABLE tarantula.schedules
    ADD CONSTRAINT schedules_auto_policy_kind CHECK (auto_policy_id IS NULL OR kind = 'policy_evaluation');
CREATE UNIQUE INDEX schedules_one_automatic_per_policy ON tarantula.schedules (organization_id, auto_policy_id)
    WHERE auto_policy_id IS NOT NULL;

ALTER TABLE tarantula.schedule_revisions ADD COLUMN policy_id text;
ALTER TABLE tarantula.schedule_revisions
    ADD CONSTRAINT schedule_revisions_policy_fk FOREIGN KEY (organization_id, policy_id)
        REFERENCES tarantula.policies (organization_id, id);
ALTER TABLE tarantula.schedule_revisions ALTER COLUMN model_sha256 DROP NOT NULL;
ALTER TABLE tarantula.schedule_revisions ALTER COLUMN flow DROP NOT NULL;
-- Two shapes and no third: a COLLECTION revision (a model, a flow, exactly one target, no policy) or a
-- SERVER revision (no model, no flow, no asset target; at most one policy: none means every active policy).
-- The kind of the schedule decides which one is allowed (the guard below).
ALTER TABLE tarantula.schedule_revisions DROP CONSTRAINT schedule_revisions_target;
ALTER TABLE tarantula.schedule_revisions
    ADD CONSTRAINT schedule_revisions_target CHECK (
        (model_sha256 IS NOT NULL AND flow IS NOT NULL AND policy_id IS NULL
            AND (asset_id IS NOT NULL) <> (filter_site_id IS NOT NULL OR filter_tag IS NOT NULL OR filter_model IS NOT NULL))
        OR (model_sha256 IS NULL AND flow IS NULL AND asset_id IS NULL
            AND filter_site_id IS NULL AND filter_tag IS NULL AND filter_model IS NULL));

CREATE OR REPLACE FUNCTION tarantula.schedule_revisions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    schedule_org text;
    schedule_kind text;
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
    SELECT organization_id, kind INTO schedule_org, schedule_kind FROM tarantula.schedules WHERE id = NEW.schedule_id;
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
    -- The shape the kind allows (the table check lets both shapes exist; only the kind says which one).
    IF schedule_kind IN ('config', 'facts') THEN
        IF NEW.model_sha256 IS NULL OR NEW.policy_id IS NOT NULL THEN
            RAISE EXCEPTION 'a collection schedule names a model and no policy' USING ERRCODE = '42501';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM tarantula.device_models model WHERE model.model_sha256 = NEW.model_sha256) THEN
            RAISE EXCEPTION 'the model is not published' USING ERRCODE = '23503';
        END IF;
    ELSIF schedule_kind = 'policy_evaluation' THEN
        IF NEW.model_sha256 IS NOT NULL THEN
            RAISE EXCEPTION 'a schedule of the SERVER names no model, flow or asset' USING ERRCODE = '42501';
        END IF;
    ELSE
        RAISE EXCEPTION 'unknown schedule kind' USING ERRCODE = '42501';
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

-- What a collection schedule resolves to: never a SERVER schedule (it names no target, so the filters
-- below would match every asset of the organization).
CREATE OR REPLACE FUNCTION tarantula.schedule_target_assets(p_organization_id text, p_schedule_id text, p_revision bigint)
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
    JOIN tarantula.schedules schedule ON schedule.id = revision.schedule_id AND schedule.kind IN ('config', 'facts')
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

CREATE OR REPLACE FUNCTION tarantula.schedule_asset_in_target(
    p_organization_id text, p_schedule_id text, p_revision bigint, p_asset_id text)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.schedule_revisions revision
        JOIN tarantula.schedules schedule ON schedule.id = revision.schedule_id AND schedule.kind IN ('config', 'facts')
        JOIN tarantula.assets asset ON asset.organization_id = revision.organization_id AND asset.id = p_asset_id
        WHERE revision.organization_id = p_organization_id AND revision.schedule_id = p_schedule_id
            AND revision.revision = p_revision
            AND asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
            AND (revision.asset_id IS NULL OR asset.id = revision.asset_id)
            AND (revision.filter_site_id IS NULL OR asset.site_id = revision.filter_site_id)
            AND (revision.filter_tag IS NULL OR asset.tags ? revision.filter_tag)
            AND (revision.filter_model IS NULL OR lower(asset.model) = lower(revision.filter_model)))
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_asset_in_target(text, text, bigint, text) FROM PUBLIC, tarantula_runtime;

-- 0182 plus: only the collection kinds travel in the operation package.
CREATE OR REPLACE FUNCTION tarantula.collection_schedule_entries(p_agent bytea, p_organization_id text)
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
            AND schedule.kind IN ('config', 'facts') AND revision.model_sha256 IS NOT NULL
            AND (revision.state <> 'removed' OR revision.created_at > clock_timestamp() - interval '60 days')),
    authorized AS (
        SELECT latest.schedule_id AS authorized_schedule_id
        FROM latest
        JOIN tarantula.users person ON person.id = latest.authorized_by
        JOIN tarantula.organizations organization ON organization.id = p_organization_id
        JOIN tarantula.memberships membership
            ON membership.organization_id = organization.id AND membership.user_id = person.id
        WHERE latest.state = 'active' AND person.status = 'active' AND organization.status = 'active'
            AND membership.status = 'active'
            AND (membership.role = 'organization_administrator'
                 OR (person.is_global_administrator AND membership.role = 'operator'))),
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
            AND (latest.state <> 'active'
                 OR (latest.schedule_id IN (SELECT authorized.authorized_schedule_id FROM authorized)
                     AND EXISTS (
                        SELECT 1 FROM tarantula.operator_grants grant_row
                        WHERE grant_row.organization_id = p_organization_id AND grant_row.user_id = latest.authorized_by
                            AND grant_row.capability = 'collection.run'
                            AND grant_row.granted_by <> grant_row.user_id
                            AND grant_row.valid_from <= clock_timestamp()
                            AND clock_timestamp() < LEAST(grant_row.valid_until, COALESCE(grant_row.revoked_at, 'infinity'::timestamptz))
                            AND (grant_row.scope_kind = 'organization'
                                 OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id = asset.site_id)
                                 OR (grant_row.scope_kind = 'tag' AND asset.tags ? grant_row.scope_tag)
                                 OR (grant_row.scope_kind = 'asset' AND grant_row.scope_asset_id = asset.id)))))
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

-- The catalog gains the policy of a SERVER schedule and whether a policy keeps it (columns at the end).
CREATE OR REPLACE VIEW tarantula.schedule_catalog WITH (security_invoker = true) AS
SELECT r.organization_id, r.schedule_id, s.kind::text AS kind, r.revision, r.name, r.state::text AS state,
       r.model_sha256, r.flow::text AS flow,
       r.asset_id, r.filter_site_id, r.filter_tag, r.filter_model,
       r.cadence::text AS cadence, r.cron_expression, r.time_zone, r.interval_seconds, r.anchor_at,
       r.starts_at, r.ends_at, r.authorized_by, r.authorized_at, r.authorized_until,
       s.created_by, s.created_at, r.created_at AS updated_at, false AS legacy,
       r.policy_id, (s.auto_policy_id IS NOT NULL) AS automatic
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
       st.created_by, st.created_at, st.updated_at, true,
       NULL::text, false
FROM tarantula.agent_status_schedules st;

-- ---------------------------------------------------------------------------------------------
-- 2. Executions of the SERVER
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.schedule_server_runs (
    seq bigint GENERATED ALWAYS AS IDENTITY,
    -- The deterministic occurrence id (`tarantula_contracts::schedule::occurrence_id`).
    id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    -- `retention_purge` is INTERNAL (no schedule row; the daily purge of 04-T12, P-46).
    kind text NOT NULL CHECK (kind IN ('policy_evaluation', 'retention_purge')),
    schedule_id text,
    revision bigint,
    slot bigint NOT NULL CHECK (slot >= 0),
    absorbed bigint NOT NULL DEFAULT 0 CHECK (absorbed >= 0),
    -- `manual`: "evaluate now", the act of an administrator (its `slot` is the second it was asked).
    source text NOT NULL DEFAULT 'scheduled' CHECK (source IN ('scheduled', 'manual')),
    requested_by text REFERENCES tarantula.users (id),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    planned bigint NOT NULL DEFAULT 0 CHECK (planned >= 0),
    done bigint NOT NULL DEFAULT 0 CHECK (done >= 0),
    failed bigint NOT NULL DEFAULT 0 CHECK (failed >= 0),
    failure_code text CHECK (failure_code IS NULL OR failure_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    cancel_requested boolean NOT NULL DEFAULT false,
    -- Where a purge resumes (the next batch starts after this event).
    resume_at timestamptz,
    resume_event bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,
    UNIQUE (seq),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, schedule_id) REFERENCES tarantula.schedules (organization_id, id),
    FOREIGN KEY (schedule_id, revision) REFERENCES tarantula.schedule_revisions (schedule_id, revision),
    CONSTRAINT schedule_server_runs_shape CHECK (
        (kind = 'policy_evaluation') = (schedule_id IS NOT NULL AND revision IS NOT NULL)),
    CONSTRAINT schedule_server_runs_source CHECK ((source = 'manual') = (requested_by IS NOT NULL)),
    CONSTRAINT schedule_server_runs_finished CHECK ((state IN ('completed', 'failed', 'cancelled')) = (finished_at IS NOT NULL))
);
-- One run at a time per schedule (a later occurrence while one is open is absorbed), one purge at a time
-- per organization, one run per slot (the retry of the same occurrence creates nothing), and the expiry of
-- an authorization is recorded once per revision.
CREATE UNIQUE INDEX schedule_server_runs_one_open ON tarantula.schedule_server_runs (schedule_id)
    WHERE schedule_id IS NOT NULL AND state IN ('pending', 'running');
CREATE UNIQUE INDEX schedule_server_runs_one_open_purge ON tarantula.schedule_server_runs (organization_id)
    WHERE kind = 'retention_purge' AND state IN ('pending', 'running');
CREATE UNIQUE INDEX schedule_server_runs_one_slot ON tarantula.schedule_server_runs
    (organization_id, kind, COALESCE(schedule_id, ''), COALESCE(revision, 0), slot);
CREATE UNIQUE INDEX schedule_server_runs_one_expiry ON tarantula.schedule_server_runs (schedule_id, revision)
    WHERE failure_code = 'authorization_expired';
CREATE INDEX schedule_server_runs_by_schedule ON tarantula.schedule_server_runs (organization_id, schedule_id, seq DESC);
CREATE INDEX schedule_server_runs_open ON tarantula.schedule_server_runs (created_at) WHERE state IN ('pending', 'running');

-- The policies one run of `policy_evaluation` asked for, and the evaluation run (04-T3) that carries each.
CREATE TABLE tarantula.schedule_server_run_items (
    run_id text NOT NULL,
    organization_id text NOT NULL,
    policy_id text NOT NULL,
    -- No foreign key on purpose: `evaluation_runs` is guarded against TRUNCATE by its own trigger (0210) and a
    -- reference would turn that refusal into another error; a run is never deleted and an id that is not
    -- found counts neither as done nor as open.
    evaluation_run_id text,
    failure_code text CHECK (failure_code IS NULL OR failure_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    PRIMARY KEY (run_id, policy_id),
    FOREIGN KEY (organization_id, run_id) REFERENCES tarantula.schedule_server_runs (organization_id, id),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    CONSTRAINT schedule_server_run_items_outcome CHECK ((evaluation_run_id IS NULL) = (failure_code IS NOT NULL))
);

CREATE FUNCTION tarantula.schedule_server_runs_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'the history of the executions of the SERVER is never removed' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'failed', 'cancelled') THEN
        RAISE EXCEPTION 'a finished execution is final' USING ERRCODE = '42501';
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.kind <> OLD.kind
        OR NEW.schedule_id IS DISTINCT FROM OLD.schedule_id OR NEW.revision IS DISTINCT FROM OLD.revision
        OR NEW.slot <> OLD.slot OR NEW.absorbed <> OLD.absorbed OR NEW.created_at <> OLD.created_at
        OR NEW.source <> OLD.source OR NEW.requested_by IS DISTINCT FROM OLD.requested_by THEN
        RAISE EXCEPTION 'the identity of an execution is never rewritten' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'pending' AND OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'an execution does not go back to pending' USING ERRCODE = '42501';
    END IF;
    IF OLD.cancel_requested AND NOT NEW.cancel_requested THEN
        RAISE EXCEPTION 'a requested cancellation is never withdrawn' USING ERRCODE = '42501';
    END IF;
    IF NEW.planned < OLD.planned OR NEW.done < OLD.done OR NEW.failed < OLD.failed THEN
        RAISE EXCEPTION 'the counts of an execution only grow' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER schedule_server_runs_guard BEFORE UPDATE OR DELETE ON tarantula.schedule_server_runs
    FOR EACH ROW EXECUTE FUNCTION tarantula.schedule_server_runs_guard();
CREATE TRIGGER schedule_server_runs_no_truncate BEFORE TRUNCATE ON tarantula.schedule_server_runs
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.schedule_server_runs_guard();

CREATE FUNCTION tarantula.schedule_server_run_items_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'what an execution asked for is history' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER schedule_server_run_items_guard BEFORE UPDATE OR DELETE ON tarantula.schedule_server_run_items
    FOR EACH ROW EXECUTE FUNCTION tarantula.schedule_server_run_items_guard();
CREATE TRIGGER schedule_server_run_items_no_truncate BEFORE TRUNCATE ON tarantula.schedule_server_run_items
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.schedule_server_run_items_guard();
REVOKE ALL ON FUNCTION tarantula.schedule_server_runs_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_run_items_guard() FROM PUBLIC;

ALTER TABLE tarantula.schedule_server_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedule_server_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedule_server_run_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.schedule_server_run_items FORCE ROW LEVEL SECURITY;
CREATE POLICY schedule_server_runs_read ON tarantula.schedule_server_runs FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = schedule_server_runs.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
CREATE POLICY schedule_server_run_items_read ON tarantula.schedule_server_run_items FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = schedule_server_run_items.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
-- Written only by the routines below (they run as the owner); nothing deletes.
CREATE POLICY schedule_server_runs_owner_insert ON tarantula.schedule_server_runs FOR INSERT
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.schedule_server_runs'::regclass));
CREATE POLICY schedule_server_runs_owner_update ON tarantula.schedule_server_runs FOR UPDATE
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.schedule_server_runs'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.schedule_server_runs'::regclass));
CREATE POLICY schedule_server_run_items_owner_write ON tarantula.schedule_server_run_items FOR INSERT
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.schedule_server_run_items'::regclass));
REVOKE ALL ON tarantula.schedule_server_runs, tarantula.schedule_server_run_items FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.schedule_server_runs, tarantula.schedule_server_run_items TO tarantula_runtime;

-- The system audit of the executions (no human actor).
CREATE POLICY audit_events_schedule_server_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND action IN ('schedule.server_run_started', 'schedule.server_run_finished', 'schedule.server_run_cancelled')
        AND outcome IN ('completed', 'failed')
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass));

-- The system routines below refuse the session of a person: they are the SERVER's own.
CREATE FUNCTION tarantula.schedule_server_system_only() RETURNS void
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'only the system runs the schedules of the SERVER' USING ERRCODE = '42501';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_server_system_only() FROM PUBLIC;

-- INTERNAL: may the authorizer of a SERVER schedule still authorize it (an active person who is a global
-- administrator or an active administrator of the organization, in an active organization)? A policy
-- evaluation touches no equipment, so no `collection.run` grant is asked (04-T12).
CREATE FUNCTION tarantula.schedule_server_authorizer_ok(p_organization_id text, p_user_id text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.users person
        JOIN tarantula.organizations organization ON organization.id = p_organization_id AND organization.status = 'active'
        WHERE person.id = p_user_id AND person.status = 'active'
            AND (person.is_global_administrator
                 OR EXISTS (SELECT 1 FROM tarantula.memberships membership
                            WHERE membership.organization_id = organization.id AND membership.user_id = person.id
                                AND membership.status = 'active' AND membership.role = 'organization_administrator')))
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_server_authorizer_ok(text, text) FROM PUBLIC, tarantula_runtime;

-- The schedules of the SERVER that may have an occurrence due: the latest revision, active, of an active
-- organization whose authorizer still can authorize it. Across organizations; definitions only. The
-- expiry of the authorization is NOT filtered here: the caller asks `schedule_server_run_start`, which
-- records it (visibly, once per revision).
CREATE FUNCTION tarantula.schedule_server_candidates(p_limit integer, p_organization_id text DEFAULT NULL)
RETURNS TABLE (
    r_organization_id text, r_schedule_id text, r_revision bigint, r_policy_id text, r_cadence text,
    r_cron text, r_zone text, r_interval integer, r_anchor bigint, r_starts bigint, r_ends bigint,
    r_authorized_until bigint, r_covered bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT schedule.organization_id, schedule.id, revision.revision, revision.policy_id, revision.cadence,
           revision.cron_expression, revision.time_zone, revision.interval_seconds,
           floor(extract(epoch FROM revision.anchor_at))::bigint,
           floor(extract(epoch FROM revision.starts_at))::bigint,
           floor(extract(epoch FROM revision.ends_at))::bigint,
           floor(extract(epoch FROM revision.authorized_until))::bigint,
           GREATEST(floor(extract(epoch FROM revision.created_at))::bigint,
                    COALESCE((SELECT max(run.slot) FROM tarantula.schedule_server_runs run
                              WHERE run.schedule_id = schedule.id AND run.revision = revision.revision), 0))
    FROM tarantula.schedules schedule
    JOIN tarantula.schedule_revisions revision ON revision.schedule_id = schedule.id
        AND revision.revision = (SELECT max(newest.revision) FROM tarantula.schedule_revisions newest WHERE newest.schedule_id = schedule.id)
    WHERE schedule.kind = 'policy_evaluation' AND revision.state = 'active'
        AND (p_organization_id IS NULL OR schedule.organization_id = p_organization_id)
        AND tarantula.schedule_server_authorizer_ok(schedule.organization_id, revision.authorized_by)
        AND NOT EXISTS (SELECT 1 FROM tarantula.schedule_server_runs run
                        WHERE run.schedule_id = schedule.id AND run.revision = revision.revision
                            AND run.failure_code = 'authorization_expired')
    ORDER BY schedule.organization_id, schedule.id
    LIMIT LEAST(GREATEST(p_limit, 1), 5000);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

CREATE FUNCTION tarantula.schedule_server_organizations(p_organization_id text DEFAULT NULL) RETURNS TABLE (r_organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT organization.id FROM tarantula.organizations organization
                 WHERE organization.status = 'active'
                     AND (p_organization_id IS NULL OR organization.id = p_organization_id)
                 ORDER BY organization.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Runs waiting for a step. Across organizations, identifiers only.
CREATE FUNCTION tarantula.schedule_server_runs_open(p_limit integer, p_organization_id text DEFAULT NULL)
RETURNS TABLE (r_organization_id text, r_run_id text, r_kind text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT run.organization_id, run.id, run.kind FROM tarantula.schedule_server_runs run
                 WHERE run.state IN ('pending', 'running')
                     AND (p_organization_id IS NULL OR run.organization_id = p_organization_id)
                 ORDER BY run.created_at, run.id
                 LIMIT LEAST(GREATEST(p_limit, 1), 1000);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Records the occurrence of a slot of a SERVER schedule. The caller (the SERVER's own worker) computed the
-- slot with the engine of the AGENT; the database decides whether it may run:
--   `started`  a pending run exists; `exists` the same occurrence is already recorded (a retry);
--   `busy`     a run of this schedule is open: the occurrence is absorbed (nothing recorded; the next due
--              slot counts it in `absorbed`);
--   `stale`    not the latest revision, not active, or a slot outside the life of the revision (before it was
--              made, in the future, outside its window);
--   `lapsed`   the organization is suspended or the authorizer can no longer authorize (DEC-071: only
--              FUTURE occurrences stop);
--   `expired`  the slot is at or after the end of the authorization: a failed run (`authorization_expired`)
--              is recorded once per revision and the revision never runs again until an administrator renews it.
CREATE FUNCTION tarantula.schedule_server_run_start(
    p_organization_id text, p_schedule_id text, p_revision bigint, p_slot bigint, p_absorbed bigint, p_run_id text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    schedule_kind text;
    latest tarantula.schedule_revisions%ROWTYPE;
    slot_at timestamptz;
    inserted integer;
BEGIN
    IF p_organization_id IS NULL OR p_schedule_id IS NULL OR char_length(p_schedule_id) NOT BETWEEN 1 AND 64
        OR p_revision IS NULL OR p_revision < 1 OR p_slot IS NULL OR p_slot < 0 OR p_slot > 4102444800
        OR p_absorbed IS NULL OR p_absorbed < 0 OR p_run_id IS NULL OR p_run_id !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'invalid occurrence' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    slot_at := to_timestamp(p_slot);
    -- Serializes with the revisions of the schedule (a replacement made meanwhile is read after it).
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:schedule:' || p_schedule_id, 0));
    SELECT kind INTO schedule_kind FROM tarantula.schedules WHERE organization_id = p_organization_id AND id = p_schedule_id;
    SELECT * INTO latest FROM tarantula.schedule_revisions WHERE schedule_id = p_schedule_id ORDER BY revision DESC LIMIT 1;
    IF schedule_kind IS DISTINCT FROM 'policy_evaluation' OR latest.revision IS DISTINCT FROM p_revision
        OR latest.state <> 'active'
        OR p_slot <= floor(extract(epoch FROM latest.created_at))::bigint
        OR slot_at < latest.starts_at
        OR (latest.ends_at IS NOT NULL AND slot_at >= latest.ends_at)
        OR slot_at > clock_timestamp() THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'stale';
    END IF;
    -- The rows the decision reads are held FOR SHARE (a suspension or a demotion written and not yet
    -- committed is waited for; one that arrives later waits for this transaction).
    PERFORM 1 FROM tarantula.organizations organization WHERE organization.id = p_organization_id FOR SHARE;
    PERFORM 1 FROM tarantula.users person WHERE person.id = latest.authorized_by FOR SHARE;
    PERFORM 1 FROM tarantula.memberships membership
    WHERE membership.organization_id = p_organization_id AND membership.user_id = latest.authorized_by FOR SHARE;
    IF NOT tarantula.schedule_server_authorizer_ok(p_organization_id, latest.authorized_by) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'lapsed';
    END IF;
    IF slot_at >= latest.authorized_until THEN
        INSERT INTO tarantula.schedule_server_runs (id, organization_id, kind, schedule_id, revision, slot, absorbed,
                                                    state, failure_code, started_at, finished_at)
        VALUES (p_run_id, p_organization_id, 'policy_evaluation', p_schedule_id, p_revision, p_slot, p_absorbed,
                'failed', 'authorization_expired', clock_timestamp(), clock_timestamp())
        ON CONFLICT DO NOTHING;
        GET DIAGNOSTICS inserted = ROW_COUNT;
        IF inserted = 1 THEN
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'schedule.server_run_finished', 'failed', gen_random_uuid()::text,
                    jsonb_build_object('schedule_id', p_schedule_id, 'run_id', p_run_id, 'revision', p_revision,
                                       'kind', 'policy_evaluation', 'reason', 'authorization_expired'));
        END IF;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'expired';
    END IF;
    IF EXISTS (SELECT 1 FROM tarantula.schedule_server_runs run
               WHERE run.schedule_id = p_schedule_id AND run.state IN ('pending', 'running')) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'busy';
    END IF;
    INSERT INTO tarantula.schedule_server_runs (id, organization_id, kind, schedule_id, revision, slot, absorbed)
    VALUES (p_run_id, p_organization_id, 'policy_evaluation', p_schedule_id, p_revision, p_slot, p_absorbed)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN CASE WHEN inserted = 1 THEN 'started' ELSE 'exists' END;
END
$$;

-- The daily purge of the status history of an organization (internal; one per UTC day).
CREATE FUNCTION tarantula.schedule_server_retention_start(p_organization_id text, p_slot bigint, p_run_id text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    inserted integer;
BEGIN
    IF p_organization_id IS NULL OR p_slot IS NULL OR p_slot < 0 OR p_slot > 4102444800
        OR p_run_id IS NULL OR p_run_id !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'invalid occurrence' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM 1 FROM tarantula.organizations organization WHERE organization.id = p_organization_id FOR SHARE;
    IF NOT EXISTS (SELECT 1 FROM tarantula.organizations organization
                   WHERE organization.id = p_organization_id AND organization.status = 'active') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'lapsed';
    END IF;
    IF EXISTS (SELECT 1 FROM tarantula.schedule_server_runs run
               WHERE run.organization_id = p_organization_id AND run.kind = 'retention_purge'
                   AND run.state IN ('pending', 'running')) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'busy';
    END IF;
    INSERT INTO tarantula.schedule_server_runs (id, organization_id, kind, slot)
    VALUES (p_run_id, p_organization_id, 'retention_purge', p_slot)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN CASE WHEN inserted = 1 THEN 'started' ELSE 'exists' END;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- 3. The status history (P-46): events older than the retention leave, item by item
-- ---------------------------------------------------------------------------------------------

-- By the durable central instant the SERVER recorded (`committed_at`), never by the instant the AGENT
-- observed. One event per sub-transaction: a failure counts and the batch goes on. Resumes after
-- (`p_after_at`, `p_after_event`), so an event that cannot be removed is not asked again in the same run.
-- It never touches `agent_event_receipts` (the receipt keeps a replayed old event refused) or
-- `assets.observed_status`/`observed_status_at` (the guard of `apply_agent_asset_status` keeps an older
-- event from making the status regress; a purge does not move it).
CREATE INDEX agent_asset_status_events_by_age ON tarantula.agent_asset_status_events (organization_id, committed_at, event_id);

CREATE FUNCTION tarantula.agent_status_history_purge(
    p_organization_id text, p_days integer, p_batch integer, p_after_at timestamptz, p_after_event bytea)
RETURNS TABLE (r_purged integer, r_failed integer, r_last_at timestamptz, r_last_event bytea, r_more boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    cutoff timestamptz;
    candidate record;
    seen integer := 0;
BEGIN
    IF p_organization_id IS NULL OR p_days IS NULL OR p_days NOT BETWEEN 30 AND 3650
        OR p_batch IS NULL OR p_batch NOT BETWEEN 1 AND 1000 OR (p_after_at IS NULL) <> (p_after_event IS NULL) THEN
        RAISE EXCEPTION 'invalid purge request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM tarantula.schedule_server_system_only();
    cutoff := clock_timestamp() - make_interval(days => p_days);
    r_purged := 0;
    r_failed := 0;
    r_last_at := p_after_at;
    r_last_event := p_after_event;
    FOR candidate IN
        SELECT event.event_id, event.committed_at FROM tarantula.agent_asset_status_events event
        WHERE event.organization_id = p_organization_id AND event.committed_at < cutoff
            AND (p_after_at IS NULL OR (event.committed_at, event.event_id) > (p_after_at, p_after_event))
        ORDER BY event.committed_at, event.event_id LIMIT p_batch
    LOOP
        seen := seen + 1;
        r_last_at := candidate.committed_at;
        r_last_event := candidate.event_id;
        BEGIN
            DELETE FROM tarantula.agent_asset_status_events event
            WHERE event.organization_id = p_organization_id AND event.event_id = candidate.event_id
                AND event.committed_at < cutoff;
            r_purged := r_purged + 1;
        EXCEPTION WHEN OTHERS THEN
            r_failed := r_failed + 1;
        END;
    END LOOP;
    r_more := seen = p_batch;
    RETURN NEXT;
END
$$;

-- One step of a run, under the lock of its row (`SKIP LOCKED`: a second worker leaves it to the first).
-- A step is bounded: it asks the evaluation runs (policy_evaluation) or purges one batch (retention_purge).
-- A cancellation requested before the step finishes the run as `cancelled` with the counts it has
-- (what was already done stays done); an organization suspended meanwhile does NOT stop it (DEC-071:
-- accepted work goes on). Returns the state after the step (`busy`: another worker holds it; `missing`).
CREATE FUNCTION tarantula.schedule_server_run_step(p_organization_id text, p_run_id text, p_batch integer, p_days integer)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    run tarantula.schedule_server_runs%ROWTYPE;
    revision_policy text;
    target record;
    created text;
    asked integer := 0;
    refused integer := 0;
    finished_count integer;
    open_count integer;
    failed_count integer;
    purged record;
    final_state text;
    instant timestamptz := clock_timestamp();
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM tarantula.schedule_server_system_only();
    IF p_batch IS NULL OR p_batch NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid batch' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO run FROM tarantula.schedule_server_runs candidate
    WHERE candidate.organization_id = p_organization_id AND candidate.id = p_run_id FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN CASE WHEN EXISTS (SELECT 1 FROM tarantula.schedule_server_runs known
                                 WHERE known.organization_id = p_organization_id AND known.id = p_run_id)
                    THEN 'busy' ELSE 'missing' END;
    END IF;
    IF run.state IN ('completed', 'failed', 'cancelled') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN run.state;
    END IF;

    IF run.state = 'pending' THEN
        IF run.cancel_requested THEN
            UPDATE tarantula.schedule_server_runs SET state = 'cancelled', finished_at = instant WHERE id = run.id;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'schedule.server_run_cancelled', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', 0, 'done', 0, 'failed', 0));
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            RETURN 'cancelled';
        END IF;
        UPDATE tarantula.schedule_server_runs SET state = 'running', started_at = instant WHERE id = run.id;
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'schedule.server_run_started', 'completed', gen_random_uuid()::text,
                jsonb_strip_nulls(jsonb_build_object('run_id', run.id, 'kind', run.kind, 'schedule_id', run.schedule_id,
                                                     'revision', run.revision)));
        IF run.kind = 'policy_evaluation' THEN
            SELECT revision.policy_id INTO revision_policy FROM tarantula.schedule_revisions revision
            WHERE revision.schedule_id = run.schedule_id AND revision.revision = run.revision;
            -- Each policy in its own sub-transaction: one that cannot be asked for (retired meanwhile) is
            -- counted as failed and the others go on.
            FOR target IN
                SELECT state.policy_id FROM tarantula.policy_state state
                WHERE state.organization_id = p_organization_id AND state.status = 'active'
                    AND state.current_revision IS NOT NULL
                    AND (revision_policy IS NULL OR state.policy_id = revision_policy)
                ORDER BY state.policy_id LIMIT 1000
            LOOP
                asked := asked + 1;
                BEGIN
                    created := tarantula.evaluation_run_create(p_organization_id, target.policy_id, 'schedule');
                    INSERT INTO tarantula.schedule_server_run_items (run_id, organization_id, policy_id, evaluation_run_id)
                    VALUES (run.id, p_organization_id, target.policy_id, created);
                EXCEPTION WHEN OTHERS THEN
                    refused := refused + 1;
                    INSERT INTO tarantula.schedule_server_run_items (run_id, organization_id, policy_id, failure_code)
                    VALUES (run.id, p_organization_id, target.policy_id, 'evaluation_not_requested');
                END;
            END LOOP;
            -- A schedule of ONE policy that is retired or never published has nothing to ask for: failed, visibly.
            IF revision_policy IS NOT NULL AND asked = 0 THEN
                UPDATE tarantula.schedule_server_runs SET planned = 1, failed = 1, failure_code = 'policy_not_evaluable'
                WHERE id = run.id;
                asked := 1;
                refused := 1;
            ELSE
                UPDATE tarantula.schedule_server_runs SET planned = asked, failed = refused WHERE id = run.id;
            END IF;
        END IF;
        SELECT * INTO run FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
    END IF;

    -- Running.
    IF run.kind = 'policy_evaluation' THEN
        SELECT count(*) FILTER (WHERE evaluation.status = 'finished'),
               count(*) FILTER (WHERE evaluation.status IN ('pending', 'running')),
               count(*) FILTER (WHERE item.failure_code IS NOT NULL OR evaluation.status = 'failed')
        INTO finished_count, open_count, failed_count
        FROM tarantula.schedule_server_run_items item
        LEFT JOIN tarantula.evaluation_runs evaluation ON evaluation.id = item.evaluation_run_id
        WHERE item.run_id = run.id;
        failed_count := GREATEST(failed_count, run.failed::integer);
        UPDATE tarantula.schedule_server_runs
        SET done = GREATEST(done, finished_count), failed = failed_count
        WHERE id = run.id;
        IF open_count = 0 THEN
            final_state := CASE WHEN run.cancel_requested THEN 'cancelled'
                                WHEN run.planned > 0 AND failed_count >= run.planned THEN 'failed'
                                ELSE 'completed' END;
            UPDATE tarantula.schedule_server_runs SET state = final_state, finished_at = instant WHERE id = run.id;
            SELECT * INTO run FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id,
                    CASE WHEN final_state = 'cancelled' THEN 'schedule.server_run_cancelled' ELSE 'schedule.server_run_finished' END,
                    CASE WHEN final_state = 'failed' THEN 'failed' ELSE 'completed' END, gen_random_uuid()::text,
                    jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                       'failed', run.failed));
        END IF;
    ELSE
        IF run.cancel_requested THEN
            UPDATE tarantula.schedule_server_runs SET state = 'cancelled', finished_at = instant WHERE id = run.id;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'schedule.server_run_cancelled', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                       'failed', run.failed));
        ELSE
            SELECT * INTO purged FROM tarantula.agent_status_history_purge(
                p_organization_id, p_days, p_batch, run.resume_at, run.resume_event);
            UPDATE tarantula.schedule_server_runs
            SET done = done + purged.r_purged, failed = failed + purged.r_failed,
                planned = planned + purged.r_purged + purged.r_failed,
                resume_at = purged.r_last_at, resume_event = purged.r_last_event
            WHERE id = run.id;
            IF NOT purged.r_more THEN
                UPDATE tarantula.schedule_server_runs SET state = 'completed', finished_at = instant WHERE id = run.id;
                SELECT * INTO run FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
                INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
                VALUES (NULL, p_organization_id, 'schedule.server_run_finished', 'completed', gen_random_uuid()::text,
                        jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                           'failed', run.failed));
            END IF;
        END IF;
    END IF;
    SELECT candidate.state INTO final_state FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN final_state;
END
$$;

-- The act of an administrator: cancel an execution of the SERVER. Pending: cancelled now. Running: the
-- cancellation is REQUESTED; the evaluation runs this execution asked for stop between assets (the
-- schedule-triggered ones only: a run another trigger shares is not this run's to stop) and the next step
-- closes it as `cancelled`, the counts of what was already evaluated kept. A finished one is `finished`
-- (nothing changes), repeating the request is harmless.
CREATE FUNCTION tarantula.schedule_server_run_cancel(p_organization_id text, p_schedule_id text, p_run_id text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    run tarantula.schedule_server_runs%ROWTYPE;
    instant timestamptz := clock_timestamp();
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL OR NOT tarantula.is_organization_administrator(p_organization_id) THEN
        RAISE EXCEPTION 'cancelling an execution is the act of an administrator' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO run FROM tarantula.schedule_server_runs candidate
    WHERE candidate.organization_id = p_organization_id AND candidate.schedule_id = p_schedule_id
        AND candidate.id = p_run_id FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'not_found';
    END IF;
    IF run.state IN ('completed', 'failed', 'cancelled') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'finished';
    END IF;
    IF run.state = 'pending' THEN
        UPDATE tarantula.schedule_server_runs SET state = 'cancelled', cancel_requested = true, finished_at = instant
        WHERE id = run.id;
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'schedule.server_run_cancelled', 'completed', gen_random_uuid()::text,
                jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                   'failed', run.failed));
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'cancelled';
    END IF;
    UPDATE tarantula.schedule_server_runs SET cancel_requested = true WHERE id = run.id;
    UPDATE tarantula.evaluation_runs evaluation
    SET status = 'cancelled', finished_at = instant, claimed_until = NULL, cancel_requested = true
    WHERE evaluation.status = 'pending' AND evaluation.trigger = 'schedule'
        AND evaluation.id IN (SELECT item.evaluation_run_id FROM tarantula.schedule_server_run_items item WHERE item.run_id = run.id);
    UPDATE tarantula.evaluation_runs evaluation SET cancel_requested = true
    WHERE evaluation.status = 'running' AND evaluation.trigger = 'schedule'
        AND evaluation.id IN (SELECT item.evaluation_run_id FROM tarantula.schedule_server_run_items item WHERE item.run_id = run.id);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN 'requested';
END
$$;

-- "Evaluate now": the act of an administrator of the organization asks a run of a schedule of the SERVER
-- at this very second. It does not renew the authorization of the schedule (an expired one is refused) and
-- it is one at a time like every run (`busy` carries the id of the open one).
CREATE FUNCTION tarantula.schedule_server_run_manual(p_organization_id text, p_schedule_id text)
RETURNS TABLE (r_outcome text, r_run_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    acting text := tarantula.current_user_id();
    schedule_kind text;
    latest tarantula.schedule_revisions%ROWTYPE;
    open_run text;
    new_id text := replace(gen_random_uuid()::text, '-', '');
    inserted integer;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF acting IS NULL OR NOT tarantula.is_organization_administrator(p_organization_id) THEN
        RAISE EXCEPTION 'evaluating now is the act of an administrator' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:schedule:' || p_schedule_id, 0));
    SELECT kind INTO schedule_kind FROM tarantula.schedules WHERE organization_id = p_organization_id AND id = p_schedule_id;
    SELECT * INTO latest FROM tarantula.schedule_revisions WHERE schedule_id = p_schedule_id ORDER BY revision DESC LIMIT 1;
    r_run_id := NULL;
    IF schedule_kind IS DISTINCT FROM 'policy_evaluation' THEN
        r_outcome := 'not_found';
    ELSIF latest.state = 'removed' THEN
        r_outcome := 'removed';
    ELSIF latest.state = 'paused' THEN
        r_outcome := 'paused';
    ELSIF latest.authorized_until <= clock_timestamp() THEN
        r_outcome := 'expired';
    ELSIF NOT EXISTS (SELECT 1 FROM tarantula.organizations organization
                      WHERE organization.id = p_organization_id AND organization.status = 'active') THEN
        r_outcome := 'suspended';
    ELSE
        SELECT run.id INTO open_run FROM tarantula.schedule_server_runs run
        WHERE run.schedule_id = p_schedule_id AND run.state IN ('pending', 'running') LIMIT 1;
        IF open_run IS NOT NULL THEN
            r_outcome := 'busy';
            r_run_id := open_run;
        ELSE
            INSERT INTO tarantula.schedule_server_runs (id, organization_id, kind, schedule_id, revision, slot, source, requested_by)
            VALUES (new_id, p_organization_id, 'policy_evaluation', p_schedule_id, latest.revision,
                    floor(extract(epoch FROM clock_timestamp()))::bigint, 'manual', acting)
            ON CONFLICT DO NOTHING;
            GET DIAGNOSTICS inserted = ROW_COUNT;
            r_outcome := CASE WHEN inserted = 1 THEN 'started' ELSE 'busy' END;
            r_run_id := CASE WHEN inserted = 1 THEN new_id END;
        END IF;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEXT;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- 4. Change windows (P-41: they only signal)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.change_windows (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    created_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id)
);

CREATE FUNCTION tarantula.change_window_values_ok(p_values text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT p_values IS NOT NULL AND cardinality(p_values) <= 100
        AND NOT EXISTS (SELECT 1 FROM unnest(p_values) value
                        WHERE value IS NULL OR char_length(value) NOT BETWEEN 1 AND 64 OR value ~ '[[:cntrl:]]')
$$;

CREATE TABLE tarantula.change_window_revisions (
    organization_id text NOT NULL,
    window_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    state text NOT NULL CHECK (state IN ('active', 'removed')),
    enabled boolean NOT NULL,
    scope_kind text NOT NULL CHECK (scope_kind IN ('all', 'tags_any', 'sites', 'assets')),
    scope_values text[] NOT NULL DEFAULT '{}' CHECK (tarantula.change_window_values_ok(scope_values)),
    cron_expression text NOT NULL CHECK (char_length(cron_expression) BETWEEN 9 AND 128 AND cron_expression !~ '[[:cntrl:]]'),
    time_zone text NOT NULL CHECK (char_length(time_zone) BETWEEN 1 AND 64
        AND time_zone ~ '^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$'),
    duration_minutes integer NOT NULL CHECK (duration_minutes BETWEEN 1 AND 10080),
    valid_from timestamptz,
    valid_until timestamptz,
    changed_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (window_id, revision),
    FOREIGN KEY (organization_id, window_id) REFERENCES tarantula.change_windows (organization_id, id),
    CONSTRAINT change_window_revisions_scope CHECK ((scope_kind = 'all') = (cardinality(scope_values) = 0)),
    CONSTRAINT change_window_revisions_validity CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_until > valid_from)
);
CREATE INDEX change_window_revisions_latest ON tarantula.change_window_revisions (organization_id, window_id, revision DESC);

-- Immutable history, exactly the next revision, a removed window is final, the author is the acting person,
-- the zone is a real one, and at most 200 windows that are not removed per organization (provisional).
CREATE FUNCTION tarantula.change_window_revisions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    window_org text;
    previous tarantula.change_window_revisions%ROWTYPE;
    had_previous boolean;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'a window revision is history and is never rewritten' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:change-window:' || NEW.window_id, 0));
    SELECT organization_id INTO window_org FROM tarantula.change_windows WHERE id = NEW.window_id;
    IF window_org IS DISTINCT FROM NEW.organization_id THEN
        RAISE EXCEPTION 'the window is not of this organization' USING ERRCODE = '23503';
    END IF;
    SELECT * INTO previous FROM tarantula.change_window_revisions
    WHERE window_id = NEW.window_id ORDER BY revision DESC LIMIT 1;
    had_previous := FOUND;
    IF NOT had_previous THEN
        IF NEW.revision <> 1 THEN
            RAISE EXCEPTION 'the first revision is 1' USING ERRCODE = '42501';
        END IF;
        PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:change-windows:' || NEW.organization_id, 0));
        IF (SELECT count(*) FROM tarantula.change_window_catalog catalog
            WHERE catalog.organization_id = NEW.organization_id AND catalog.state <> 'removed') >= 200 THEN
            RAISE EXCEPTION 'too many change windows' USING ERRCODE = '54000';
        END IF;
    ELSE
        IF NEW.revision <> previous.revision + 1 THEN
            RAISE EXCEPTION 'a revision is exactly the next one (no regression, no gap)' USING ERRCODE = '42501';
        END IF;
        IF previous.state = 'removed' THEN
            RAISE EXCEPTION 'a removed window is final' USING ERRCODE = '42501';
        END IF;
    END IF;
    IF NEW.changed_by IS DISTINCT FROM tarantula.current_user_id() THEN
        RAISE EXCEPTION 'a revision names the person who made it' USING ERRCODE = '42501';
    END IF;
    IF NOT tarantula.schedule_zone_known(NEW.time_zone) THEN
        RAISE EXCEPTION 'unknown time zone' USING ERRCODE = '22023';
    END IF;
    NEW.created_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER change_window_revisions_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.change_window_revisions
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_window_revisions_guard();
REVOKE ALL ON FUNCTION tarantula.change_window_revisions_guard() FROM PUBLIC;

CREATE VIEW tarantula.change_window_catalog WITH (security_invoker = true) AS
SELECT r.organization_id, r.window_id, r.revision, r.name, r.state, r.enabled, r.scope_kind, r.scope_values,
       r.cron_expression, r.time_zone, r.duration_minutes, r.valid_from, r.valid_until,
       w.created_by, w.created_at, r.created_at AS updated_at, r.changed_by
FROM tarantula.change_windows w
JOIN tarantula.change_window_revisions r ON r.window_id = w.id
    AND r.revision = (SELECT max(newest.revision) FROM tarantula.change_window_revisions newest WHERE newest.window_id = w.id);

ALTER TABLE tarantula.change_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_windows FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_window_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_window_revisions FORCE ROW LEVEL SECURITY;
CREATE POLICY change_windows_read ON tarantula.change_windows FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = change_windows.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
CREATE POLICY change_windows_insert ON tarantula.change_windows FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id) AND created_by = tarantula.current_user_id());
CREATE POLICY change_window_revisions_read ON tarantula.change_window_revisions FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = change_window_revisions.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active')));
CREATE POLICY change_window_revisions_insert ON tarantula.change_window_revisions FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.change_windows, tarantula.change_window_revisions, tarantula.change_window_catalog
    FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.change_windows, tarantula.change_window_revisions TO tarantula_runtime;
GRANT SELECT ON tarantula.change_window_catalog TO tarantula_runtime;

-- The windows that APPLY to an asset: enabled, not removed, and whose scope covers it. Zero rows means the
-- concept is inactive for the asset (never "outside"). Whether an instant falls inside is the engine's
-- (`tarantula_contracts::schedule`, the same cron, zone and daylight-saving rules as the schedules): the
-- database only says which windows to ask. Runs with the rights of the caller (RLS applies).
CREATE FUNCTION tarantula.change_window_applicable(p_organization_id text, p_asset_id text)
RETURNS TABLE (w_id text, w_revision bigint, w_name text, w_cron text, w_zone text, w_minutes integer,
               w_valid_from bigint, w_valid_until bigint)
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT r.window_id, r.revision, r.name, r.cron_expression, r.time_zone, r.duration_minutes,
           floor(extract(epoch FROM r.valid_from))::bigint, floor(extract(epoch FROM r.valid_until))::bigint
    FROM tarantula.assets asset
    JOIN tarantula.change_window_catalog r ON r.organization_id = asset.organization_id
    WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id AND asset.deleted_at IS NULL
        AND r.state = 'active' AND r.enabled
        AND (r.scope_kind = 'all'
             OR (r.scope_kind = 'tags_any' AND asset.tags ?| r.scope_values)
             OR (r.scope_kind = 'sites' AND asset.site_id = ANY (r.scope_values))
             OR (r.scope_kind = 'assets' AND asset.id = ANY (r.scope_values)))
    ORDER BY r.window_id
$$;
REVOKE ALL ON FUNCTION tarantula.change_window_applicable(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.change_window_applicable(text, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 5. A published policy keeps its periodic evaluation (`frequency_seconds`)
-- ---------------------------------------------------------------------------------------------

-- In the publisher's own transaction: the authorization is the act of the person who published (an
-- administrator), for the organization's maximum. A republication is a renewal. A retirement removes the
-- schedule (a final tombstone). Never able to fail the publication: any error here leaves the policy
-- published and the schedule as it was (the dependent evaluation after an ingestion and the run created
-- by the publication itself do not depend on it).
CREATE FUNCTION tarantula.schedule_policy_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    acting text := tarantula.current_user_id();
    auto_schedule text;
    have_previous boolean := false;
    previous tarantula.schedule_revisions%ROWTYPE;
    frequency integer;
    policy_name text;
    maximum bigint;
    instant timestamptz := clock_timestamp();
    anchor timestamptz;
BEGIN
    IF acting IS NULL THEN
        RETURN NEW;
    END IF;
    BEGIN
        SELECT schedule.id INTO auto_schedule FROM tarantula.schedules schedule
        WHERE schedule.organization_id = NEW.organization_id AND schedule.auto_policy_id = NEW.policy_id;
        IF auto_schedule IS NOT NULL THEN
            SELECT * INTO previous FROM tarantula.schedule_revisions revision
            WHERE revision.schedule_id = auto_schedule ORDER BY revision.revision DESC LIMIT 1;
            have_previous := FOUND;
        END IF;
        IF NEW.status = 'retired' AND OLD.status <> 'retired' THEN
            IF have_previous AND previous.state <> 'removed' THEN
                INSERT INTO tarantula.schedule_revisions (organization_id, schedule_id, revision, name, state, cadence,
                    interval_seconds, anchor_at, starts_at, ends_at, authorized_by, authorized_at, authorized_until,
                    changed_by, policy_id)
                VALUES (previous.organization_id, previous.schedule_id, previous.revision + 1, previous.name, 'removed',
                        previous.cadence, previous.interval_seconds, previous.anchor_at, previous.starts_at, previous.ends_at,
                        previous.authorized_by, previous.authorized_at, previous.authorized_until, acting, previous.policy_id);
            END IF;
        ELSIF NEW.status = 'active' AND NEW.current_revision IS NOT NULL
            AND NEW.current_revision IS DISTINCT FROM OLD.current_revision
            AND NOT (have_previous AND previous.state = 'removed') THEN
            SELECT (convert_from(revision.canonical, 'UTF8')::jsonb ->> 'frequency_seconds')::integer INTO frequency
            FROM tarantula.policy_revisions revision
            WHERE revision.policy_id = NEW.policy_id AND revision.revision = NEW.current_revision;
            SELECT policy.name INTO policy_name FROM tarantula.policies policy WHERE policy.id = NEW.policy_id;
            IF frequency IS NOT NULL AND frequency >= 60 THEN
                SELECT COALESCE((SELECT policy.max_authorization_seconds FROM tarantula.schedule_policy policy
                                 WHERE policy.organization_id = NEW.organization_id),
                                tarantula.schedule_default_max_authorization_seconds()) INTO maximum;
                IF auto_schedule IS NULL THEN
                    INSERT INTO tarantula.schedules (organization_id, kind, created_by, auto_policy_id)
                    VALUES (NEW.organization_id, 'policy_evaluation', acting, NEW.policy_id)
                    RETURNING id INTO auto_schedule;
                END IF;
                -- The phase of an interval is kept while the interval is (the guard asks).
                anchor := CASE WHEN have_previous AND previous.cadence = 'interval' AND previous.interval_seconds = frequency
                               THEN previous.anchor_at ELSE date_trunc('second', instant) END;
                INSERT INTO tarantula.schedule_revisions (organization_id, schedule_id, revision, name, state, cadence,
                    interval_seconds, anchor_at, starts_at, authorized_by, authorized_at, authorized_until, changed_by, policy_id)
                VALUES (NEW.organization_id, auto_schedule, CASE WHEN have_previous THEN previous.revision + 1 ELSE 1 END,
                        left('Avaliação periódica: ' || policy_name, 120), 'active', 'interval', frequency, anchor,
                        CASE WHEN have_previous THEN previous.starts_at ELSE date_trunc('second', instant) END,
                        acting, instant, instant + make_interval(secs => (maximum - 60)::double precision), acting, NEW.policy_id);
            END IF;
        END IF;
    EXCEPTION WHEN OTHERS THEN
        NULL;
    END;
    RETURN NEW;
END
$$;
CREATE TRIGGER schedule_policy_sync AFTER UPDATE ON tarantula.policy_state
    FOR EACH ROW EXECUTE FUNCTION tarantula.schedule_policy_sync();
REVOKE ALL ON FUNCTION tarantula.schedule_policy_sync() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Privileges of the routines
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON FUNCTION tarantula.schedule_server_candidates(integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_organizations(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_runs_open(integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_run_start(text, text, bigint, bigint, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_retention_start(text, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.agent_status_history_purge(text, integer, integer, timestamptz, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_run_step(text, text, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_run_cancel(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_run_manual(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.change_window_values_ok(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_candidates(integer, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_organizations(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_runs_open(integer, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_run_start(text, text, bigint, bigint, bigint, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_retention_start(text, bigint, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.agent_status_history_purge(text, integer, integer, timestamptz, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_run_step(text, text, integer, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_run_cancel(text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_run_manual(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.change_window_values_ok(text[]) TO tarantula_runtime;
