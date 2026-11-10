-- 03-T14, closing of the review (the 0180 and 0181 are integrated and immutable: this replaces three routines).
--
--   1. TOCTOU in `claim_scheduled_occurrence` (0181): the organization, the person, the vinculo and the grant
--      of the authorizer were read without a lock, so a revocation written during the adoption could still
--      leave a job accepted AFTER the revocation. The four rows are now held FOR SHARE before the decision
--      (a pending write is waited for and then read; a later one waits for the adoption). Everything else
--      of the routine is the 0181 one: the job of the occurrence first (DEC-071), the steps and their order,
--      `search_path` fixed, `PTA20`, and the privileges (repeated below).
--   2. `schedule_authorizer_may_collect` (0181) accepted a global administrator through ANY vinculo, a
--      reader's included. The API asks `ScheduleManage` (an administrator; the global one by its own
--      condition) and `CollectionRun` (`role_rule`: a vinculo that is an operator's or an organization
--      administrator's, with the grant). So: an organization administrator, or a global administrator whose
--      own vinculo is an operator's (the only way it operates equipment, DEC-126 #4); never a reader, and
--      never an operator that is not a global administrator.
--   3. `collection_schedule_entries` (0181) called that predicate once per schedule x asset pair (about
--      240 ms for 6 000 pairs, measured): the decision is written into the query, the identity half once
--      per schedule, with the same meaning (a test compares the two).

-- ---------------------------------------------------------------------------------------------
-- Who may collect in the name of a schedule (0181 with the vinculo as the API reads it)
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.schedule_authorizer_may_collect(
    p_organization_id text, p_user_id text, p_asset_id text, p_at timestamptz)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.users person
        JOIN tarantula.organizations organization ON organization.id = p_organization_id
        JOIN tarantula.memberships membership
            ON membership.organization_id = organization.id AND membership.user_id = person.id
        JOIN tarantula.assets asset ON asset.organization_id = organization.id AND asset.id = p_asset_id
        JOIN tarantula.operator_grants grant_row
            ON grant_row.organization_id = membership.organization_id AND grant_row.user_id = membership.user_id
        WHERE person.id = p_user_id AND person.status = 'active'
            AND organization.status = 'active'
            AND membership.status = 'active'
            AND (membership.role = 'organization_administrator'
                 OR (person.is_global_administrator AND membership.role = 'operator'))
            AND grant_row.capability = 'collection.run'
            AND grant_row.granted_by <> person.id
            AND grant_row.valid_from <= p_at
            AND p_at < LEAST(grant_row.valid_until, COALESCE(grant_row.revoked_at, 'infinity'::timestamptz))
            AND (grant_row.scope_kind = 'organization'
                 OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id = asset.site_id)
                 OR (grant_row.scope_kind = 'tag' AND asset.tags ? grant_row.scope_tag)
                 OR (grant_row.scope_kind = 'asset' AND grant_row.scope_asset_id = asset.id)))
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_authorizer_may_collect(text, text, text, timestamptz) FROM PUBLIC, tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The adoption of an occurrence, deciding under lock (0181 plus the locks, step 5 on)
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.claim_scheduled_occurrence(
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
    successor_at bigint;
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

    -- 1. Work already accepted goes on (DEC-071).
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

    -- 2. The revision and its life.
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
        OR NOT tarantula.schedule_asset_in_target(p_organization_id, p_schedule_id, p_revision, p_asset_id) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'stale';
        RETURN NEXT;
        RETURN;
    END IF;

    -- 3. The most recent revision wins: a slot after the next revision was made is not this one's.
    SELECT floor(extract(epoch FROM successor.created_at))::bigint INTO successor_at
    FROM tarantula.schedule_revisions successor
    WHERE successor.organization_id = p_organization_id AND successor.schedule_id = p_schedule_id
        AND successor.revision = p_revision + 1;
    IF successor_at IS NOT NULL AND p_slot > successor_at THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'superseded';
        RETURN NEXT;
        RETURN;
    END IF;

    -- 4. The rows the rest of the decision reads are held FOR SHARE, as `hold_grant` holds the grant of a
    --    `run`: a revocation, suspension or demotion written but not yet committed makes this transaction
    --    wait for it, and the statements below (each with its own snapshot) read it; one that arrives
    --    after waits for this transaction, so the job is accepted BEFORE it (DEC-071). Always in this
    --    order (organization, person, vinculo, grants), the order a revocation takes them.
    PERFORM 1 FROM tarantula.organizations organization WHERE organization.id = p_organization_id FOR SHARE;
    PERFORM 1 FROM tarantula.users person WHERE person.id = revision_row.authorized_by FOR SHARE;
    PERFORM 1 FROM tarantula.memberships membership
    WHERE membership.organization_id = p_organization_id AND membership.user_id = revision_row.authorized_by
    FOR SHARE;
    PERFORM 1 FROM tarantula.operator_grants grant_row
    WHERE grant_row.organization_id = p_organization_id AND grant_row.user_id = revision_row.authorized_by
        AND grant_row.capability = 'collection.run' AND grant_row.status = 'active'
    FOR SHARE;

    -- 5. A suspended organization: try again later (the AGENT keeps what it collected).
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    IF organization_active IS DISTINCT FROM TRUE THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'unavailable';
        RETURN NEXT;
        RETURN;
    END IF;

    -- 6. The authorizer must have been able to collect the asset when the slot came due.
    IF NOT tarantula.schedule_authorizer_may_collect(p_organization_id, revision_row.authorized_by, p_asset_id, slot_at) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'authorization_lapsed';
        RETURN NEXT;
        RETURN;
    END IF;

    -- 7. The AGENT serves the asset.
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.agent_status_schedules status_schedule
        WHERE status_schedule.organization_id = p_organization_id AND status_schedule.agent_instance_id = p_agent
            AND status_schedule.asset_id = p_asset_id AND status_schedule.status = 'active'
            AND status_schedule.expires_at > clock_timestamp()) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'stale';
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
-- What the package carries (0181 with the predicate of the authorizer written into the query)
-- ---------------------------------------------------------------------------------------------

-- 3. 0181 called `schedule_authorizer_may_collect` once per schedule x asset pair: the function has a
--    `search_path` clause, so it is never expanded in line, and each call read five tables under RLS. Measured
--    on a disposable database with 6 004 pairs (2 schedules over 3 000 assets): about 240 ms against about
--    24 ms without the predicate, and the package is asked for at every session of every AGENT, the reused
--    package included. The same decision is written here in two parts: what is the AUTHORIZER's (person,
--    organization, vinculo and role) once per schedule (`authorized`), and the grant that covers the asset
--    in the query of the pairs. It must say what `schedule_authorizer_may_collect` says, which stays for
--    the claim and the API: `tests/schedules_flow.rs`, `the_package_and_the_predicate_agree_on_every_case`,
--    compares the two over the cases that decide it.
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
