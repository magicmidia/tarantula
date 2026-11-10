-- 03-T14, correcoes da revisao do Senior (a 0180 esta integrada e e imutavel: tudo abaixo substitui ou
-- acrescenta).
--
--   (a) A agenda de coleta EXIGE o grant `collection.run` do administrador que a autoriza, concedido por
--       OUTRO administrador (DEC-126 #4). A API confere ao criar, renovar e "executar agora"
--       (`schedule_authorization_gaps`); aqui o BANCO repete a conferencia para o que vai ao AGENT e para o
--       que o AGENT devolve (`schedule_authorizer_may_collect`).
--   (b) Ocorrencias FUTURAS param se o autorizador deixa de ser administrador na organizacao (removido ou
--       rebaixado), e suspenso, se a organizacao e suspensa ou se o grant e revogado/vence. Trabalho
--       aceito antes (job duravel com recibo) segue com a autorizacao original (DEC-071): o job existente
--       e conferido ANTES de qualquer outra coisa em `claim_scheduled_occurrence`.
--   M2  Precedencia na trilha imutavel: um slot depois do instante em que a revisao SEGUINTE foi criada
--       (pausa, remocao, substituicao) nao pertence mais a revisao que o AGENT nomeia: `superseded`.
--   M5  `claim_scheduled_occurrence` nao resolve mais o alvo inteiro da agenda a cada ocorrencia
--       (`schedule_target_assets` varria todos os ativos do filtro): `schedule_asset_in_target` confere SO o ativo.
--       `collection_schedule_snapshot` calculava as entradas tres vezes (zonas, agendas, modelos): uma so.
--   B   O teto do corpo do pacote era 5 MiB no Rust e 4 MiB nas rotinas SQL (0141): um pacote entre os dois
--       era emitido e nunca gravado. Os dois sao 5 MiB. Excesso nas SECOES DE AGENDA agora NAO recusa o
--       pacote: elas saem vazias (falha fechada so nelas) e a condicao e auditada uma vez por revisao
--       (`record_operation_package_schedules_withheld`).

-- ---------------------------------------------------------------------------------------------
-- (a)/(b): who may collect in the name of a schedule
-- ---------------------------------------------------------------------------------------------

-- INTERNAL (the callers are SECURITY DEFINER routines that read under their own elevation; the runtime
-- cannot ask it about an arbitrary person). The AUTHORIZER of a schedule may collect `p_asset_id` at
-- `p_at` when: the person is active, the organization is active, the person has an active vinculo that
-- is an administrator one (organization administrator, or a global administrator through a vinculo of
-- its own: operating equipment needs a grant for everybody, DEC-126 #4) and a `collection.run` grant of
-- that vinculo covers the asset at `p_at`. Identity facts (user, organization, vinculo, role) are read as
-- they are NOW (there is no record of when a user was suspended or a role changed); the grant is read AS
-- OF `p_at` (window and revocation instant), so an occurrence that came due before a revocation or an
-- expiry still counts after it, and one that came due after does not. A grant that was issued by the
-- grantee does not exist (the table refuses it) and is checked again here.
CREATE FUNCTION tarantula.schedule_authorizer_may_collect(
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
            AND (person.is_global_administrator OR membership.role = 'organization_administrator')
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

-- For the API: how many assets the target of a revision names TODAY that the ACTING person (not an
-- argument: nobody asks about somebody else) holds no covering `collection.run` grant for. The revision
-- must already exist (the API inserts it and, if this is not zero, rolls the transaction back).
CREATE FUNCTION tarantula.schedule_authorization_gaps(p_organization_id text, p_schedule_id text, p_revision bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    acting text := tarantula.current_user_id();
    prior_global text := current_setting('tarantula.global_administrator', true);
    gaps bigint;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF acting IS NULL THEN
        RAISE EXCEPTION 'no acting user' USING ERRCODE = '42501';
    END IF;
    -- Reads the person, the vinculo and the grants as the owner (the question is about the acting person and
    -- nobody else, so nothing of anybody else is shown).
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT count(*) INTO gaps
    FROM tarantula.schedule_target_assets(p_organization_id, p_schedule_id, p_revision) target
    WHERE NOT tarantula.schedule_authorizer_may_collect(p_organization_id, acting, target.asset_id, clock_timestamp());
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN gaps;
END
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_authorization_gaps(text, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_authorization_gaps(text, text, bigint) TO tarantula_runtime;

-- INTERNAL: is `p_asset_id` one of the assets the target of the revision names today? The same predicate
-- as `schedule_target_assets` (0180), for ONE asset: the claim of an occurrence asks it per occurrence and
-- must not resolve the whole filter each time.
CREATE FUNCTION tarantula.schedule_asset_in_target(
    p_organization_id text, p_schedule_id text, p_revision bigint, p_asset_id text)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.schedule_revisions revision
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

-- ---------------------------------------------------------------------------------------------
-- What the operation package carries
-- ---------------------------------------------------------------------------------------------

-- 0180 plus: an ACTIVE schedule serves only the assets its authorizer may collect NOW (a lapsed
-- authorizer drops the entry from the package; the AGENT forgets the cursors and stops). A paused or
-- removed entry still travels (it carries no asset anyway: the revision lock and the tombstone).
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
                 OR tarantula.schedule_authorizer_may_collect(p_organization_id, latest.authorized_by, asset.id, clock_timestamp()))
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

-- 0180 with the entries computed ONCE (they were three times: zones, schedules, models). Same document.
CREATE OR REPLACE FUNCTION tarantula.collection_schedule_snapshot(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_zone_from bigint, p_zone_to bigint)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
    entries jsonb;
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
    INTO entries
    FROM tarantula.collection_schedule_entries(p_agent, p_organization_id) entry;

    -- Zones only for the ACTIVE cron entries; one the database no longer knows drops the entries that
    -- use it (fail closed, per entry).
    FOR zone_name IN SELECT DISTINCT item ->> 'time_zone' FROM jsonb_array_elements(entries) item
        WHERE item ->> 'cadence' = 'cron' AND item ->> 'state' = 'active' ORDER BY 1 LOOP
        BEGIN
            zone_docs := zone_docs || jsonb_build_array(tarantula.schedule_zone_rules(zone_name, p_zone_from, p_zone_to));
        EXCEPTION WHEN OTHERS THEN
            unusable := unusable || zone_name;
        END;
    END LOOP;

    SELECT COALESCE(jsonb_agg(item ORDER BY item ->> 'schedule_id'), '[]'::jsonb)
    INTO schedule_docs
    FROM jsonb_array_elements(entries) item
    WHERE item ->> 'time_zone' = '' OR item ->> 'time_zone' <> ALL (unusable);

    -- Only the hashes: a published model is immutable by its hash, the caller reads the bytes.
    SELECT COALESCE(jsonb_agg(DISTINCT item ->> 'model_sha256' ORDER BY item ->> 'model_sha256'), '[]'::jsonb)
    INTO model_docs
    FROM jsonb_array_elements(entries) item
    WHERE item ->> 'state' = 'active' AND (item ->> 'time_zone' = '' OR item ->> 'time_zone' <> ALL (unusable));

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN jsonb_build_object('schedules', schedule_docs, 'models', model_docs, 'zones', zone_docs);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Adopting an occurrence
-- ---------------------------------------------------------------------------------------------

-- The closed list of reasons of a refused claim grows by `superseded` and `authorization_lapsed`.
CREATE OR REPLACE FUNCTION tarantula.record_schedule_claim_refused(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_schedule_id text, p_revision bigint,
    p_asset_id text, p_reason text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_organization_id IS NULL
        OR p_reason NOT IN ('not_a_slot', 'stale', 'superseded', 'authorization_lapsed') THEN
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

-- 0180 plus, in this order of precedence:
--   1. the job of the occurrence EXISTS (accepted before: DEC-071): the same AGENT gets its token back
--      whatever became of the schedule, the authorizer or the organization since; anything else is `stale`;
--   2. the revision exists, is `active`, the slot is inside its life (0180) and the asset is in its target
--      (ONE asset: `schedule_asset_in_target`);
--   3. `superseded`: the slot is AFTER the instant the next revision was created (pause, removal,
--      replacement): the most recent revision of the immutable trail wins, and the old one does not
--      bring the schedule back;
--   4. a suspended organization is `unavailable` (the AGENT keeps its result and asks again);
--   5. `authorization_lapsed`: the authorizer could not collect the asset at the slot (see
--      `schedule_authorizer_may_collect`);
--   6. the AGENT must serve the asset.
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

    -- 4. A suspended organization: try again later (the AGENT keeps what it collected).
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    IF organization_active IS DISTINCT FROM TRUE THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'unavailable';
        RETURN NEXT;
        RETURN;
    END IF;

    -- 5. The authorizer must have been able to collect the asset when the slot came due.
    IF NOT tarantula.schedule_authorizer_may_collect(p_organization_id, revision_row.authorized_by, p_asset_id, slot_at) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        outcome := 'authorization_lapsed';
        RETURN NEXT;
        RETURN;
    END IF;

    -- 6. The AGENT serves the asset.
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

-- ---------------------------------------------------------------------------------------------
-- The body ceiling (5 MiB, as the contract says) and the schedule sections that do not fit
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.operation_packages DROP CONSTRAINT operation_packages_body_check;
ALTER TABLE tarantula.operation_packages
    ADD CONSTRAINT operation_packages_body_check CHECK (octet_length(body) BETWEEN 1 AND 5242880);

-- 0141 with the ceiling of 5 MiB (`tarantula_contracts::operation_package::MAX_BODY_BYTES`).
CREATE OR REPLACE FUNCTION tarantula.store_operation_package(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_revision bigint,
    target_content_sha256 bytea,
    target_issued_at_unix bigint,
    target_valid_until_unix bigint,
    target_body bytea,
    target_signature bytea
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    stored_rows integer;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR target_revision IS NULL OR target_revision NOT BETWEEN 1 AND 4611686018427387903
        OR target_content_sha256 IS NULL OR octet_length(target_content_sha256) <> 32
        OR target_issued_at_unix IS NULL OR target_valid_until_unix IS NULL
        OR target_valid_until_unix <= target_issued_at_unix
        OR target_body IS NULL OR octet_length(target_body) NOT BETWEEN 1 AND 5242880
        OR target_signature IS NULL OR octet_length(target_signature) <> 64 THEN
        RAISE EXCEPTION 'invalid operation package' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id)) THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.operation_packages AS p
        (agent_instance_id, organization_id, revision, content_sha256, issued_at, valid_until, body, signature)
    VALUES (target_agent_id, target_organization_id, target_revision, target_content_sha256,
            to_timestamp(target_issued_at_unix), to_timestamp(target_valid_until_unix),
            target_body, target_signature)
    ON CONFLICT (agent_instance_id, organization_id) DO UPDATE
    SET revision = excluded.revision, content_sha256 = excluded.content_sha256,
        issued_at = excluded.issued_at, valid_until = excluded.valid_until,
        body = excluded.body, signature = excluded.signature,
        acked_revision = NULL, acked_at = NULL, ack_stored = NULL, ack_reason = NULL,
        updated_at = clock_timestamp()
    WHERE p.revision < excluded.revision;
    GET DIAGNOSTICS stored_rows = ROW_COUNT;
    IF stored_rows = 0 THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, target_organization_id, 'operation_package.issued', 'accepted',
            encode(target_agent_id, 'hex'),
            jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                               'revision', target_revision,
                               'valid_until_unix_seconds', target_valid_until_unix));
    RETURN true;
END
$$;

-- The package the SERVER issues as `target_revision` had to leave its collection-schedule sections EMPTY
-- (they were over a ceiling): the rest of the package is valid and was issued. Audited ONCE per
-- (AGENT, organization, revision), like `operation_package_oversize`.
CREATE TABLE tarantula.operation_package_schedules_withheld (
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    organization_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (agent_instance_id, organization_id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id)
);
ALTER TABLE tarantula.operation_package_schedules_withheld ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.operation_package_schedules_withheld FORCE ROW LEVEL SECURITY;
CREATE POLICY operation_package_schedules_withheld_owner_role ON tarantula.operation_package_schedules_withheld
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_package_schedules_withheld'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_package_schedules_withheld'::regclass));
REVOKE ALL ON tarantula.operation_package_schedules_withheld FROM PUBLIC, tarantula_runtime;

ALTER POLICY audit_events_operation_packages ON tarantula.audit_events
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('operation_package.issued', 'operation_package.acked',
                       'operation_package.rejected_by_agent', 'operation_package.too_large',
                       'operation_package.schedules_withheld')
        AND outcome IN ('accepted', 'completed', 'failed')
    );

-- True only the first time for that revision (the caller logs then); false for a repetition or when the
-- session/binding no longer authorizes the question. `p_reason` is a closed list (the ceiling that broke).
CREATE FUNCTION tarantula.record_operation_package_schedules_withheld(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_revision bigint,
    p_reason text, p_schedules integer, p_asset_refs integer, p_models integer, p_zones integer, p_body_bytes bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    recorded_rows integer;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16
        OR p_organization_id IS NULL OR char_length(p_organization_id) NOT BETWEEN 1 AND 64
        OR p_revision IS NULL OR p_revision NOT BETWEEN 1 AND 4611686018427387903
        OR p_reason IS NULL OR p_reason NOT IN ('schedules', 'asset_refs', 'models', 'model_bytes', 'zones', 'bytes')
        OR p_schedules IS NULL OR p_asset_refs IS NULL OR p_models IS NULL OR p_zones IS NULL OR p_body_bytes IS NULL THEN
        RAISE EXCEPTION 'invalid operation package record' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(p_agent, p_epoch, p_organization_id)) THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.operation_package_schedules_withheld AS w (agent_instance_id, organization_id, revision)
    VALUES (p_agent, p_organization_id, p_revision)
    ON CONFLICT (agent_instance_id, organization_id) DO UPDATE
    SET revision = excluded.revision, recorded_at = clock_timestamp()
    WHERE w.revision <> excluded.revision;
    GET DIAGNOSTICS recorded_rows = ROW_COUNT;
    IF recorded_rows = 0 THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, p_organization_id, 'operation_package.schedules_withheld', 'failed',
            encode(p_agent, 'hex'),
            jsonb_build_object('agent_instance_id', encode(p_agent, 'hex'), 'revision', p_revision,
                               'reason', p_reason, 'schedules', p_schedules, 'asset_refs', p_asset_refs,
                               'models', p_models, 'zones', p_zones, 'body_bytes', p_body_bytes));
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_operation_package_schedules_withheld(bytea, bigint, text, bigint, text, integer, integer, integer, integer, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_operation_package_schedules_withheld(bytea, bigint, text, bigint, text, integer, integer, integer, integer, bigint) TO tarantula_runtime;
