-- 03-T12 review fixes over 0150 (which is integrated and immutable; everything here is a new
-- migration that replaces routines and tightens constraints).
--
--   1. A late report with other content must not become the current version while a newer
--      SUCCESSFUL collection exists: the current version moves only when the report is observed
--      at or after the freshest successful collection (arrival breaks the tie).
--   2. The AGENT identity comes from the receipt / authenticated session, never from the payload:
--      it is mandatory here (so the binding check of PTA01 cannot be skipped), and the identity of
--      a report is (organization, AGENT, report id): one AGENT cannot occupy the report id of
--      another. A job named by the report must exist in the organization (PTA26).
--   3. A logically deleted asset takes no new result (PTA27).
--   4. `purge_deleted_assets` (0047) skips the assets that still have configuration history
--      instead of failing the whole batch on a foreign key; the history only leaves by retention
--      (03-T16, DEC-027).
--   5. The two audit events are written INSIDE the routine (owner only); the runtime role no
--      longer has a policy to insert actor-less audit rows for these actions.
--   6. Indexes on the foreign keys the retention phase will walk.

-- ---------------------------------------------------------------------------------------------
-- Identity of a report is per AGENT
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.config_collections ALTER COLUMN agent_instance_id SET NOT NULL;
ALTER TABLE tarantula.config_collections DROP CONSTRAINT config_collections_organization_id_report_id_key;
ALTER TABLE tarantula.config_collections
    ADD CONSTRAINT config_collections_report_per_agent UNIQUE (organization_id, agent_instance_id, report_id);

-- ---------------------------------------------------------------------------------------------
-- Indexes on the foreign keys of retention (and of the purge guard below)
-- ---------------------------------------------------------------------------------------------

CREATE INDEX config_versions_by_raw_artifact ON tarantula.config_versions (organization_id, raw_artifact_id);
CREATE INDEX config_versions_by_normalized_artifact ON tarantula.config_versions (organization_id, normalized_artifact_id);
CREATE INDEX config_versions_by_sanitized_artifact ON tarantula.config_versions (organization_id, sanitized_artifact_id);
CREATE INDEX config_versions_by_previous ON tarantula.config_versions (organization_id, previous_version_id)
    WHERE previous_version_id IS NOT NULL;
CREATE INDEX config_collections_by_version ON tarantula.config_collections (organization_id, version_id)
    WHERE version_id IS NOT NULL;
CREATE INDEX config_artifacts_by_asset ON tarantula.config_artifacts (organization_id, asset_id)
    WHERE asset_id IS NOT NULL;
CREATE INDEX artifact_upload_tickets_by_asset ON tarantula.artifact_upload_tickets (organization_id, asset_id)
    WHERE asset_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- Audit: only the owner (the routine below) writes these two actions
-- ---------------------------------------------------------------------------------------------

DROP POLICY audit_events_insert_config_ingest ON tarantula.audit_events;
CREATE POLICY audit_events_config_ingest_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND ((action = 'config.version_created' AND outcome = 'completed')
            OR (action = 'config.collection_failed' AND outcome = 'failed'))
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

-- ---------------------------------------------------------------------------------------------
-- The AGENT of an event receipt (the consumer path has no session: the receipt is the evidence)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.collection_event_agent(p_organization_id text, p_event_id_hex text)
RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT receipt.agent_instance_id
    FROM tarantula.agent_event_receipts receipt
    WHERE p_organization_id = tarantula.current_organization_id()
        AND receipt.organization_id = p_organization_id
        AND p_event_id_hex ~ '^[0-9a-f]{32}$'
        AND receipt.event_id = decode(p_event_id_hex, 'hex')
$$;
REVOKE ALL ON FUNCTION tarantula.collection_event_agent(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.collection_event_agent(text, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Purge of deleted assets: history blocks the asset, not the batch
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.purge_deleted_assets(batch_size integer DEFAULT 500) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    retention_days integer;
    cutoff timestamptz;
    candidate record;
    organizations text[] := '{}';
    assets text[] := '{}';
    purged bigint := 0;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid purge batch size' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT settings.asset_purge_after_days INTO retention_days
    FROM tarantula.inventory_settings settings WHERE settings.singleton;
    IF retention_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    -- A fixed number of seconds: calendar days would shift with the session time zone.
    cutoff := clock_timestamp() - make_interval(secs => retention_days::double precision * 86400);

    -- An asset with configuration history (collections, versions, projection, facts, artifacts or
    -- upload tickets) stays: those rows reference it without cascade and leave only by retention
    -- (03-T16). Skipping it keeps one such asset from failing the purge of every other one.
    FOR candidate IN
        SELECT asset.organization_id, asset.id
        FROM tarantula.assets asset
        WHERE asset.deleted_at IS NOT NULL AND asset.deleted_at <= cutoff
            AND NOT EXISTS (SELECT 1 FROM tarantula.asset_configuration_state kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_collections kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.asset_facts kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_artifacts kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.artifact_upload_tickets kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
        ORDER BY asset.deleted_at, asset.id
        LIMIT batch_size
        FOR UPDATE OF asset SKIP LOCKED
    LOOP
        organizations := organizations || candidate.organization_id;
        assets := assets || candidate.id;
    END LOOP;

    IF cardinality(assets) > 0 THEN
        DELETE FROM tarantula.agent_status_schedules schedule
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE schedule.organization_id = picked.organization_id AND schedule.asset_id = picked.asset_id;
        DELETE FROM tarantula.agent_asset_status_events status_event
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE status_event.organization_id = picked.organization_id AND status_event.asset_id = picked.asset_id;
        WITH gone AS (
            DELETE FROM tarantula.assets asset
            USING unnest(organizations, assets) AS picked(organization_id, asset_id)
            WHERE asset.organization_id = picked.organization_id AND asset.id = picked.asset_id
                AND asset.deleted_at IS NOT NULL
            RETURNING asset.organization_id, asset.id, asset.deleted_at
        ), audited AS (
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            SELECT NULL, gone.organization_id, 'asset.purged', 'completed', gen_random_uuid()::text,
                   jsonb_build_object('asset_id', gone.id,
                                      'deleted_at_unix_seconds', floor(extract(epoch FROM gone.deleted_at))::bigint,
                                      'retention_days', retention_days)
            FROM gone
            RETURNING 1
        )
        SELECT count(*) INTO purged FROM gone;
    END IF;

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN purged;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The ingestion routine (same signature and result as 0150). Error codes: PTA01 AGENT identity or
-- its binding to the organization inactive; PTA03 asset not in the organization; PTA20 the
-- transaction's organization context is not the organization of the report; PTA23 an artifact the
-- new version needs is not committed yet (retryable); PTA24 unknown device model; PTA25 the report
-- id of this AGENT was already used with other content (or for another asset); PTA26 the job is
-- not a job of the organization; PTA27 the asset is logically deleted.
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.ingest_config_collection(
    p_organization_id text,
    p_asset_id text,
    p_report_id text,
    p_report_sha256 bytea,
    p_agent_id bytea,
    p_job_id text,
    p_observed_unix bigint,
    p_duration_ms integer,
    p_error_code text,
    p_model_sha256 bytea,
    p_raw_sha256 bytea,
    p_normalized_sha256 bytea,
    p_sanitized_sha256 bytea,
    p_facts jsonb
)
RETURNS TABLE (
    r_collection_id bytea,
    r_outcome text,
    r_version_id bytea,
    r_sequence_number bigint,
    r_late boolean,
    r_replayed boolean,
    r_became_current boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    asset_present boolean;
    asset_deleted boolean;
    job_present boolean;
    state_row tarantula.asset_configuration_state%ROWTYPE;
    prior tarantula.config_collections%ROWTYPE;
    prior_sequence bigint;
    base tarantula.config_versions%ROWTYPE;
    have_base boolean := false;
    base_is_predecessor boolean := false;
    arrival timestamptz := clock_timestamp();
    observed timestamptz;
    clamped boolean := false;
    is_late boolean;
    collection_key bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    version_key bytea;
    version_sequence bigint;
    raw_id bytea; raw_size bigint;
    normalized_id bytea; normalized_size bigint;
    sanitized_id bytea; sanitized_size bigint;
    outcome_text text;
    made_current boolean := false;
    status_text text;
    fact record;
    constraint_name text;
BEGIN
    -- The AGENT is mandatory: it is the identity of the receipt / session, and without it the
    -- binding check below could not run.
    IF p_organization_id IS NULL OR octet_length(convert_to(p_organization_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR p_asset_id IS NULL OR octet_length(convert_to(p_asset_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR p_report_id IS NULL OR p_report_id !~ '^[A-Za-z0-9._:-]{1,128}$'
        OR p_report_sha256 IS NULL OR octet_length(p_report_sha256) <> 32
        OR p_agent_id IS NULL OR octet_length(p_agent_id) <> 16
        OR (p_job_id IS NOT NULL AND p_job_id !~ '^[A-Za-z0-9_-]{1,64}$')
        OR p_observed_unix IS NULL OR p_observed_unix NOT BETWEEN 0 AND 4102444800
        OR (p_duration_ms IS NOT NULL AND p_duration_ms < 0)
        OR (p_error_code IS NOT NULL AND p_error_code !~ '^[a-z][a-z0-9_]{0,47}$') THEN
        RAISE EXCEPTION 'invalid configuration collection report' USING ERRCODE = '22023';
    END IF;
    IF p_error_code IS NULL THEN
        IF p_model_sha256 IS NULL OR octet_length(p_model_sha256) <> 32
            OR p_raw_sha256 IS NULL OR octet_length(p_raw_sha256) <> 32
            OR p_normalized_sha256 IS NULL OR octet_length(p_normalized_sha256) <> 32
            OR p_sanitized_sha256 IS NULL OR octet_length(p_sanitized_sha256) <> 32
            OR p_facts IS NULL OR jsonb_typeof(p_facts) <> 'object'
            OR (SELECT count(*) FROM jsonb_object_keys(p_facts)) > 64
            -- The jsonb text form is up to 1.5x the compact JSON (40 KiB at most in the report).
            OR octet_length(p_facts::text) > 98304 THEN
            RAISE EXCEPTION 'invalid configuration collection report' USING ERRCODE = '22023';
        END IF;
    ELSIF p_model_sha256 IS NOT NULL OR p_raw_sha256 IS NOT NULL OR p_normalized_sha256 IS NOT NULL
        OR p_sanitized_sha256 IS NOT NULL OR (p_facts IS NOT NULL AND p_facts <> '{}'::jsonb) THEN
        RAISE EXCEPTION 'a failed collection carries no content' USING ERRCODE = '22023';
    END IF;
    -- The write follows the transaction's organization context (RLS by transaction): a caller that
    -- forgot to set it, or set another one, is refused.
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the report organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.artifact_agent_bound(p_agent_id, p_organization_id) THEN
        RAISE EXCEPTION 'agent identity or organization binding is inactive' USING ERRCODE = 'PTA01';
    END IF;
    -- The job a report names is a job of this organization (the organization context admits the
    -- read). Which asset and which AGENT hold its lease is not recorded by the job yet: the
    -- executor (03-T13) must bind them, and this check then grows to compare them.
    IF p_job_id IS NOT NULL THEN
        SELECT TRUE INTO job_present FROM tarantula.jobs job
        WHERE job.organization_id = p_organization_id AND job.id = p_job_id;
        IF job_present IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'the job is not a job of the organization' USING ERRCODE = 'PTA26';
        END IF;
    END IF;

    -- Local elevation (the pattern of `issue_artifact_ticket`): `assets` admits only a member acting
    -- as a user or the global administrator, and this routine acts for no user. Raised for the
    -- lookups and the status update below only, keyed by the organization and asset validated above,
    -- and restored to the previous value before any other write.
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT TRUE, asset.deleted_at IS NOT NULL INTO asset_present, asset_deleted
    FROM tarantula.assets asset
    WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF asset_present IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'the asset is not available in the organization' USING ERRCODE = 'PTA03';
    END IF;
    IF asset_deleted THEN
        RAISE EXCEPTION 'the asset is logically deleted' USING ERRCODE = 'PTA27';
    END IF;

    -- One writer per asset: the state row is the lock (two ingestions of the same content, or of a
    -- report and its replay, take turns here).
    INSERT INTO tarantula.asset_configuration_state (organization_id, asset_id)
    VALUES (p_organization_id, p_asset_id) ON CONFLICT (organization_id, asset_id) DO NOTHING;
    SELECT * INTO state_row FROM tarantula.asset_configuration_state state
    WHERE state.organization_id = p_organization_id AND state.asset_id = p_asset_id FOR UPDATE;

    -- Replay: the same report id OF THE SAME AGENT is the same report. (Two assets reporting the
    -- same id at once are serialized by the unique key, not by the lock above: the loser gets 23505,
    -- which the caller maps to the same conflict.)
    SELECT * INTO prior FROM tarantula.config_collections collection
    WHERE collection.organization_id = p_organization_id AND collection.agent_instance_id = p_agent_id
        AND collection.report_id = p_report_id;
    IF FOUND THEN
        IF prior.report_sha256 <> p_report_sha256 OR prior.asset_id <> p_asset_id THEN
            RAISE EXCEPTION 'the report id was already used with other content' USING ERRCODE = 'PTA25';
        END IF;
        SELECT version.sequence_number INTO prior_sequence FROM tarantula.config_versions version
        WHERE version.organization_id = prior.organization_id AND version.id = prior.version_id;
        RETURN QUERY SELECT prior.id, prior.outcome, prior.version_id, prior_sequence, prior.late, TRUE, FALSE;
        RETURN;
    END IF;

    -- A future instant is impossible (the report cannot be older than its own arrival is new): the
    -- ordering uses the arrival, and the row says so.
    observed := to_timestamp(p_observed_unix);
    IF observed > arrival THEN
        observed := arrival;
        clamped := TRUE;
    END IF;
    is_late := state_row.last_attempt_at IS NOT NULL AND observed < state_row.last_attempt_at;

    IF p_error_code IS NOT NULL THEN
        outcome_text := 'failed';
        INSERT INTO tarantula.config_collections (
            id, organization_id, asset_id, report_id, report_sha256, agent_instance_id, job_id, outcome,
            observed_at, observed_clamped, received_at, duration_ms, error_code, late)
        VALUES (collection_key, p_organization_id, p_asset_id, p_report_id, p_report_sha256, p_agent_id,
            p_job_id, outcome_text, observed, clamped, arrival, p_duration_ms, p_error_code, is_late);
        -- The newest attempt by observed time owns the visible status: an older failure arriving late
        -- does not undo a newer success, and an older success does not hide a newer failure.
        UPDATE tarantula.asset_configuration_state state
        SET last_attempt_at = CASE WHEN is_late THEN state.last_attempt_at ELSE observed END,
            last_attempt_ok = CASE WHEN is_late THEN state.last_attempt_ok ELSE FALSE END,
            last_error_code = CASE WHEN is_late THEN state.last_error_code ELSE p_error_code END,
            updated_at = arrival
        WHERE state.organization_id = p_organization_id AND state.asset_id = p_asset_id;
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'config.collection_failed', 'failed', gen_random_uuid()::text,
            jsonb_build_object('asset_id', p_asset_id, 'collection_id', encode(collection_key, 'hex'),
                'error_code', p_error_code, 'late', is_late));
        status_text := CASE
            WHEN p_error_code IN ('auth_failed', 'authentication_failed', 'missing_credential', 'invalid_credential')
                OR p_error_code LIKE 'credential\_%' THEN 'auth_failed'
            ELSE 'collection_failed' END;
    ELSE
        -- The version in force at the observed instant; a report older than every version compares
        -- with the oldest one.
        SELECT * INTO base FROM tarantula.config_versions version
        WHERE version.organization_id = p_organization_id AND version.asset_id = p_asset_id
            AND version.observed_at <= observed
        ORDER BY version.observed_at DESC, version.sequence_number DESC LIMIT 1;
        have_base := FOUND;
        base_is_predecessor := have_base;
        IF NOT have_base THEN
            SELECT * INTO base FROM tarantula.config_versions version
            WHERE version.organization_id = p_organization_id AND version.asset_id = p_asset_id
            ORDER BY version.observed_at, version.sequence_number LIMIT 1;
            have_base := FOUND;
        END IF;

        IF have_base AND base.normalized_sha256 = p_normalized_sha256 THEN
            outcome_text := 'unchanged';
            version_key := base.id;
            version_sequence := base.sequence_number;
        ELSE
            outcome_text := 'changed';
            SELECT artifact.id, artifact.size_bytes INTO raw_id, raw_size FROM tarantula.config_artifacts artifact
            WHERE artifact.organization_id = p_organization_id AND artifact.asset_id = p_asset_id
                AND artifact.representation = 'raw' AND artifact.sha256 = p_raw_sha256 AND artifact.state = 'committed';
            SELECT artifact.id, artifact.size_bytes INTO normalized_id, normalized_size FROM tarantula.config_artifacts artifact
            WHERE artifact.organization_id = p_organization_id AND artifact.asset_id = p_asset_id
                AND artifact.representation = 'normalized' AND artifact.sha256 = p_normalized_sha256 AND artifact.state = 'committed';
            SELECT artifact.id, artifact.size_bytes INTO sanitized_id, sanitized_size FROM tarantula.config_artifacts artifact
            WHERE artifact.organization_id = p_organization_id AND artifact.asset_id = p_asset_id
                AND artifact.representation = 'sanitized' AND artifact.sha256 = p_sanitized_sha256 AND artifact.state = 'committed';
            IF raw_id IS NULL OR normalized_id IS NULL OR sanitized_id IS NULL THEN
                RAISE EXCEPTION 'a representation of the collection is not committed yet' USING ERRCODE = 'PTA23';
            END IF;
            version_key := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
            version_sequence := state_row.next_sequence;
            BEGIN
                INSERT INTO tarantula.config_versions (
                    id, organization_id, asset_id, sequence_number, observed_at, created_at,
                    previous_version_id, device_model_sha256, raw_artifact_id, normalized_artifact_id,
                    sanitized_artifact_id, raw_sha256, normalized_sha256, sanitized_sha256, logical_bytes,
                    created_by_agent)
                VALUES (version_key, p_organization_id, p_asset_id, version_sequence, observed, arrival,
                    CASE WHEN base_is_predecessor THEN base.id ELSE NULL END, p_model_sha256, raw_id,
                    normalized_id, sanitized_id, p_raw_sha256, p_normalized_sha256, p_sanitized_sha256,
                    raw_size + normalized_size + sanitized_size, p_agent_id);
            EXCEPTION WHEN foreign_key_violation THEN
                GET STACKED DIAGNOSTICS constraint_name = CONSTRAINT_NAME;
                IF constraint_name = 'config_versions_device_model_fk' THEN
                    RAISE EXCEPTION 'unknown device model' USING ERRCODE = 'PTA24';
                END IF;
                RAISE;
            END;
            -- The new version becomes current only when nothing newer was collected with success:
            -- a report observed before the freshest successful collection is history, not the
            -- present (A@100, A@500 confirmed, then B@300 arrives: A stays in force). Arrival breaks
            -- the tie at the same instant.
            made_current := state_row.current_version_id IS NULL
                OR state_row.last_collected_at IS NULL
                OR observed >= state_row.last_collected_at;
            UPDATE tarantula.asset_configuration_state state
            SET next_sequence = state.next_sequence + 1,
                versions_count = state.versions_count + 1,
                current_version_id = CASE WHEN made_current THEN version_key ELSE state.current_version_id END,
                current_observed_at = CASE WHEN made_current THEN observed ELSE state.current_observed_at END,
                current_sequence = CASE WHEN made_current THEN version_sequence ELSE state.current_sequence END
            WHERE state.organization_id = p_organization_id AND state.asset_id = p_asset_id;
        END IF;

        INSERT INTO tarantula.config_collections (
            id, organization_id, asset_id, report_id, report_sha256, agent_instance_id, job_id, outcome,
            observed_at, observed_clamped, received_at, duration_ms, version_id, late)
        VALUES (collection_key, p_organization_id, p_asset_id, p_report_id, p_report_sha256, p_agent_id,
            p_job_id, outcome_text, observed, clamped, arrival, p_duration_ms, version_key, is_late);
        UPDATE tarantula.asset_configuration_state state
        SET last_collected_at = GREATEST(state.last_collected_at, observed),
            last_attempt_at = CASE WHEN is_late THEN state.last_attempt_at ELSE observed END,
            last_attempt_ok = CASE WHEN is_late THEN state.last_attempt_ok ELSE TRUE END,
            last_error_code = CASE WHEN is_late THEN state.last_error_code ELSE NULL END,
            updated_at = arrival
        WHERE state.organization_id = p_organization_id AND state.asset_id = p_asset_id;
        IF outcome_text = 'changed' THEN
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'config.version_created', 'completed', gen_random_uuid()::text,
                jsonb_build_object('asset_id', p_asset_id, 'version_id', encode(version_key, 'hex'),
                    'collection_id', encode(collection_key, 'hex'), 'sequence', version_sequence,
                    'late', is_late));
        END IF;

        -- A fact keeps the value observed last; an older report cannot replace a newer observation.
        -- At most 256 distinct names per asset: a faulty AGENT inventing a new name at every report
        -- cannot grow the table (the facts beyond the bound are dropped; the collection is not).
        FOR fact IN SELECT entry.key AS fact_name, entry.value AS fact_value FROM jsonb_each(p_facts) entry LOOP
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
        END LOOP;
        status_text := 'reachable';
    END IF;

    -- The observed state of the asset follows the freshest evidence: a failure degrades it (never a
    -- success), a success lifts it. An older observation never replaces a newer one (the asset is
    -- not deleted here: refused above).
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.assets asset
    SET observed_status = status_text, observed_status_at = observed
    WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id
        AND asset.status <> 'decommissioned'
        AND (asset.observed_status_at IS NULL OR asset.observed_status_at <= observed);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);

    RETURN QUERY SELECT collection_key, outcome_text, version_key, version_sequence, is_late, FALSE, made_current;
END
$$;
