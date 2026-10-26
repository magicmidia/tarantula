-- 03-T12 (DEC-023, DEC-027, DEC-036, DEC-082, REQ-018): ingestion of collection results into
-- collections, configuration versions and observed facts.
--
--   * `config_collections`: one row per REPORT received (a successful collection that found nothing
--     new, one that created a version, or a failed one). It is what proves "the backup ran", so a
--     device that has not changed in months still shows fresh collections (REQ-018).
--   * `config_versions`: one row per distinct normalized content, IMMUTABLE, pointing at the three
--     representations (raw, normalized, sanitized) already committed in `config_artifacts`. An
--     identical collection (same normalized SHA-256 as the version in force at the observed
--     instant) creates NO version.
--   * `asset_configuration_state`: the projection of one asset (current version, freshness, last
--     attempt). It never moves backwards: a late arrival (observed before the newest recorded one)
--     is stored but cannot replace the current version, the freshness or the last-attempt status;
--     a trigger refuses any statement that would (defense in depth over the routine).
--   * `asset_facts`: the latest observed value of each named fact (model, firmware, interfaces,
--     neighbors...) with the instant it was observed. Never moves backwards either.
--
-- Every table is written only by `ingest_config_collection` (SECURITY DEFINER, the owner policy
-- admits it); the runtime only SELECTs inside its organization context, exactly like
-- `config_artifacts`. Row security is FORCED on all of them. Sizes (`logical_bytes`) and the
-- (organization, created_at / received_at) indexes are the inputs of the retention phase
-- (03-T16); no retention is implemented here.

CREATE TABLE tarantula.asset_configuration_state (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    -- Monotone stamp handed to the next version (arrival order; the history is ordered by
    -- observed time, then by this).
    next_sequence bigint NOT NULL DEFAULT 1 CHECK (next_sequence >= 1),
    current_version_id bytea,
    current_observed_at timestamptz,
    current_sequence bigint,
    versions_count bigint NOT NULL DEFAULT 0 CHECK (versions_count >= 0),
    -- Freshness: the newest observed instant of a SUCCESSFUL collection (changed or not).
    last_collected_at timestamptz,
    -- The freshest attempt by observed time, and how it ended.
    last_attempt_at timestamptz,
    last_attempt_ok boolean,
    last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, asset_id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    CONSTRAINT config_state_current_complete CHECK (
        (current_version_id IS NULL) = (current_observed_at IS NULL)
        AND (current_version_id IS NULL) = (current_sequence IS NULL)),
    CONSTRAINT config_state_attempt_complete CHECK (
        (last_attempt_at IS NULL) = (last_attempt_ok IS NULL)
        AND (last_attempt_ok IS NULL OR last_attempt_ok = (last_error_code IS NULL)))
);

CREATE TABLE tarantula.config_versions (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    sequence_number bigint NOT NULL CHECK (sequence_number > 0),
    -- When the collection was observed (never later than its arrival: a future instant is clamped).
    observed_at timestamptz NOT NULL,
    -- Central confirmation instant (DEC-027: the age of a version counts from here).
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- The version in force at `observed_at` when this one was recorded (NULL: the first one).
    previous_version_id bytea,
    device_model_sha256 bytea NOT NULL CHECK (octet_length(device_model_sha256) = 32)
        CONSTRAINT config_versions_device_model_fk REFERENCES tarantula.device_models (model_sha256),
    raw_artifact_id bytea NOT NULL,
    normalized_artifact_id bytea NOT NULL,
    sanitized_artifact_id bytea NOT NULL,
    -- Only administrators may learn the raw and normalized hashes (the hash of a low-entropy
    -- configuration confirms a guess, B7 of 03-T11): the API shows them to nobody else.
    raw_sha256 bytea NOT NULL CHECK (octet_length(raw_sha256) = 32),
    normalized_sha256 bytea NOT NULL CHECK (octet_length(normalized_sha256) = 32),
    sanitized_sha256 bytea NOT NULL CHECK (octet_length(sanitized_sha256) = 32),
    -- Sum of the sizes of the three representations: a LOGICAL estimate for the retention phase
    -- (artifacts are deduplicated, so it is not disk usage).
    logical_bytes bigint NOT NULL CHECK (logical_bytes > 0),
    created_by_agent bytea REFERENCES tarantula.agent_identities (agent_instance_id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    FOREIGN KEY (organization_id, raw_artifact_id) REFERENCES tarantula.config_artifacts (organization_id, id),
    FOREIGN KEY (organization_id, normalized_artifact_id) REFERENCES tarantula.config_artifacts (organization_id, id),
    FOREIGN KEY (organization_id, sanitized_artifact_id) REFERENCES tarantula.config_artifacts (organization_id, id),
    FOREIGN KEY (organization_id, previous_version_id) REFERENCES tarantula.config_versions (organization_id, id),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, asset_id, sequence_number)
);
CREATE INDEX config_versions_by_asset
    ON tarantula.config_versions (organization_id, asset_id, observed_at DESC, sequence_number DESC);
CREATE INDEX config_versions_by_age ON tarantula.config_versions (organization_id, created_at);

ALTER TABLE tarantula.asset_configuration_state
    ADD FOREIGN KEY (organization_id, current_version_id)
        REFERENCES tarantula.config_versions (organization_id, id);

CREATE TABLE tarantula.config_collections (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    -- Identity of the REPORT (event id of the AGENT, or "<job>:<attempt>"): the same id is the same
    -- report. `report_sha256` is the digest of its whole content: the same id with other content is
    -- a conflict, never a second effect.
    report_id text NOT NULL CHECK (char_length(report_id) BETWEEN 1 AND 128 AND report_id ~ '^[A-Za-z0-9._:-]+$'),
    report_sha256 bytea NOT NULL CHECK (octet_length(report_sha256) = 32),
    agent_instance_id bytea REFERENCES tarantula.agent_identities (agent_instance_id),
    job_id text CHECK (job_id IS NULL OR (char_length(job_id) BETWEEN 1 AND 64 AND job_id ~ '^[A-Za-z0-9_-]+$')),
    outcome text NOT NULL CHECK (outcome IN ('changed', 'unchanged', 'failed')),
    observed_at timestamptz NOT NULL,
    -- The AGENT reported an instant later than the arrival (a wrong clock): ordering used the arrival.
    observed_clamped boolean NOT NULL DEFAULT false,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    duration_ms integer CHECK (duration_ms IS NULL OR duration_ms >= 0),
    -- The version this collection created (changed) or confirmed (unchanged); NULL when it failed.
    version_id bytea,
    error_code text CHECK (error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    -- Observed before the newest attempt already recorded for the asset.
    late boolean NOT NULL DEFAULT false,
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    FOREIGN KEY (organization_id, version_id) REFERENCES tarantula.config_versions (organization_id, id),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, report_id),
    CONSTRAINT config_collections_shape CHECK (
        (outcome = 'failed') = (error_code IS NOT NULL) AND (outcome = 'failed') = (version_id IS NULL))
);
CREATE INDEX config_collections_by_asset
    ON tarantula.config_collections (organization_id, asset_id, observed_at DESC, id);
CREATE INDEX config_collections_by_age ON tarantula.config_collections (organization_id, received_at);

CREATE TABLE tarantula.asset_facts (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_.]{0,63}$'),
    value jsonb NOT NULL CHECK (octet_length(value::text) <= 32768),
    observed_at timestamptz NOT NULL,
    -- Informational (no foreign key): unchanged collections may be pruned before their facts.
    collection_id bytea NOT NULL CHECK (octet_length(collection_id) = 16),
    PRIMARY KEY (organization_id, asset_id, name),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id)
);

-- ---------------------------------------------------------------------------------------------
-- Guards
-- ---------------------------------------------------------------------------------------------

-- Versions and collections are history: they are never rewritten. (Deletion by retention, 03-T16,
-- replaces these guards in its own migration; until then nothing removes them.)
CREATE FUNCTION tarantula.config_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'configuration history is immutable' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER config_versions_guard BEFORE UPDATE OR DELETE ON tarantula.config_versions
    FOR EACH ROW EXECUTE FUNCTION tarantula.config_history_guard();
CREATE TRIGGER config_collections_guard BEFORE UPDATE ON tarantula.config_collections
    FOR EACH ROW EXECUTE FUNCTION tarantula.config_history_guard();

-- The projection never goes backwards, whatever statement tries it (the routine orders by observed
-- time; this is the net under it).
CREATE FUNCTION tarantula.asset_configuration_state_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.organization_id <> OLD.organization_id OR NEW.asset_id <> OLD.asset_id THEN
        RAISE EXCEPTION 'the identity of the configuration state is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.current_version_id IS NOT NULL AND (
        NEW.current_observed_at IS NULL
        OR (NEW.current_observed_at, NEW.current_sequence) < (OLD.current_observed_at, OLD.current_sequence)) THEN
        RAISE EXCEPTION 'the current configuration version never goes backwards' USING ERRCODE = '42501';
    END IF;
    IF NEW.next_sequence < OLD.next_sequence OR NEW.versions_count < OLD.versions_count
        OR (OLD.last_collected_at IS NOT NULL AND (NEW.last_collected_at IS NULL OR NEW.last_collected_at < OLD.last_collected_at))
        OR (OLD.last_attempt_at IS NOT NULL AND (NEW.last_attempt_at IS NULL OR NEW.last_attempt_at < OLD.last_attempt_at)) THEN
        RAISE EXCEPTION 'the configuration state only moves forward' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_configuration_state_guard BEFORE UPDATE ON tarantula.asset_configuration_state
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_configuration_state_guard();

-- ---------------------------------------------------------------------------------------------
-- Row security: FORCED everywhere. The routine runs as the owner (the owner policy admits it);
-- the runtime reads its own organization's rows (the application authorizes the reader first).
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.asset_configuration_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_configuration_state FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_collections ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_collections FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_facts ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_facts FORCE ROW LEVEL SECURITY;

CREATE POLICY asset_configuration_state_owner_role ON tarantula.asset_configuration_state
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_configuration_state'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_configuration_state'::regclass));
CREATE POLICY config_versions_owner_role ON tarantula.config_versions
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_versions'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_versions'::regclass));
CREATE POLICY config_collections_owner_role ON tarantula.config_collections
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_collections'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_collections'::regclass));
CREATE POLICY asset_facts_owner_role ON tarantula.asset_facts
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_facts'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_facts'::regclass));

CREATE POLICY asset_configuration_state_scope ON tarantula.asset_configuration_state FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY config_versions_scope ON tarantula.config_versions FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY config_collections_scope ON tarantula.config_collections FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY asset_facts_scope ON tarantula.asset_facts FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());

REVOKE ALL ON tarantula.asset_configuration_state, tarantula.config_versions,
    tarantula.config_collections, tarantula.asset_facts FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.asset_configuration_state, tarantula.config_versions,
    tarantula.config_collections, tarantula.asset_facts TO tarantula_runtime;

-- The two audit events of ingestion have no human actor (the AGENT reported, the SERVER recorded):
-- the NULL actor is admitted for exactly these actions and the outcome each is recorded with, in
-- the organization of the context (the same shape as the messaging policy of 0090).
CREATE POLICY audit_events_insert_config_ingest ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND (
            (action = 'config.version_created' AND outcome = 'completed')
            OR (action = 'config.collection_failed' AND outcome = 'failed')
        )
    );

-- ---------------------------------------------------------------------------------------------
-- The ingestion routine. Error codes: PTA01 AGENT identity or its binding to the organization
-- inactive; PTA03 asset not in the organization; PTA20 the transaction's organization context is
-- not the organization of the report; PTA23 an artifact the new version needs is not committed
-- yet (retryable: the upload may still be on its way); PTA24 unknown device model; PTA25 the
-- report id was already used with other content.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.ingest_config_collection(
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
    IF p_organization_id IS NULL OR octet_length(convert_to(p_organization_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR p_asset_id IS NULL OR octet_length(convert_to(p_asset_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR p_report_id IS NULL OR p_report_id !~ '^[A-Za-z0-9._:-]{1,128}$'
        OR p_report_sha256 IS NULL OR octet_length(p_report_sha256) <> 32
        OR (p_agent_id IS NOT NULL AND octet_length(p_agent_id) <> 16)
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
    IF p_agent_id IS NOT NULL AND NOT tarantula.artifact_agent_bound(p_agent_id, p_organization_id) THEN
        RAISE EXCEPTION 'agent identity or organization binding is inactive' USING ERRCODE = 'PTA01';
    END IF;

    -- Local elevation (the pattern of `issue_artifact_ticket`): `assets` admits only a member acting
    -- as a user or the global administrator, and this routine acts for no user. Raised for the
    -- lookups and the status update below only, keyed by the organization and asset validated above,
    -- and restored to the previous value before any other write.
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT TRUE INTO asset_present FROM tarantula.assets asset
    WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF asset_present IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'the asset is not available in the organization' USING ERRCODE = 'PTA03';
    END IF;

    -- One writer per asset: the state row is the lock (two ingestions of the same content, or of a
    -- report and its replay, take turns here).
    INSERT INTO tarantula.asset_configuration_state (organization_id, asset_id)
    VALUES (p_organization_id, p_asset_id) ON CONFLICT (organization_id, asset_id) DO NOTHING;
    SELECT * INTO state_row FROM tarantula.asset_configuration_state state
    WHERE state.organization_id = p_organization_id AND state.asset_id = p_asset_id FOR UPDATE;

    -- Replay: the same report id is the same report.
    SELECT * INTO prior FROM tarantula.config_collections collection
    WHERE collection.organization_id = p_organization_id AND collection.report_id = p_report_id;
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
            -- The new version becomes current only when it is the newest by (observed time, arrival).
            made_current := state_row.current_version_id IS NULL
                OR (observed, version_sequence) > (state_row.current_observed_at, state_row.current_sequence);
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
    -- success), a success lifts it. An older observation never replaces a newer one, and a logically
    -- deleted asset keeps its last state (the rule of `apply_agent_asset_status`).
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

REVOKE ALL ON FUNCTION tarantula.ingest_config_collection(text, text, text, bytea, bytea, text, bigint, integer, text, bytea, bytea, bytea, bytea, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.ingest_config_collection(text, text, text, bytea, bytea, text, bigint, integer, text, bytea, bytea, bytea, bytea, jsonb) TO tarantula_runtime;
