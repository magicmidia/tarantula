-- 03-T3: registry of device models (`tarantula.model/v1`, crate tarantula-device-model).
--   * Models belong to the INSTALLATION, not to an organization: any authenticated session reads
--     (policy `runtime_session_context_matches()`); only the console login (`tarantula_recovery`,
--     through the SECURITY DEFINER routines below) writes. The runtime role has SELECT and nothing else.
--   * A published model is immutable: rows are keyed by the SHA-256 of the canonical bytes, the
--     hash is checked by a CHECK against the stored bytes, and UPDATE/DELETE/TRUNCATE are refused
--     by triggers for every role the application uses (the runtime login, the console login and
--     the routines below, which run as the owner). Whoever holds the maintenance credential (the
--     owner or a superuser) can still disable a trigger: the guarantee is against the application
--     roles, and the hash CHECK plus `Published::open` expose tampering. The same hash is
--     idempotent; the same model id with other bytes is the next version; nothing is overwritten.
--   * Evidence (persona, image digest, result hash) is its own append-only table. Maturity per
--     entry starts as declared in the document and may only become `validated_*` through an
--     evidence of the matching kind that passed (DEC-016/017: no compatibility without evidence).

CREATE TABLE tarantula.device_models (
    model_sha256 bytea PRIMARY KEY CHECK (octet_length(model_sha256) = 32),
    model_id text NOT NULL CHECK (model_id ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    version integer NOT NULL CHECK (version > 0),
    schema text NOT NULL CHECK (schema = 'tarantula.model/v1'),
    canonical bytea NOT NULL CHECK (octet_length(canonical) BETWEEN 2 AND 262144),
    title text CHECK (title IS NULL OR (char_length(title) BETWEEN 1 AND 120 AND title !~ '[[:cntrl:]]')),
    vendor text NOT NULL CHECK (char_length(vendor) BETWEEN 1 AND 64 AND vendor !~ '[[:cntrl:]]'),
    platform text NOT NULL CHECK (char_length(platform) BETWEEN 1 AND 64 AND platform !~ '[[:cntrl:]]'),
    family text NOT NULL CHECK (char_length(family) BETWEEN 1 AND 64 AND family !~ '[[:cntrl:]]'),
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT device_models_hash_matches_content CHECK (model_sha256 = sha256(canonical)),
    CONSTRAINT device_models_version_key UNIQUE (model_id, version)
);

CREATE TABLE tarantula.device_model_maturity (
    model_sha256 bytea NOT NULL REFERENCES tarantula.device_models(model_sha256),
    entry text NOT NULL CHECK (entry ~ '^(ssh|telnet|rest|snmp)(/[a-z]+\.[a-z]+)?$'),
    state text NOT NULL CHECK (state IN ('required', 'in_development', 'validated_simulator',
        'validated_device', 'known_failure', 'not_applicable')),
    evidence_id bigint,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (model_sha256, entry),
    CONSTRAINT device_model_maturity_validated_needs_evidence CHECK (
        state NOT IN ('validated_simulator', 'validated_device') OR evidence_id IS NOT NULL)
);

CREATE TABLE tarantula.device_model_evidence (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    model_sha256 bytea NOT NULL,
    entry text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('simulator', 'device')),
    persona text NOT NULL CHECK (char_length(persona) BETWEEN 1 AND 120 AND persona !~ '[[:cntrl:]]'),
    -- Container image digest of the simulator (SHA-256); a physical device has none.
    image_digest bytea CHECK (image_digest IS NULL OR octet_length(image_digest) = 32),
    -- SHA-256 of the evidence result (the sanitized run record kept with the laboratory evidence).
    result_sha256 bytea NOT NULL CHECK (octet_length(result_sha256) = 32),
    outcome text NOT NULL CHECK (outcome IN ('passed', 'failed')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT device_model_evidence_kind_digest CHECK ((kind = 'simulator') = (image_digest IS NOT NULL)),
    FOREIGN KEY (model_sha256, entry) REFERENCES tarantula.device_model_maturity(model_sha256, entry)
);
CREATE INDEX device_model_evidence_by_entry ON tarantula.device_model_evidence (model_sha256, entry);

ALTER TABLE tarantula.device_model_maturity
    ADD CONSTRAINT device_model_maturity_evidence_fkey
    FOREIGN KEY (evidence_id) REFERENCES tarantula.device_model_evidence(id);

CREATE INDEX device_models_by_identity ON tarantula.device_models (model_id, version DESC);

-- ---- guards -------------------------------------------------------------------------------------

-- A published model and an evidence are never rewritten by the application roles or the routines
-- (the owner's maintenance credential could still disable these triggers; see the header).
CREATE FUNCTION tarantula.refuse_device_model_rewrite() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'published device models and their evidence are immutable' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER device_models_immutable BEFORE UPDATE OR DELETE ON tarantula.device_models
    FOR EACH ROW EXECUTE FUNCTION tarantula.refuse_device_model_rewrite();
CREATE TRIGGER device_models_no_truncate BEFORE TRUNCATE ON tarantula.device_models
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.refuse_device_model_rewrite();
CREATE TRIGGER device_model_evidence_immutable BEFORE UPDATE OR DELETE ON tarantula.device_model_evidence
    FOR EACH ROW EXECUTE FUNCTION tarantula.refuse_device_model_rewrite();
CREATE TRIGGER device_model_evidence_no_truncate BEFORE TRUNCATE ON tarantula.device_model_evidence
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.refuse_device_model_rewrite();
CREATE TRIGGER device_model_maturity_no_delete BEFORE DELETE ON tarantula.device_model_maturity
    FOR EACH ROW EXECUTE FUNCTION tarantula.refuse_device_model_rewrite();
CREATE TRIGGER device_model_maturity_no_truncate BEFORE TRUNCATE ON tarantula.device_model_maturity
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.refuse_device_model_rewrite();

-- A maturity row names its model and entry for good; `validated_*` needs a PASSED evidence of the
-- matching kind recorded for that very model and entry. Any other evidence reference must at least
-- belong to the same model and entry.
CREATE FUNCTION tarantula.guard_device_model_maturity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.model_sha256 IS DISTINCT FROM OLD.model_sha256
                             OR NEW.entry IS DISTINCT FROM OLD.entry) THEN
        RAISE EXCEPTION 'the model and entry of a maturity row cannot change' USING ERRCODE = '42501';
    END IF;
    IF NEW.state IN ('validated_simulator', 'validated_device') THEN
        IF NOT EXISTS (
            SELECT 1 FROM tarantula.device_model_evidence evidence
            WHERE evidence.id = NEW.evidence_id
              AND evidence.model_sha256 = NEW.model_sha256
              AND evidence.entry = NEW.entry
              AND evidence.outcome = 'passed'
              AND evidence.kind = CASE NEW.state WHEN 'validated_simulator' THEN 'simulator' ELSE 'device' END
        ) THEN
            RAISE EXCEPTION 'maturity % needs a passed evidence of the matching kind for this entry', NEW.state
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.evidence_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM tarantula.device_model_evidence evidence
        WHERE evidence.id = NEW.evidence_id
          AND evidence.model_sha256 = NEW.model_sha256 AND evidence.entry = NEW.entry
    ) THEN
        RAISE EXCEPTION 'the evidence belongs to another model or entry' USING ERRCODE = '23514';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER device_model_maturity_guard BEFORE INSERT OR UPDATE ON tarantula.device_model_maturity
    FOR EACH ROW EXECUTE FUNCTION tarantula.guard_device_model_maturity();

-- ---- row-level security -------------------------------------------------------------------------

ALTER TABLE tarantula.device_models ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.device_models FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.device_model_maturity ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.device_model_maturity FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.device_model_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.device_model_evidence FORCE ROW LEVEL SECURITY;

-- Any live session reads (installation-wide catalog); nothing else reaches the rows but the owner's
-- routines. There is no UPDATE or DELETE policy on models and evidence.
CREATE POLICY device_models_read ON tarantula.device_models FOR SELECT TO tarantula_runtime
    USING (tarantula.runtime_session_context_matches());
CREATE POLICY device_models_owner_read ON tarantula.device_models FOR SELECT
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.device_models'::regclass));
CREATE POLICY device_models_owner_insert ON tarantula.device_models FOR INSERT
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.device_models'::regclass));

CREATE POLICY device_model_maturity_read ON tarantula.device_model_maturity FOR SELECT TO tarantula_runtime
    USING (tarantula.runtime_session_context_matches());
CREATE POLICY device_model_maturity_owner ON tarantula.device_model_maturity
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.device_model_maturity'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.device_model_maturity'::regclass));

CREATE POLICY device_model_evidence_read ON tarantula.device_model_evidence FOR SELECT TO tarantula_runtime
    USING (tarantula.runtime_session_context_matches());
CREATE POLICY device_model_evidence_owner_read ON tarantula.device_model_evidence FOR SELECT
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.device_model_evidence'::regclass));
CREATE POLICY device_model_evidence_owner_insert ON tarantula.device_model_evidence FOR INSERT
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.device_model_evidence'::regclass));

REVOKE ALL ON tarantula.device_models, tarantula.device_model_maturity, tarantula.device_model_evidence
    FROM PUBLIC, tarantula_runtime, tarantula_recovery;
GRANT SELECT ON tarantula.device_models, tarantula.device_model_maturity, tarantula.device_model_evidence
    TO tarantula_runtime;

-- Audit rows written by the model routines (no user actor: the console).
CREATE POLICY audit_events_device_models ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('model.published', 'model.evidence_attached', 'model.maturity_changed')
        AND outcome = 'completed'
    );

-- ---- console routines ---------------------------------------------------------------------------

-- Publishes canonical bytes. The caller (`tarantula-server models publish`) validated the model
-- with the crate; here the database re-checks what it can: the hash of the bytes (and the one the
-- caller expects), that they are JSON of the right schema, flat (no `extends`) and identified.
-- Same hash: nothing changes (created = false). New bytes for a known id: next version.
CREATE FUNCTION tarantula.publish_device_model_console(p_canonical bytea, p_expected_sha256 bytea)
RETURNS TABLE(model_sha256 bytea, model_id text, version integer, created boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    v_hash bytea;
    v_doc jsonb;
    v_id text;
    v_existing_id text;
    v_existing_version integer;
    v_version integer;
    v_entry record;
BEGIN
    IF p_canonical IS NULL OR octet_length(p_canonical) NOT BETWEEN 2 AND 262144 THEN
        RAISE EXCEPTION 'invalid device model size' USING ERRCODE = '22023';
    END IF;
    v_hash := sha256(p_canonical);
    IF p_expected_sha256 IS NOT NULL AND p_expected_sha256 IS DISTINCT FROM v_hash THEN
        RAISE EXCEPTION 'device model hash mismatch' USING ERRCODE = '22023';
    END IF;
    BEGIN
        v_doc := convert_from(p_canonical, 'UTF8')::jsonb;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'device model is not UTF-8 JSON' USING ERRCODE = '22023';
    END;
    IF jsonb_typeof(v_doc) <> 'object'
       OR v_doc->>'schema' IS DISTINCT FROM 'tarantula.model/v1'
       OR v_doc ? 'extends'
       OR v_doc#>>'{identity,vendor}' IS NULL
       OR v_doc#>>'{identity,platform}' IS NULL
       OR v_doc#>>'{identity,family}' IS NULL THEN
        RAISE EXCEPTION 'device model is not a flat tarantula.model/v1 document' USING ERRCODE = '22023';
    END IF;
    v_id := v_doc->>'id';
    IF v_id IS NULL OR v_id !~ '^[a-z0-9][a-z0-9._-]{0,62}$' THEN
        RAISE EXCEPTION 'invalid device model id' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:device-model:' || v_id, 0));
    SELECT m.model_id, m.version INTO v_existing_id, v_existing_version
    FROM tarantula.device_models m WHERE m.model_sha256 = v_hash;
    IF FOUND THEN
        RETURN QUERY SELECT v_hash, v_existing_id, v_existing_version, false;
        RETURN;
    END IF;

    SELECT COALESCE(max(m.version), 0) + 1 INTO v_version
    FROM tarantula.device_models m WHERE m.model_id = v_id;
    INSERT INTO tarantula.device_models
        (model_sha256, model_id, version, schema, canonical, title, vendor, platform, family)
    VALUES (v_hash, v_id, v_version, 'tarantula.model/v1', p_canonical, v_doc->>'title',
            v_doc#>>'{identity,vendor}', v_doc#>>'{identity,platform}', v_doc#>>'{identity,family}');

    -- The declared maturity is the starting point; `validated_*` cannot be declared.
    FOR v_entry IN SELECT e.key AS entry, e.value AS state FROM jsonb_each_text(COALESCE(v_doc->'maturity', '{}'::jsonb)) e LOOP
        IF v_entry.state NOT IN ('required', 'in_development', 'known_failure', 'not_applicable') THEN
            RAISE EXCEPTION 'a document cannot declare maturity %', v_entry.state USING ERRCODE = '22023';
        END IF;
        INSERT INTO tarantula.device_model_maturity (model_sha256, entry, state)
        VALUES (v_hash, v_entry.entry, v_entry.state);
    END LOOP;

    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, NULL, 'model.published', 'completed', gen_random_uuid()::text,
            jsonb_build_object('actor', 'console', 'model_id', v_id, 'version', v_version,
                               'model_sha256', encode(v_hash, 'hex')));
    RETURN QUERY SELECT v_hash, v_id, v_version, true;
END
$$;

-- Appends an evidence for an entry that the model declared. It does not change the maturity.
CREATE FUNCTION tarantula.attach_device_model_evidence_console(
    p_model_sha256 bytea, p_entry text, p_kind text, p_persona text,
    p_image_digest bytea, p_result_sha256 bytea, p_outcome text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_id bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tarantula.device_model_maturity m
                   WHERE m.model_sha256 = p_model_sha256 AND m.entry = p_entry) THEN
        RAISE EXCEPTION 'the model does not declare this entry' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tarantula.device_model_evidence
        (model_sha256, entry, kind, persona, image_digest, result_sha256, outcome)
    VALUES (p_model_sha256, p_entry, p_kind, p_persona, p_image_digest, p_result_sha256, p_outcome)
    RETURNING id INTO v_id;
    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, NULL, 'model.evidence_attached', 'completed', gen_random_uuid()::text,
            jsonb_build_object('actor', 'console', 'model_sha256', encode(p_model_sha256, 'hex'),
                               'entry', p_entry, 'kind', p_kind, 'outcome', p_outcome,
                               'evidence_id', v_id, 'result_sha256', encode(p_result_sha256, 'hex')));
    RETURN v_id;
END
$$;

-- Changes the maturity of one entry. `validated_*` is accepted only with a matching passed
-- evidence (the guard trigger enforces it); lowering the state needs no evidence. Returns whether
-- the state changed.
CREATE FUNCTION tarantula.set_device_model_maturity_console(
    p_model_sha256 bytea, p_entry text, p_state text, p_evidence_id bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_old text;
BEGIN
    SELECT m.state INTO v_old FROM tarantula.device_model_maturity m
    WHERE m.model_sha256 = p_model_sha256 AND m.entry = p_entry FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the model does not declare this entry' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.device_model_maturity m
    SET state = p_state, evidence_id = p_evidence_id
    WHERE m.model_sha256 = p_model_sha256 AND m.entry = p_entry;
    IF v_old = p_state THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, NULL, 'model.maturity_changed', 'completed', gen_random_uuid()::text,
            jsonb_build_object('actor', 'console', 'model_sha256', encode(p_model_sha256, 'hex'),
                               'entry', p_entry, 'from', v_old, 'to', p_state,
                               'evidence_id', p_evidence_id));
    RETURN true;
END
$$;

-- Console reads (the recovery login has no table privilege): a page of versions ordered by
-- (model id, version), and one model by id (latest) or by hash.
CREATE FUNCTION tarantula.list_device_models_console(p_after_id text, p_after_version integer, p_limit integer)
RETURNS TABLE(model_sha256 bytea, model_id text, version integer, title text, vendor text,
              platform text, family text, published_at_unix bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT m.model_sha256, m.model_id, m.version, m.title, m.vendor, m.platform, m.family,
           floor(extract(epoch FROM m.published_at))::bigint
    FROM tarantula.device_models m
    WHERE p_after_id IS NULL OR (m.model_id, m.version) > (p_after_id, p_after_version)
    ORDER BY m.model_id, m.version
    LIMIT LEAST(GREATEST(p_limit, 1), 500)
$$;

CREATE FUNCTION tarantula.latest_device_model_console(p_model_id text)
RETURNS TABLE(model_sha256 bytea, canonical bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT m.model_sha256, m.canonical FROM tarantula.device_models m
    WHERE m.model_id = p_model_id ORDER BY m.version DESC LIMIT 1
$$;

REVOKE ALL ON FUNCTION tarantula.refuse_device_model_rewrite() FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.guard_device_model_maturity() FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.publish_device_model_console(bytea, bytea) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.attach_device_model_evidence_console(bytea, text, text, text, bytea, bytea, text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.set_device_model_maturity_console(bytea, text, text, bigint) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.list_device_models_console(text, integer, integer) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.latest_device_model_console(text) FROM PUBLIC, tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.publish_device_model_console(bytea, bytea) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.attach_device_model_evidence_console(bytea, text, text, text, bytea, bytea, text) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.set_device_model_maturity_console(bytea, text, text, bigint) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.list_device_models_console(text, integer, integer) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.latest_device_model_console(text) TO tarantula_recovery;
