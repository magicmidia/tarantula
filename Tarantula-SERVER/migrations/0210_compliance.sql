-- 04-T3 (DEC-015/105/129, CONTRATO-OND-04): evaluation of policies, compliance results and their history.
--
--   * `compliance_results` is the CURRENT state of one rule of one policy on one asset. The row is written
--     only when the fingerprint of the result differs from the CURRENT one (the trigger refuses a rewrite
--     with the same fingerprint), so a re-evaluation with the same inputs changes nothing. There is no
--     per-row "last evaluated" stamp (it would be ~2 000 UPDATE/s at 10 000 assets x 60 rules): the stamp is
--     per (asset, policy) in `compliance_asset_state`, one UPDATE per evaluation.
--   * `compliance_changes` is the IMMUTABLE trail of transitions (from -> to, fingerprints, revision,
--     version). A change is recorded whenever the new fingerprint differs from the CURRENT one. There is NO
--     unique key on the fingerprint: `violation` (fp2) -> `not_applicable` (excepted) -> `violation` with the
--     same version and evidence has fp2 again, and a unique key would swallow the second `violation` (and the
--     alert that follows it would never reopen). Neither the application role nor the owner can change or
--     remove a row (trigger) or truncate the table; retention (365 d, provisional) replaces these guards in
--     its own migration, as 0150 did for the configuration history.
--   * `compliance_daily` is the closed-day aggregate (UTC day, labelled as such): the state at the end of each
--     day, rebuilt from the trail. Immutable once written.
--   * `evaluation_runs` is the batch of one policy revision (publish, schedule, exception expiry): resumable,
--     cancellable between batches, with a lease so that a dead worker's run is taken over.
--   * Publishing (or retiring) a policy creates (cancels) its run by a trigger on `policy_state`, in the SAME
--     transaction as the publication: nothing has to remember to enqueue it, and the publication does not wait
--     for the evaluation.
--
-- The application role only READS these tables (the policy of 0200 decides who: every active member of an
-- active organization, or the global administrator). Every write is a SECURITY DEFINER routine with a fixed
-- search_path and PTA20 (the organization context of the transaction); the consumers have no user session, so
-- the routines read `assets` with the local elevation of the ingestion (0150), restored before any write.
--
-- The writers (`compliance_record`, the run claim/progress/finish, the daily rollup) refuse a context that carries a
-- user (42501): they are the work of the consumer and the worker, never of a session.
--
-- Error codes of the routines: PTA20 context, PTA03 no such asset, PTA31 no such policy/run, PTA32 policy
-- retired, PTA37 never published, PTA41 the revision is no longer the current one, PTA42 the results are not
-- exactly the rules of the revision, PTA43 evaluated_at outside the central clock window, PTA44 a newer
-- evaluation of the pair is already recorded, PTA45 the day is not closed; 22023 malformed arguments.

-- ---------------------------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.compliance_results (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    policy_id text NOT NULL,
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    outcome text NOT NULL CHECK (outcome IN ('compliant', 'violation', 'not_applicable', 'insufficient_data', 'error')),
    severity text NOT NULL CHECK (severity IN ('critical', 'medium', 'low')),
    reason text CHECK (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]{0,47}$'),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    -- Explanation (code + parameters) and the sanitized evidence lines; never a secret, never raw content.
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 4096),
    policy_revision bigint NOT NULL CHECK (policy_revision >= 1),
    config_version_id bytea CHECK (config_version_id IS NULL OR octet_length(config_version_id) = 16),
    -- When this state began (the central instant of the last recorded change).
    since timestamptz NOT NULL,
    PRIMARY KEY (organization_id, asset_id, policy_id, rule_id),
    -- The current state leaves with the asset (retention / purge); the trail stays (no foreign key there).
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id)
);
CREATE INDEX compliance_results_by_policy
    ON tarantula.compliance_results (organization_id, policy_id, policy_revision, asset_id, rule_id);
-- What the sweep of ended exceptions looks for (the few results that still say `excepted`).
CREATE INDEX compliance_results_excepted
    ON tarantula.compliance_results (organization_id, asset_id, policy_id) WHERE reason = 'excepted';

CREATE TABLE tarantula.compliance_asset_state (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    policy_id text NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision >= 1),
    last_evaluated_at timestamptz NOT NULL,
    last_outcome_counts jsonb NOT NULL CHECK (jsonb_typeof(last_outcome_counts) = 'object'),
    PRIMARY KEY (organization_id, asset_id, policy_id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id)
);

CREATE TABLE tarantula.compliance_changes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    -- No foreign key on purpose: the trail outlives a purged asset (within its retention).
    asset_id text NOT NULL CHECK (char_length(asset_id) BETWEEN 1 AND 64),
    policy_id text NOT NULL,
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    -- NULL: the first evaluation of the rule on the asset.
    from_outcome text CHECK (from_outcome IS NULL OR from_outcome IN ('compliant', 'violation', 'not_applicable', 'insufficient_data', 'error')),
    -- `removed`: the rule is no longer in the revision that is evaluated.
    to_outcome text NOT NULL CHECK (to_outcome IN ('compliant', 'violation', 'not_applicable', 'insufficient_data', 'error', 'removed')),
    from_fingerprint bytea CHECK (from_fingerprint IS NULL OR octet_length(from_fingerprint) = 32),
    to_fingerprint bytea CHECK (to_fingerprint IS NULL OR octet_length(to_fingerprint) = 32),
    policy_revision bigint NOT NULL CHECK (policy_revision >= 1),
    config_version_id bytea CHECK (config_version_id IS NULL OR octet_length(config_version_id) = 16),
    severity text NOT NULL CHECK (severity IN ('critical', 'medium', 'low')),
    reason text CHECK (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]{0,47}$'),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    CONSTRAINT compliance_changes_removed_shape CHECK ((to_outcome = 'removed') = (to_fingerprint IS NULL))
);
CREATE INDEX compliance_changes_recent ON tarantula.compliance_changes (organization_id, at DESC, id DESC);
CREATE INDEX compliance_changes_by_pair ON tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, at DESC, id DESC);

CREATE TABLE tarantula.compliance_daily (
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    -- The UTC day (the aggregate is labelled UTC; there is no per-organization time zone in v1).
    day date NOT NULL,
    policy_id text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('critical', 'medium', 'low')),
    outcome text NOT NULL CHECK (outcome IN ('compliant', 'violation', 'not_applicable', 'insufficient_data', 'error')),
    total integer NOT NULL CHECK (total >= 0),
    PRIMARY KEY (organization_id, day, policy_id, severity, outcome),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id)
);

CREATE TABLE tarantula.evaluation_runs (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    policy_id text NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision >= 1),
    trigger text NOT NULL CHECK (trigger IN ('ingest', 'publish', 'schedule', 'exception_expiry')),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'finished', 'cancelled', 'failed')),
    assets_expected bigint CHECK (assets_expected IS NULL OR assets_expected >= 0),
    assets_evaluated bigint NOT NULL DEFAULT 0 CHECK (assets_evaluated >= 0),
    assets_errored bigint NOT NULL DEFAULT 0 CHECK (assets_errored >= 0),
    -- The watchdog of the worker gave up on the asset (3 tries): nothing was recorded for it.
    assets_aborted bigint NOT NULL DEFAULT 0 CHECK (assets_aborted >= 0),
    -- The last asset of the last finished batch (the run resumes after it).
    resume_after text,
    claimed_until timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    cancel_requested boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    CONSTRAINT evaluation_runs_finished_shape CHECK ((status IN ('finished', 'cancelled', 'failed')) = (finished_at IS NOT NULL))
);
CREATE INDEX evaluation_runs_open ON tarantula.evaluation_runs (created_at) WHERE status IN ('pending', 'running');
CREATE INDEX evaluation_runs_by_policy ON tarantula.evaluation_runs (organization_id, policy_id, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Guards (they hold for the owner too)
-- ---------------------------------------------------------------------------------------------

-- The trail and the closed-day aggregate are history: never rewritten, never removed, never truncated.
CREATE FUNCTION tarantula.compliance_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'compliance history is immutable' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER compliance_changes_guard BEFORE UPDATE OR DELETE ON tarantula.compliance_changes
    FOR EACH ROW EXECUTE FUNCTION tarantula.compliance_history_guard();
CREATE TRIGGER compliance_changes_no_truncate BEFORE TRUNCATE ON tarantula.compliance_changes
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.compliance_history_guard();
CREATE TRIGGER compliance_daily_guard BEFORE UPDATE OR DELETE ON tarantula.compliance_daily
    FOR EACH ROW EXECUTE FUNCTION tarantula.compliance_history_guard();
CREATE TRIGGER compliance_daily_no_truncate BEFORE TRUNCATE ON tarantula.compliance_daily
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.compliance_history_guard();
CREATE TRIGGER compliance_results_no_truncate BEFORE TRUNCATE ON tarantula.compliance_results
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.compliance_history_guard();
CREATE TRIGGER compliance_asset_state_no_truncate BEFORE TRUNCATE ON tarantula.compliance_asset_state
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.compliance_history_guard();
CREATE TRIGGER evaluation_runs_no_truncate BEFORE TRUNCATE ON tarantula.evaluation_runs
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.compliance_history_guard();

-- The current state moves only when the result is another one: a rewrite with the same fingerprint is
-- refused (a re-evaluation with the same inputs must not touch the row), and the identity never changes.
CREATE FUNCTION tarantula.compliance_results_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.organization_id <> OLD.organization_id OR NEW.asset_id <> OLD.asset_id
        OR NEW.policy_id <> OLD.policy_id OR NEW.rule_id <> OLD.rule_id THEN
        RAISE EXCEPTION 'the identity of a compliance result never changes' USING ERRCODE = '42501';
    END IF;
    IF NEW.fingerprint = OLD.fingerprint THEN
        RAISE EXCEPTION 'a result with the same fingerprint is not written again' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER compliance_results_guard BEFORE UPDATE ON tarantula.compliance_results
    FOR EACH ROW EXECUTE FUNCTION tarantula.compliance_results_guard();

-- The stamp of an (asset, policy) never goes backwards: a slower worker with older inputs cannot make the
-- state look older (the routine refuses it first, PTA44; this is the net under it).
CREATE FUNCTION tarantula.compliance_asset_state_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.organization_id <> OLD.organization_id OR NEW.asset_id <> OLD.asset_id OR NEW.policy_id <> OLD.policy_id THEN
        RAISE EXCEPTION 'the identity of the compliance state never changes' USING ERRCODE = '42501';
    END IF;
    IF NEW.last_evaluated_at < OLD.last_evaluated_at THEN
        RAISE EXCEPTION 'the evaluation stamp never goes backwards' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER compliance_asset_state_guard BEFORE UPDATE ON tarantula.compliance_asset_state
    FOR EACH ROW EXECUTE FUNCTION tarantula.compliance_asset_state_guard();

-- The only moves of a run: pending -> running -> finished|cancelled|failed, and a dead worker's run goes back
-- to running by a new claim. A final run is final.
CREATE FUNCTION tarantula.evaluation_runs_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'an evaluation run is history and is never removed' USING ERRCODE = '42501';
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.policy_id <> OLD.policy_id
        OR NEW.policy_revision <> OLD.policy_revision OR NEW.trigger <> OLD.trigger THEN
        RAISE EXCEPTION 'the identity of an evaluation run never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.status IN ('finished', 'cancelled', 'failed') THEN
        RAISE EXCEPTION 'a final evaluation run is final' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'running' AND NEW.status = 'pending' THEN
        RAISE EXCEPTION 'a running evaluation run does not go back to pending' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER evaluation_runs_guard BEFORE UPDATE OR DELETE ON tarantula.evaluation_runs
    FOR EACH ROW EXECUTE FUNCTION tarantula.evaluation_runs_guard();

-- Publishing (or retiring) a policy creates (cancels) its evaluation run IN THE SAME TRANSACTION, whoever
-- does it: nothing has to remember to enqueue it, and the publication does not wait for the evaluation. The
-- previous revision stops being evaluated: its pending run is cancelled and its running one is asked to stop
-- (the routine that records refuses a revision that is no longer the current one anyway).
CREATE FUNCTION tarantula.evaluation_on_policy_state() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    instant timestamptz := clock_timestamp();
BEGIN
    IF NEW.status = 'retired' AND OLD.status <> 'retired' THEN
        UPDATE tarantula.evaluation_runs SET status = 'cancelled', finished_at = instant, claimed_until = NULL, cancel_requested = true
        WHERE policy_id = NEW.policy_id AND status = 'pending';
        UPDATE tarantula.evaluation_runs SET cancel_requested = true
        WHERE policy_id = NEW.policy_id AND status = 'running';
    ELSIF NEW.current_revision IS NOT NULL AND NEW.current_revision IS DISTINCT FROM OLD.current_revision THEN
        UPDATE tarantula.evaluation_runs SET status = 'cancelled', finished_at = instant, claimed_until = NULL, cancel_requested = true
        WHERE policy_id = NEW.policy_id AND status = 'pending' AND policy_revision < NEW.current_revision;
        UPDATE tarantula.evaluation_runs SET cancel_requested = true
        WHERE policy_id = NEW.policy_id AND status = 'running' AND policy_revision < NEW.current_revision;
        INSERT INTO tarantula.evaluation_runs (organization_id, policy_id, policy_revision, trigger)
        VALUES (NEW.organization_id, NEW.policy_id, NEW.current_revision, 'publish');
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER evaluation_on_policy_state AFTER UPDATE ON tarantula.policy_state
    FOR EACH ROW EXECUTE FUNCTION tarantula.evaluation_on_policy_state();

REVOKE ALL ON FUNCTION tarantula.compliance_history_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_results_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_asset_state_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_runs_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_on_policy_state() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Row security (FORCE everywhere): reading as the policies (0200); writing only the owner (the routines)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.compliance_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.compliance_results FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.compliance_asset_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.compliance_asset_state FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.compliance_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.compliance_changes FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.compliance_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.compliance_daily FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.evaluation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.evaluation_runs FORCE ROW LEVEL SECURITY;

CREATE POLICY compliance_results_read ON tarantula.compliance_results FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY compliance_asset_state_read ON tarantula.compliance_asset_state FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY compliance_changes_read ON tarantula.compliance_changes FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY compliance_daily_read ON tarantula.compliance_daily FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY evaluation_runs_read ON tarantula.evaluation_runs FOR SELECT USING (tarantula.policy_readable(organization_id));

CREATE POLICY compliance_results_owner_role ON tarantula.compliance_results
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_results'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_results'::regclass));
CREATE POLICY compliance_asset_state_owner_role ON tarantula.compliance_asset_state
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_asset_state'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_asset_state'::regclass));
CREATE POLICY compliance_changes_owner_role ON tarantula.compliance_changes
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_changes'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_changes'::regclass));
CREATE POLICY compliance_daily_owner_role ON tarantula.compliance_daily
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_daily'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.compliance_daily'::regclass));
CREATE POLICY evaluation_runs_owner_role ON tarantula.evaluation_runs
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.evaluation_runs'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.evaluation_runs'::regclass));

REVOKE ALL ON tarantula.compliance_results, tarantula.compliance_asset_state, tarantula.compliance_changes,
    tarantula.compliance_daily, tarantula.evaluation_runs FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.compliance_results, tarantula.compliance_asset_state, tarantula.compliance_changes,
    tarantula.compliance_daily, tarantula.evaluation_runs TO tarantula_runtime;

-- The system audit of a run (no human actor): only the owner, in the organization of the context.
CREATE POLICY audit_events_evaluation_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND action IN ('evaluation.run_started', 'evaluation.run_finished', 'evaluation.run_cancelled')
        AND outcome IN ('completed', 'failed')
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

-- ---------------------------------------------------------------------------------------------
-- Scope: is the asset in the scope of a policy document?
-- ---------------------------------------------------------------------------------------------

-- `{all:true}`, or lists combined by AND between the lists and OR inside each one (the canonical form omits
-- an empty list). An asset whose model is not known (no version yet) is NOT in a scope that names models: it
-- cannot be decided to belong.
CREATE FUNCTION tarantula.compliance_in_scope(p_scope jsonb, p_tags jsonb, p_site_id text, p_model_id text)
RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT COALESCE(p_scope ->> 'all', 'false') = 'true'
        OR (
            (NOT (p_scope ? 'tags_any') OR p_tags ?| ARRAY(SELECT jsonb_array_elements_text(p_scope -> 'tags_any')))
            AND (NOT (p_scope ? 'sites') OR p_site_id = ANY (ARRAY(SELECT jsonb_array_elements_text(p_scope -> 'sites'))))
            AND (NOT (p_scope ? 'models') OR p_model_id = ANY (ARRAY(SELECT jsonb_array_elements_text(p_scope -> 'models'))))
        )
$$;
REVOKE ALL ON FUNCTION tarantula.compliance_in_scope(jsonb, jsonb, text, text) FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Readers for the consumers (no user session): policies, scope and exceptions
-- ---------------------------------------------------------------------------------------------

-- The current published revision of an ACTIVE policy (nothing for a retired or never published one).
CREATE FUNCTION tarantula.compliance_policy_inputs(p_organization_id text, p_policy_id text)
RETURNS TABLE (r_revision bigint, r_canonical bytea, r_sha256 bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    RETURN QUERY
    SELECT revision.revision, revision.canonical, revision.document_sha256
    FROM tarantula.policy_state state
    JOIN tarantula.policy_revisions revision
        ON revision.policy_id = state.policy_id AND revision.revision = state.current_revision AND revision.status = 'published'
    WHERE state.organization_id = p_organization_id AND state.policy_id = p_policy_id AND state.status = 'active';
END
$$;

-- The active policies whose scope contains the asset.
CREATE FUNCTION tarantula.compliance_asset_policies(p_organization_id text, p_asset_id text)
RETURNS TABLE (r_policy_id text, r_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT state.policy_id, state.current_revision
    FROM tarantula.assets asset
    LEFT JOIN LATERAL (
        SELECT dm.model_id
        FROM tarantula.asset_configuration_state cfg
        JOIN tarantula.config_versions version ON version.organization_id = cfg.organization_id AND version.id = cfg.current_version_id
        JOIN tarantula.device_models dm ON dm.model_sha256 = version.device_model_sha256
        WHERE cfg.organization_id = asset.organization_id AND cfg.asset_id = asset.id
    ) AS model ON true
    JOIN tarantula.policy_state state ON state.organization_id = p_organization_id AND state.status = 'active' AND state.current_revision IS NOT NULL
    JOIN tarantula.policy_revisions revision
        ON revision.policy_id = state.policy_id AND revision.revision = state.current_revision AND revision.status = 'published'
    WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id
        AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
        AND tarantula.compliance_in_scope(convert_from(revision.canonical, 'UTF8')::jsonb -> 'scope', asset.tags, asset.site_id, model.model_id)
    ORDER BY state.policy_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- A page (after `p_after`, at most `p_limit`) of the assets in the scope of the CURRENT revision of an active
-- policy, in id order; nothing when `p_revision` is no longer the current one.
CREATE FUNCTION tarantula.compliance_scope_assets(p_organization_id text, p_policy_id text, p_revision bigint, p_after text, p_limit integer)
RETURNS TABLE (r_asset_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    scope jsonb;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid page size' USING ERRCODE = '22023';
    END IF;
    SELECT convert_from(revision.canonical, 'UTF8')::jsonb -> 'scope' INTO scope
    FROM tarantula.policy_state state
    JOIN tarantula.policy_revisions revision
        ON revision.policy_id = state.policy_id AND revision.revision = state.current_revision AND revision.status = 'published'
    WHERE state.organization_id = p_organization_id AND state.policy_id = p_policy_id
        AND state.status = 'active' AND state.current_revision = p_revision;
    IF scope IS NULL THEN
        RETURN;
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT asset.id
    FROM tarantula.assets asset
    LEFT JOIN LATERAL (
        SELECT dm.model_id
        FROM tarantula.asset_configuration_state cfg
        JOIN tarantula.config_versions version ON version.organization_id = cfg.organization_id AND version.id = cfg.current_version_id
        JOIN tarantula.device_models dm ON dm.model_sha256 = version.device_model_sha256
        WHERE cfg.organization_id = asset.organization_id AND cfg.asset_id = asset.id
    ) AS model ON true
    WHERE asset.organization_id = p_organization_id AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
        AND (p_after IS NULL OR asset.id > p_after)
        AND tarantula.compliance_in_scope(scope, asset.tags, asset.site_id, model.model_id)
    ORDER BY asset.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- The exceptions that may still exempt the pair at `p_at`: not revoked and not over.
CREATE FUNCTION tarantula.compliance_exceptions(p_organization_id text, p_policy_id text, p_asset_id text, p_at timestamptz)
RETURNS TABLE (r_id text, r_rule_id text, r_valid_until bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    RETURN QUERY
    SELECT e.id, e.rule_id, floor(extract(epoch FROM e.valid_until))::bigint
    FROM tarantula.policy_exceptions e
    WHERE e.organization_id = p_organization_id AND e.policy_id = p_policy_id AND e.asset_id = p_asset_id
        AND e.revoked_at IS NULL AND e.valid_until > p_at
    ORDER BY e.id;
END
$$;

-- The pairs (asset, policy) whose result still says `excepted` although no exception exempts them any more
-- (it expired or was revoked): the sweep re-evaluates them. Across organizations (the scheduler has no
-- context); only identifiers.
CREATE FUNCTION tarantula.compliance_expired_exceptions(p_limit integer)
RETURNS TABLE (r_organization_id text, r_asset_id text, r_policy_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT DISTINCT result.organization_id, result.asset_id, result.policy_id
    FROM tarantula.compliance_results result
    WHERE result.reason = 'excepted'
        AND NOT EXISTS (
            SELECT 1 FROM tarantula.policy_exceptions e
            WHERE e.organization_id = result.organization_id AND e.policy_id = result.policy_id
                AND e.asset_id = result.asset_id AND e.revoked_at IS NULL AND e.valid_until > clock_timestamp()
                AND (e.rule_id IS NULL OR e.rule_id = result.rule_id))
    ORDER BY result.organization_id, result.asset_id, result.policy_id
    LIMIT LEAST(GREATEST(p_limit, 1), 1000)
$$;

-- ---------------------------------------------------------------------------------------------
-- Recording a result
-- ---------------------------------------------------------------------------------------------

-- `p_results` is an array with EXACTLY one element per rule of the revision: {rule_id, outcome, severity,
-- reason, fingerprint (hex), evidence, config_version_id (hex or null)}. Under the lock of the pair, a rule is
-- written (and its change recorded) only when its fingerprint differs from the CURRENT one; a rule that is no
-- longer in the revision is removed from the current state and the removal is recorded. A re-evaluation with
-- the same inputs writes no row of results and no change (only the stamp of the pair moves).
CREATE FUNCTION tarantula.compliance_record(
    p_organization_id text, p_asset_id text, p_policy_id text, p_revision bigint,
    p_evaluated_at timestamptz, p_results jsonb
) RETURNS TABLE (r_changed integer, r_unchanged integer, r_removed integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    asset_present boolean;
    state_row tarantula.policy_state%ROWTYPE;
    document jsonb;
    rule_ids text[];
    given_ids text[];
    stamp timestamptz;
    item jsonb;
    current_row tarantula.compliance_results%ROWTYPE;
    new_fingerprint bytea;
    new_version bytea;
    changed integer := 0;
    unchanged integer := 0;
    removed integer := 0;
    instant timestamptz := clock_timestamp();
    gone tarantula.compliance_results%ROWTYPE;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- The writers of the engine are the work of the system (the consumer, the worker): a session of a
    -- person never calls them, so nobody can forge a result through the API's own context.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_asset_id IS NULL OR p_policy_id IS NULL OR p_revision IS NULL OR p_revision < 1
        OR p_results IS NULL OR jsonb_typeof(p_results) <> 'array'
        OR jsonb_array_length(p_results) NOT BETWEEN 1 AND 200 THEN
        RAISE EXCEPTION 'invalid compliance results' USING ERRCODE = '22023';
    END IF;
    -- The evaluation instant comes from the central clock (DEC-036): a value far from it is refused.
    IF p_evaluated_at IS NULL OR p_evaluated_at NOT BETWEEN instant - interval '5 minutes' AND instant + interval '1 minute' THEN
        RAISE EXCEPTION 'the evaluation instant is outside the central clock window' USING ERRCODE = 'PTA43';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT TRUE INTO asset_present FROM tarantula.assets asset
    WHERE asset.organization_id = p_organization_id AND asset.id = p_asset_id AND asset.deleted_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF asset_present IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'the asset is not available in the organization' USING ERRCODE = 'PTA03';
    END IF;
    -- One writer per pair: two evaluations of the same (asset, policy) take turns here.
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:compliance:' || p_asset_id || ':' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state state
    WHERE state.organization_id = p_organization_id AND state.policy_id = p_policy_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    IF state_row.current_revision IS DISTINCT FROM p_revision THEN
        RAISE EXCEPTION 'the revision is no longer the current one' USING ERRCODE = 'PTA41';
    END IF;
    SELECT convert_from(revision.canonical, 'UTF8')::jsonb INTO document FROM tarantula.policy_revisions revision
    WHERE revision.policy_id = p_policy_id AND revision.revision = p_revision AND revision.status = 'published';
    SELECT array_agg(rule ->> 'id' ORDER BY rule ->> 'id') INTO rule_ids FROM jsonb_array_elements(document -> 'rules') rule;
    SELECT array_agg(entry ->> 'rule_id' ORDER BY entry ->> 'rule_id') INTO given_ids FROM jsonb_array_elements(p_results) entry;
    IF rule_ids IS DISTINCT FROM given_ids THEN
        RAISE EXCEPTION 'the results are not exactly the rules of the revision' USING ERRCODE = 'PTA42';
    END IF;
    -- A slower worker with older inputs cannot overwrite a newer evaluation of the pair.
    SELECT last_evaluated_at INTO stamp FROM tarantula.compliance_asset_state state
    WHERE state.organization_id = p_organization_id AND state.asset_id = p_asset_id AND state.policy_id = p_policy_id
    FOR UPDATE;
    IF stamp IS NOT NULL AND p_evaluated_at < stamp THEN
        RAISE EXCEPTION 'a newer evaluation of the pair is already recorded' USING ERRCODE = 'PTA44';
    END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(p_results) LOOP
        IF (item ->> 'fingerprint') !~ '^[0-9a-f]{64}$'
            OR (item ->> 'config_version_id' IS NOT NULL AND (item ->> 'config_version_id') !~ '^[0-9a-f]{32}$') THEN
            RAISE EXCEPTION 'invalid compliance result' USING ERRCODE = '22023';
        END IF;
        new_fingerprint := decode(item ->> 'fingerprint', 'hex');
        new_version := CASE WHEN item ->> 'config_version_id' IS NULL THEN NULL ELSE decode(item ->> 'config_version_id', 'hex') END;
        SELECT * INTO current_row FROM tarantula.compliance_results result
        WHERE result.organization_id = p_organization_id AND result.asset_id = p_asset_id
            AND result.policy_id = p_policy_id AND result.rule_id = item ->> 'rule_id'
        FOR UPDATE;
        IF NOT FOUND THEN
            INSERT INTO tarantula.compliance_results (organization_id, asset_id, policy_id, rule_id, outcome, severity, reason,
                fingerprint, evidence, policy_revision, config_version_id, since)
            VALUES (p_organization_id, p_asset_id, p_policy_id, item ->> 'rule_id', item ->> 'outcome', item ->> 'severity',
                item ->> 'reason', new_fingerprint, item -> 'evidence', p_revision, new_version, instant);
            INSERT INTO tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, from_outcome, to_outcome,
                from_fingerprint, to_fingerprint, policy_revision, config_version_id, severity, reason, at)
            VALUES (p_organization_id, p_asset_id, p_policy_id, item ->> 'rule_id', NULL, item ->> 'outcome',
                NULL, new_fingerprint, p_revision, new_version, item ->> 'severity', item ->> 'reason', instant);
            changed := changed + 1;
        ELSIF current_row.fingerprint <> new_fingerprint THEN
            UPDATE tarantula.compliance_results SET outcome = item ->> 'outcome', severity = item ->> 'severity',
                reason = item ->> 'reason', fingerprint = new_fingerprint, evidence = item -> 'evidence',
                policy_revision = p_revision, config_version_id = new_version, since = instant
            WHERE organization_id = p_organization_id AND asset_id = p_asset_id
                AND policy_id = p_policy_id AND rule_id = item ->> 'rule_id';
            INSERT INTO tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, from_outcome, to_outcome,
                from_fingerprint, to_fingerprint, policy_revision, config_version_id, severity, reason, at)
            VALUES (p_organization_id, p_asset_id, p_policy_id, item ->> 'rule_id', current_row.outcome, item ->> 'outcome',
                current_row.fingerprint, new_fingerprint, p_revision, new_version, item ->> 'severity', item ->> 'reason', instant);
            changed := changed + 1;
        ELSE
            unchanged := unchanged + 1;
        END IF;
    END LOOP;

    -- Rules of an older revision that the new one no longer has: removed from the current state, on record.
    FOR gone IN
        SELECT * FROM tarantula.compliance_results result
        WHERE result.organization_id = p_organization_id AND result.asset_id = p_asset_id AND result.policy_id = p_policy_id
            AND NOT (result.rule_id = ANY (rule_ids))
        FOR UPDATE
    LOOP
        INSERT INTO tarantula.compliance_changes (organization_id, asset_id, policy_id, rule_id, from_outcome, to_outcome,
            from_fingerprint, to_fingerprint, policy_revision, config_version_id, severity, reason, at)
        VALUES (p_organization_id, p_asset_id, p_policy_id, gone.rule_id, gone.outcome, 'removed',
            gone.fingerprint, NULL, p_revision, gone.config_version_id, gone.severity, NULL, instant);
        DELETE FROM tarantula.compliance_results
        WHERE organization_id = p_organization_id AND asset_id = p_asset_id AND policy_id = p_policy_id AND rule_id = gone.rule_id;
        removed := removed + 1;
    END LOOP;

    -- One UPDATE per (asset, policy), not per rule.
    INSERT INTO tarantula.compliance_asset_state (organization_id, asset_id, policy_id, policy_revision, last_evaluated_at, last_outcome_counts)
    VALUES (p_organization_id, p_asset_id, p_policy_id, p_revision, p_evaluated_at,
        (SELECT jsonb_object_agg(counted.outcome, counted.total)
         FROM (SELECT entry ->> 'outcome' AS outcome, count(*) AS total FROM jsonb_array_elements(p_results) entry GROUP BY 1) counted))
    ON CONFLICT (organization_id, asset_id, policy_id) DO UPDATE
    SET policy_revision = EXCLUDED.policy_revision, last_evaluated_at = EXCLUDED.last_evaluated_at,
        last_outcome_counts = EXCLUDED.last_outcome_counts;

    RETURN QUERY SELECT changed, unchanged, removed;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Evaluation runs
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.evaluation_audit(p_organization_id text, p_action text, p_outcome text, p_run tarantula.evaluation_runs)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, p_organization_id, p_action, p_outcome, gen_random_uuid()::text,
        jsonb_build_object('run_id', p_run.id, 'policy_id', p_run.policy_id, 'revision', p_run.policy_revision,
            'trigger', p_run.trigger, 'status', p_run.status, 'expected', p_run.assets_expected,
            'evaluated', p_run.assets_evaluated, 'errored', p_run.assets_errored, 'aborted', p_run.assets_aborted))
$$;

-- A run of the CURRENT revision of an active policy for a schedule or an exception expiry (04-T12 calls it);
-- one that is already open for the same revision is returned instead of a second one.
CREATE FUNCTION tarantula.evaluation_run_create(p_organization_id text, p_policy_id text, p_trigger text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
    existing text;
    created text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_trigger IS NULL OR p_trigger NOT IN ('ingest', 'schedule', 'exception_expiry') THEN
        RAISE EXCEPTION 'invalid evaluation trigger' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:evaluation-run:' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state state
    WHERE state.organization_id = p_organization_id AND state.policy_id = p_policy_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    IF state_row.current_revision IS NULL THEN
        RAISE EXCEPTION 'the policy was never published' USING ERRCODE = 'PTA37';
    END IF;
    SELECT run.id INTO existing FROM tarantula.evaluation_runs run
    WHERE run.policy_id = p_policy_id AND run.policy_revision = state_row.current_revision
        AND run.status IN ('pending', 'running') AND NOT run.cancel_requested
    ORDER BY run.created_at LIMIT 1;
    IF existing IS NOT NULL THEN
        RETURN existing;
    END IF;
    INSERT INTO tarantula.evaluation_runs (organization_id, policy_id, policy_revision, trigger)
    VALUES (p_organization_id, p_policy_id, state_row.current_revision, p_trigger)
    RETURNING id INTO created;
    RETURN created;
END
$$;

-- Runs waiting for a worker: pending, or running with an expired lease (its worker died). Across
-- organizations, identifiers only.
CREATE FUNCTION tarantula.evaluation_runs_open(p_limit integer)
RETURNS TABLE (r_organization_id text, r_run_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT run.organization_id, run.id
    FROM tarantula.evaluation_runs run
    WHERE run.status = 'pending' OR (run.status = 'running' AND run.claimed_until < clock_timestamp())
    ORDER BY run.created_at, run.id
    LIMIT LEAST(GREATEST(p_limit, 1), 1000)
$$;

-- Takes a run (nothing when it is taken by someone alive, final, or for a revision that is no longer
-- current: that one is cancelled). The third claim of a run whose worker keeps dying fails it, visibly.
CREATE FUNCTION tarantula.evaluation_run_claim(p_organization_id text, p_run_id text, p_lease_seconds integer)
RETURNS TABLE (r_policy_id text, r_revision bigint, r_resume_after text, r_attempts integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    run tarantula.evaluation_runs%ROWTYPE;
    state_row tarantula.policy_state%ROWTYPE;
    scope jsonb;
    expected bigint;
    prior_global text;
    instant timestamptz := clock_timestamp();
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- The writers of the engine are the work of the system (the consumer, the worker): a session of a
    -- person never calls them, so nobody can forge a result through the API's own context.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 10 AND 3600 THEN
        RAISE EXCEPTION 'invalid lease' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO run FROM tarantula.evaluation_runs r
    WHERE r.id = p_run_id AND r.organization_id = p_organization_id FOR UPDATE SKIP LOCKED;
    IF NOT FOUND OR run.status NOT IN ('pending', 'running')
        OR (run.status = 'running' AND run.claimed_until > instant) THEN
        RETURN;
    END IF;
    SELECT * INTO state_row FROM tarantula.policy_state s WHERE s.policy_id = run.policy_id;
    IF state_row.status <> 'active' OR state_row.current_revision IS DISTINCT FROM run.policy_revision OR run.cancel_requested THEN
        UPDATE tarantula.evaluation_runs SET status = 'cancelled', finished_at = instant, claimed_until = NULL
        WHERE id = run.id RETURNING * INTO run;
        PERFORM tarantula.evaluation_audit(p_organization_id, 'evaluation.run_cancelled', 'completed', run);
        RETURN;
    END IF;
    IF run.attempts >= 3 THEN
        UPDATE tarantula.evaluation_runs SET status = 'failed', finished_at = instant, claimed_until = NULL
        WHERE id = run.id RETURNING * INTO run;
        PERFORM tarantula.evaluation_audit(p_organization_id, 'evaluation.run_finished', 'failed', run);
        RETURN;
    END IF;
    IF run.assets_expected IS NULL THEN
        SELECT convert_from(revision.canonical, 'UTF8')::jsonb -> 'scope' INTO scope
        FROM tarantula.policy_revisions revision
        WHERE revision.policy_id = run.policy_id AND revision.revision = run.policy_revision AND revision.status = 'published';
        prior_global := current_setting('tarantula.global_administrator', true);
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT count(*) INTO expected
        FROM tarantula.assets asset
        LEFT JOIN LATERAL (
            SELECT dm.model_id
            FROM tarantula.asset_configuration_state cfg
            JOIN tarantula.config_versions version ON version.organization_id = cfg.organization_id AND version.id = cfg.current_version_id
            JOIN tarantula.device_models dm ON dm.model_sha256 = version.device_model_sha256
            WHERE cfg.organization_id = asset.organization_id AND cfg.asset_id = asset.id
        ) AS model ON true
        WHERE asset.organization_id = p_organization_id AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
            AND tarantula.compliance_in_scope(scope, asset.tags, asset.site_id, model.model_id);
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    END IF;
    UPDATE tarantula.evaluation_runs
    SET status = 'running', attempts = attempts + 1, claimed_until = instant + make_interval(secs => p_lease_seconds),
        started_at = COALESCE(started_at, instant), assets_expected = COALESCE(assets_expected, expected)
    WHERE id = run.id RETURNING * INTO run;
    IF run.attempts = 1 THEN
        PERFORM tarantula.evaluation_audit(p_organization_id, 'evaluation.run_started', 'completed', run);
    END IF;
    RETURN QUERY SELECT run.policy_id, run.policy_revision, run.resume_after, run.attempts;
END
$$;

-- One finished batch: the counters, the resume point and the lease. False when the run must stop (a
-- cancellation was requested, or it is no longer running): the worker finishes it as cancelled.
CREATE FUNCTION tarantula.evaluation_run_progress(
    p_organization_id text, p_run_id text, p_after text, p_evaluated integer, p_errored integer, p_aborted integer, p_lease_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    run tarantula.evaluation_runs%ROWTYPE;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- The writers of the engine are the work of the system (the consumer, the worker): a session of a
    -- person never calls them, so nobody can forge a result through the API's own context.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_evaluated < 0 OR p_errored < 0 OR p_aborted < 0 OR p_lease_seconds NOT BETWEEN 10 AND 3600 THEN
        RAISE EXCEPTION 'invalid progress' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO run FROM tarantula.evaluation_runs r
    WHERE r.id = p_run_id AND r.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such evaluation run' USING ERRCODE = 'PTA31';
    END IF;
    IF run.status <> 'running' THEN
        RETURN false;
    END IF;
    UPDATE tarantula.evaluation_runs
    SET assets_evaluated = assets_evaluated + p_evaluated, assets_errored = assets_errored + p_errored,
        assets_aborted = assets_aborted + p_aborted, resume_after = p_after,
        claimed_until = clock_timestamp() + make_interval(secs => p_lease_seconds)
    WHERE id = run.id;
    RETURN NOT run.cancel_requested;
END
$$;

CREATE FUNCTION tarantula.evaluation_run_finish(p_organization_id text, p_run_id text, p_status text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    run tarantula.evaluation_runs%ROWTYPE;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- The writers of the engine are the work of the system (the consumer, the worker): a session of a
    -- person never calls them, so nobody can forge a result through the API's own context.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_status IS NULL OR p_status NOT IN ('finished', 'cancelled', 'failed') THEN
        RAISE EXCEPTION 'invalid final status' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.evaluation_runs
    SET status = p_status, finished_at = clock_timestamp(), claimed_until = NULL
    WHERE id = p_run_id AND organization_id = p_organization_id AND status = 'running'
    RETURNING * INTO run;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM tarantula.evaluation_audit(p_organization_id,
        CASE p_status WHEN 'cancelled' THEN 'evaluation.run_cancelled' ELSE 'evaluation.run_finished' END,
        CASE p_status WHEN 'failed' THEN 'failed' ELSE 'completed' END, run);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The closed-day aggregate
-- ---------------------------------------------------------------------------------------------

-- Organizations with a closed day still to aggregate (it has history up to the end of that day and no row).
CREATE FUNCTION tarantula.compliance_daily_candidates(p_day date) RETURNS TABLE (r_organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    -- `organizations` is read with the local elevation of the ingestion (the scheduler is no member); each
    -- organization is probed through the index of its trail, never by a scan of the whole table.
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT organization.id
    FROM tarantula.organizations organization
    WHERE EXISTS (SELECT 1 FROM tarantula.compliance_changes change
                  WHERE change.organization_id = organization.id AND change.at < ((p_day + 1)::timestamp AT TIME ZONE 'UTC'))
        AND NOT EXISTS (SELECT 1 FROM tarantula.compliance_daily daily
                        WHERE daily.organization_id = organization.id AND daily.day = p_day)
    ORDER BY organization.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- The state at the END of the UTC day `p_day` (a closed day: before today in UTC), rebuilt from the trail:
-- the newest change of each (asset, policy, rule) up to that instant, without the removed rules. Rows that
-- exist are never changed (idempotent: a second run inserts nothing).
CREATE FUNCTION tarantula.compliance_daily_rollup(p_organization_id text, p_day date) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    inserted integer;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- The writers of the engine are the work of the system (the consumer, the worker): a session of a
    -- person never calls them, so nobody can forge a result through the API's own context.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'evaluation is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_day IS NULL OR p_day >= (clock_timestamp() AT TIME ZONE 'UTC')::date THEN
        RAISE EXCEPTION 'only a closed day is aggregated' USING ERRCODE = 'PTA45';
    END IF;
    IF EXISTS (SELECT 1 FROM tarantula.compliance_daily daily WHERE daily.organization_id = p_organization_id AND daily.day = p_day) THEN
        RETURN 0;
    END IF;
    WITH last_state AS (
        SELECT DISTINCT ON (change.asset_id, change.policy_id, change.rule_id)
            change.policy_id, change.severity, change.to_outcome
        FROM tarantula.compliance_changes change
        WHERE change.organization_id = p_organization_id AND change.at < ((p_day + 1)::timestamp AT TIME ZONE 'UTC')
        ORDER BY change.asset_id, change.policy_id, change.rule_id, change.at DESC, change.id DESC
    )
    INSERT INTO tarantula.compliance_daily (organization_id, day, policy_id, severity, outcome, total)
    SELECT p_organization_id, p_day, last_state.policy_id, last_state.severity, last_state.to_outcome, count(*)
    FROM last_state
    WHERE last_state.to_outcome <> 'removed'
    GROUP BY last_state.policy_id, last_state.severity, last_state.to_outcome
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    RETURN inserted;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Privileges: the application role calls the routines; nobody else
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON FUNCTION tarantula.compliance_policy_inputs(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_asset_policies(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_scope_assets(text, text, bigint, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_exceptions(text, text, text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_expired_exceptions(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_record(text, text, text, bigint, timestamptz, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_audit(text, text, text, tarantula.evaluation_runs) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_run_create(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_runs_open(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_run_claim(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_run_progress(text, text, text, integer, integer, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.evaluation_run_finish(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_daily_candidates(date) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.compliance_daily_rollup(text, date) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION tarantula.compliance_policy_inputs(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_asset_policies(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_scope_assets(text, text, bigint, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_exceptions(text, text, text, timestamptz) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_expired_exceptions(integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_record(text, text, text, bigint, timestamptz, jsonb) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_run_create(text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_runs_open(integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_run_claim(text, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_run_progress(text, text, text, integer, integer, integer, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.evaluation_run_finish(text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_daily_candidates(date) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.compliance_daily_rollup(text, date) TO tarantula_runtime;
