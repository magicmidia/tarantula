-- 04-T4 (DEC-015/105, CONTRATO-OND-04): simulation of a policy before it is published.
--
--   * `policy_simulations` is ONE simulation: which document (a copy of the draft or of a published
--     revision, taken when it was asked for: the draft may change meanwhile, the simulation answers for the
--     bytes it was asked about), its scope, its state, its counters per rule and outcome (EXACT, whatever
--     the ceiling) and the rules whose document did not parse. It EXPIRES one hour after it is created
--     (`expires_at`); the purge removes it item by item.
--   * `policy_simulation_hits` are the pairs (rule, asset) that need attention (violation, insufficient data,
--     error), with the sanitized evidence (at most five lines): a page of the answer without recomputing.
--     At most 5 000 per rule and per simulation are kept (the counters keep counting). Hits leave with their
--     simulation (cascade) and with their asset: nothing is orphaned.
--   * A simulation has NO effect: nothing here writes `compliance_*`, `evaluation_runs`, alerts, changes or
--     the outbox. The evaluation itself is `evaluation::compute_for`, the same engine as production.
--   * The application role only READS these tables, and only an administrator of the organization (or the
--     global one) does: a simulation reveals which assets violate a rule. Every write is a SECURITY DEFINER
--     routine with a fixed search_path and PTA20 (the organization context). The two that a PERSON calls
--     (`create`, `cancel`) need an administrator and an ACTIVE organization; the ones the worker calls refuse a
--     context that carries a user (42501) and are FENCED by the attempt that claimed the simulation (a worker
--     whose lease was taken over cannot write any more: PTS04).
--   * Concurrency: at most 2 live simulations per organization and 1 per policy (PTS01 / PTS02), decided under
--     an advisory lock of the organization. A simulation is live while it is `running` and not expired.
--
-- Error codes of the routines: PTA20 context, PTA30 suspended organization, PTA31 no such policy or
-- simulation, PTA32 policy retired, PTA34 no draft, PTA36 no such published revision, PTS01 organization
-- busy, PTS02 policy busy, PTS03 the simulation is final, PTS04 taken over by another worker, 22023 malformed
-- arguments, 42501 not an administrator / not the system.

-- ---------------------------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.policy_simulations (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    policy_id text NOT NULL,
    source text NOT NULL CHECK (source IN ('draft', 'revision')),
    -- The number of the draft (the revision it would become) or of the published revision.
    source_revision bigint NOT NULL CHECK (source_revision >= 1),
    document bytea NOT NULL CHECK (octet_length(document) BETWEEN 2 AND 262144),
    document_sha256 bytea GENERATED ALWAYS AS (sha256(document)) STORED,
    scope jsonb NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    status text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'cancelled')),
    error_code text CHECK (error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    cancel_requested boolean NOT NULL DEFAULT false,
    created_by text NOT NULL REFERENCES tarantula.users (id),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    claimed_until timestamptz,
    resume_after text,
    assets_evaluated bigint NOT NULL DEFAULT 0 CHECK (assets_evaluated >= 0),
    assets_errored bigint NOT NULL DEFAULT 0 CHECK (assets_errored >= 0),
    -- Assets of the scope that ANOTHER active policy also covers (CONTRATO-OND-04, question 4).
    assets_covered_elsewhere bigint NOT NULL DEFAULT 0 CHECK (assets_covered_elsewhere >= 0),
    -- {rule_id: {compliant, violation, not_applicable, insufficient_data, error, kept}}: exact totals, and how
    -- many hits are kept.
    counts jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(counts) = 'object'),
    -- [{pointer, code}]: a rule of the document that did not parse is reported, not evaluated.
    parse_errors jsonb NOT NULL DEFAULT '[]'
        CHECK (jsonb_typeof(parse_errors) = 'array' AND jsonb_array_length(parse_errors) <= 200),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '1 hour',
    finished_at timestamptz,
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    CONSTRAINT policy_simulations_finished_shape CHECK ((status = 'running') = (finished_at IS NULL))
);
CREATE INDEX policy_simulations_live ON tarantula.policy_simulations (organization_id, policy_id) WHERE status = 'running';
CREATE INDEX policy_simulations_expiry ON tarantula.policy_simulations (expires_at);

CREATE TABLE tarantula.policy_simulation_hits (
    organization_id text NOT NULL,
    simulation_id text NOT NULL,
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    asset_id text NOT NULL CHECK (char_length(asset_id) BETWEEN 1 AND 64),
    outcome text NOT NULL CHECK (outcome IN ('violation', 'insufficient_data', 'error')),
    severity text NOT NULL CHECK (severity IN ('critical', 'medium', 'low')),
    reason text CHECK (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]{0,47}$'),
    -- Explanation (code + parameters) and at most five sanitized lines; never a secret, never raw content.
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 4096),
    PRIMARY KEY (simulation_id, rule_id, asset_id),
    FOREIGN KEY (organization_id, simulation_id) REFERENCES tarantula.policy_simulations (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX policy_simulation_hits_by_asset ON tarantula.policy_simulation_hits (organization_id, asset_id);

-- ---------------------------------------------------------------------------------------------
-- Guards (they hold for the owner too)
-- ---------------------------------------------------------------------------------------------

-- What a simulation is never changes; a final one is final; `expires_at` never moves (one hour, no renewal).
CREATE FUNCTION tarantula.policy_simulations_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.policy_id <> OLD.policy_id
        OR NEW.source <> OLD.source OR NEW.source_revision <> OLD.source_revision
        OR NEW.document <> OLD.document OR NEW.scope <> OLD.scope OR NEW.created_by <> OLD.created_by
        OR NEW.created_at <> OLD.created_at OR NEW.expires_at <> OLD.expires_at THEN
        RAISE EXCEPTION 'the identity of a simulation never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.status <> 'running' THEN
        RAISE EXCEPTION 'a final simulation is final' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER policy_simulations_guard BEFORE UPDATE ON tarantula.policy_simulations
    FOR EACH ROW EXECUTE FUNCTION tarantula.policy_simulations_guard();

-- A hit is written once (the answer of a batch); it is removed with its simulation, never edited.
CREATE FUNCTION tarantula.policy_simulation_hits_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'a simulation hit is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER policy_simulation_hits_guard BEFORE UPDATE ON tarantula.policy_simulation_hits
    FOR EACH ROW EXECUTE FUNCTION tarantula.policy_simulation_hits_guard();

REVOKE ALL ON FUNCTION tarantula.policy_simulations_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_hits_guard() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Row security (FORCE): an administrator of the organization reads; only the owner (the routines) writes
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.policy_simulations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_simulations FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_simulation_hits ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_simulation_hits FORCE ROW LEVEL SECURITY;

CREATE POLICY policy_simulations_read ON tarantula.policy_simulations
    FOR SELECT USING (tarantula.is_organization_administrator(organization_id));
CREATE POLICY policy_simulation_hits_read ON tarantula.policy_simulation_hits
    FOR SELECT USING (tarantula.is_organization_administrator(organization_id));

CREATE POLICY policy_simulations_owner_role ON tarantula.policy_simulations
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_simulations'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_simulations'::regclass));
CREATE POLICY policy_simulation_hits_owner_role ON tarantula.policy_simulation_hits
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_simulation_hits'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_simulation_hits'::regclass));

REVOKE ALL ON tarantula.policy_simulations, tarantula.policy_simulation_hits FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.policy_simulations, tarantula.policy_simulation_hits TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Routines called by a PERSON (an administrator of an active organization)
-- ---------------------------------------------------------------------------------------------

-- Asks for a simulation of the draft (`p_source = 'draft'`) or of the published revision `p_revision`. The
-- document is copied now. Under the advisory lock of the organization: 2 live ones per organization, 1 per
-- policy.
CREATE FUNCTION tarantula.policy_simulation_create(p_organization_id text, p_policy_id text, p_source text, p_revision bigint)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
    chosen tarantula.policy_revisions%ROWTYPE;
    in_organization integer;
    in_policy integer;
    created text;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id, false);
    IF p_source IS NULL OR p_source NOT IN ('draft', 'revision') OR (p_source = 'revision' AND (p_revision IS NULL OR p_revision < 1)) THEN
        RAISE EXCEPTION 'invalid simulation source' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy-simulation:' || p_organization_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state s
    WHERE s.policy_id = p_policy_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    IF p_source = 'draft' THEN
        SELECT * INTO chosen FROM tarantula.policy_revisions r WHERE r.policy_id = p_policy_id AND r.status = 'draft';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'the policy has no draft' USING ERRCODE = 'PTA34';
        END IF;
    ELSE
        SELECT * INTO chosen FROM tarantula.policy_revisions r
        WHERE r.policy_id = p_policy_id AND r.revision = p_revision AND r.status = 'published';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'no such published revision' USING ERRCODE = 'PTA36';
        END IF;
    END IF;
    SELECT count(*) FILTER (WHERE sim.policy_id = p_policy_id), count(*) INTO in_policy, in_organization
    FROM tarantula.policy_simulations sim
    WHERE sim.organization_id = p_organization_id AND sim.status = 'running' AND sim.expires_at > clock_timestamp();
    IF in_policy >= 1 THEN
        RAISE EXCEPTION 'this policy already has a simulation running' USING ERRCODE = 'PTS02';
    END IF;
    IF in_organization >= 2 THEN
        RAISE EXCEPTION 'the organization already has two simulations running' USING ERRCODE = 'PTS01';
    END IF;
    INSERT INTO tarantula.policy_simulations (organization_id, policy_id, source, source_revision, document, scope, created_by)
    VALUES (p_organization_id, p_policy_id, p_source, chosen.revision, chosen.canonical,
        COALESCE(convert_from(chosen.canonical, 'UTF8')::jsonb -> 'scope', '{}'::jsonb), tarantula.current_user_id())
    RETURNING id INTO created;
    RETURN created;
END
$$;

-- Cancels a simulation of the policy: one nobody holds is cancelled now; one a worker holds is asked to stop
-- (it stops between batches). Returns the state after. A final one is PTS03. Cancelling only REDUCES what
-- runs, so the global administrator may do it in a suspended organization too.
CREATE FUNCTION tarantula.policy_simulation_cancel(p_organization_id text, p_policy_id text, p_id text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    sim tarantula.policy_simulations%ROWTYPE;
    instant timestamptz := clock_timestamp();
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id, true);
    SELECT * INTO sim FROM tarantula.policy_simulations s
    WHERE s.id = p_id AND s.organization_id = p_organization_id AND s.policy_id = p_policy_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such simulation' USING ERRCODE = 'PTA31';
    END IF;
    IF sim.status <> 'running' THEN
        RAISE EXCEPTION 'the simulation is final' USING ERRCODE = 'PTS03';
    END IF;
    IF sim.claimed_until IS NULL OR sim.claimed_until < instant THEN
        UPDATE tarantula.policy_simulations SET status = 'cancelled', cancel_requested = true, finished_at = instant, claimed_until = NULL
        WHERE id = sim.id;
        RETURN 'cancelled';
    END IF;
    UPDATE tarantula.policy_simulations SET cancel_requested = true WHERE id = sim.id;
    RETURN 'running';
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Routines of the worker (the system: no session of a person)
-- ---------------------------------------------------------------------------------------------

-- Simulations waiting for a worker: running, not expired, and nobody holds them (never claimed, or the
-- lease of a dead worker ran out). Across organizations, identifiers only.
CREATE FUNCTION tarantula.policy_simulations_open(p_limit integer)
RETURNS TABLE (r_organization_id text, r_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT sim.organization_id, sim.id
    FROM tarantula.policy_simulations sim
    WHERE sim.status = 'running' AND sim.expires_at > clock_timestamp()
        AND (sim.claimed_until IS NULL OR sim.claimed_until < clock_timestamp())
    ORDER BY sim.created_at, sim.id
    LIMIT LEAST(GREATEST(p_limit, 1), 1000)
$$;

-- Takes a simulation (nothing when someone alive holds it, it is final or expired). A cancellation asked
-- while nobody held it ends it as cancelled; the fourth claim of one whose worker keeps dying fails it.
CREATE FUNCTION tarantula.policy_simulation_claim(p_organization_id text, p_id text, p_lease_seconds integer)
RETURNS TABLE (r_policy_id text, r_revision bigint, r_document bytea, r_resume_after text, r_attempts integer, r_counts jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    sim tarantula.policy_simulations%ROWTYPE;
    instant timestamptz := clock_timestamp();
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 10 AND 3600 THEN
        RAISE EXCEPTION 'invalid lease' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO sim FROM tarantula.policy_simulations s
    WHERE s.id = p_id AND s.organization_id = p_organization_id FOR UPDATE SKIP LOCKED;
    IF NOT FOUND OR sim.status <> 'running' OR sim.expires_at <= instant
        OR (sim.claimed_until IS NOT NULL AND sim.claimed_until > instant) THEN
        RETURN;
    END IF;
    IF sim.cancel_requested THEN
        UPDATE tarantula.policy_simulations SET status = 'cancelled', finished_at = instant, claimed_until = NULL WHERE id = sim.id;
        RETURN;
    END IF;
    IF sim.attempts >= 3 THEN
        UPDATE tarantula.policy_simulations SET status = 'failed', error_code = 'worker_lost', finished_at = instant, claimed_until = NULL
        WHERE id = sim.id;
        RETURN;
    END IF;
    UPDATE tarantula.policy_simulations
    SET attempts = attempts + 1, claimed_until = instant + make_interval(secs => p_lease_seconds)
    WHERE id = sim.id RETURNING * INTO sim;
    RETURN QUERY SELECT sim.policy_id, sim.source_revision, sim.document, sim.resume_after, sim.attempts, sim.counts;
END
$$;

-- The assets of the scope of the simulation (its own copy of the scope, not the policy's current one), a page
-- after `p_after` in id order, each with whether ANOTHER active policy also covers it. The assets are read
-- with the local elevation of the ingestion (the worker is no member), restored before returning.
CREATE FUNCTION tarantula.policy_simulation_scope_assets(p_organization_id text, p_id text, p_attempt integer, p_after text, p_limit integer)
RETURNS TABLE (r_asset_id text, r_covered boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    sim tarantula.policy_simulations%ROWTYPE;
    prior_global text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid page size' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO sim FROM tarantula.policy_simulations s WHERE s.id = p_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such simulation' USING ERRCODE = 'PTA31';
    END IF;
    IF sim.status <> 'running' OR sim.attempts IS DISTINCT FROM p_attempt THEN
        RAISE EXCEPTION 'the simulation was taken over by another worker' USING ERRCODE = 'PTS04';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    -- The scopes of the other active policies are read ONCE per call (a document is up to 256 KiB: parsing it per
    -- asset would be 200 policies x every asset of the page).
    RETURN QUERY
    WITH other_scopes AS MATERIALIZED (
        SELECT convert_from(revision.canonical, 'UTF8')::jsonb -> 'scope' AS scope
        FROM tarantula.policy_state state
        JOIN tarantula.policy_revisions revision
            ON revision.policy_id = state.policy_id AND revision.revision = state.current_revision AND revision.status = 'published'
        WHERE state.organization_id = p_organization_id AND state.status = 'active' AND state.policy_id <> sim.policy_id
    )
    SELECT asset.id,
        EXISTS (
            SELECT 1 FROM other_scopes
            WHERE tarantula.compliance_in_scope(other_scopes.scope, asset.tags, asset.site_id, model.model_id)
        )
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
        AND tarantula.compliance_in_scope(sim.scope, asset.tags, asset.site_id, model.model_id)
    ORDER BY asset.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- The lease, renewed after each asset (a live simulation must not look dead to another worker).
CREATE FUNCTION tarantula.policy_simulation_renew(p_organization_id text, p_id text, p_attempt integer, p_lease_seconds integer)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    sim tarantula.policy_simulations%ROWTYPE;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 10 AND 3600 THEN
        RAISE EXCEPTION 'invalid lease' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO sim FROM tarantula.policy_simulations s WHERE s.id = p_id AND s.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such simulation' USING ERRCODE = 'PTA31';
    END IF;
    IF sim.status <> 'running' OR sim.attempts IS DISTINCT FROM p_attempt THEN
        RAISE EXCEPTION 'the simulation was taken over by another worker' USING ERRCODE = 'PTS04';
    END IF;
    UPDATE tarantula.policy_simulations SET claimed_until = clock_timestamp() + make_interval(secs => p_lease_seconds) WHERE id = sim.id;
END
$$;

-- One finished batch, in ONE transaction: the hits of the batch, the new counters (the whole object: the
-- worker is the only writer), the resume point and the lease. False when a cancellation was asked (the
-- worker finishes the simulation as cancelled). The ceiling of 5 000 kept hits per rule is checked here too
-- (22023): the worker keeps the count, the database does not trust it.
CREATE FUNCTION tarantula.policy_simulation_progress(
    p_organization_id text, p_id text, p_attempt integer, p_after text,
    p_evaluated integer, p_errored integer, p_covered integer,
    p_counts jsonb, p_hits jsonb, p_lease_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    sim tarantula.policy_simulations%ROWTYPE;
    over_ceiling integer;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_evaluated < 0 OR p_errored < 0 OR p_covered < 0 OR p_lease_seconds NOT BETWEEN 10 AND 3600
        OR jsonb_typeof(p_counts) <> 'object' OR jsonb_typeof(p_hits) <> 'array' THEN
        RAISE EXCEPTION 'invalid progress' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO sim FROM tarantula.policy_simulations s WHERE s.id = p_id AND s.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such simulation' USING ERRCODE = 'PTA31';
    END IF;
    IF sim.status <> 'running' OR sim.attempts IS DISTINCT FROM p_attempt THEN
        RAISE EXCEPTION 'the simulation was taken over by another worker' USING ERRCODE = 'PTS04';
    END IF;
    INSERT INTO tarantula.policy_simulation_hits (organization_id, simulation_id, rule_id, asset_id, outcome, severity, reason, evidence)
    SELECT p_organization_id, sim.id, hit.rule_id, hit.asset_id, hit.outcome, hit.severity, hit.reason, hit.evidence
    FROM jsonb_to_recordset(p_hits) AS hit (rule_id text, asset_id text, outcome text, severity text, reason text, evidence jsonb);
    SELECT count(*) INTO over_ceiling FROM (
        SELECT 1 FROM tarantula.policy_simulation_hits hit
        WHERE hit.simulation_id = sim.id AND hit.rule_id IN (SELECT DISTINCT incoming.rule_id FROM jsonb_to_recordset(p_hits) AS incoming (rule_id text))
        GROUP BY hit.rule_id HAVING count(*) > 5000
    ) AS excess;
    IF over_ceiling > 0 THEN
        RAISE EXCEPTION 'a rule keeps at most 5000 hits' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.policy_simulations
    SET counts = p_counts, assets_evaluated = assets_evaluated + p_evaluated, assets_errored = assets_errored + p_errored,
        assets_covered_elsewhere = assets_covered_elsewhere + p_covered, resume_after = p_after,
        claimed_until = clock_timestamp() + make_interval(secs => p_lease_seconds)
    WHERE id = sim.id;
    RETURN NOT sim.cancel_requested;
END
$$;

CREATE FUNCTION tarantula.policy_simulation_finish(
    p_organization_id text, p_id text, p_attempt integer, p_status text, p_error_code text, p_parse_errors jsonb
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_status IS NULL OR p_status NOT IN ('completed', 'failed', 'cancelled') OR jsonb_typeof(p_parse_errors) <> 'array' THEN
        RAISE EXCEPTION 'invalid final status' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.policy_simulations
    SET status = p_status, error_code = p_error_code, parse_errors = p_parse_errors, finished_at = clock_timestamp(), claimed_until = NULL
    WHERE id = p_id AND organization_id = p_organization_id AND status = 'running' AND attempts = p_attempt;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the simulation was taken over by another worker' USING ERRCODE = 'PTS04';
    END IF;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Expiry: item by item (one that fails does not stop the others)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.policy_simulations_expired(p_limit integer)
RETURNS TABLE (r_organization_id text, r_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT sim.organization_id, sim.id
    FROM tarantula.policy_simulations sim
    WHERE sim.expires_at <= clock_timestamp()
    ORDER BY sim.expires_at, sim.id
    LIMIT LEAST(GREATEST(p_limit, 1), 1000)
$$;

-- Removes ONE expired simulation with its hits (cascade). Never one that has not expired.
CREATE FUNCTION tarantula.policy_simulation_delete(p_organization_id text, p_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    DELETE FROM tarantula.policy_simulations
    WHERE id = p_id AND organization_id = p_organization_id AND expires_at <= clock_timestamp();
    RETURN FOUND;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Privileges: the application role calls the routines; nobody else
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON FUNCTION tarantula.policy_simulation_create(text, text, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_cancel(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulations_open(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_claim(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_scope_assets(text, text, integer, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_renew(text, text, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_progress(text, text, integer, text, integer, integer, integer, jsonb, jsonb, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_finish(text, text, integer, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulations_expired(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_simulation_delete(text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_create(text, text, text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_cancel(text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulations_open(integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_claim(text, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_scope_assets(text, text, integer, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_renew(text, text, integer, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_progress(text, text, integer, text, integer, integer, integer, jsonb, jsonb, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_finish(text, text, integer, text, text, jsonb) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulations_expired(integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_delete(text, text) TO tarantula_runtime;
