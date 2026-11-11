-- 04-T4, review of the Senior over `0220_policy_simulation.sql` (0220 is immutable: its checksum is in the
-- fixture). What changes:
--
--   * `policy_simulation_progress` (a write of one batch) no longer re-reads every hit already stored to check the
--     ceiling of 5 000 per rule: it checks only what ARRIVES (the `kept` of the stored counters plus the hits of
--     this call per rule must stay within 5 000 and be exactly the `kept` the caller declares), without trusting
--     the worker's counter, and it refuses a call of more than 2 000 hits (a worker writes in parts of about 1 000).
--   * A simulation keeps at most 64 MiB of evidence in all (`evidence_bytes`, summed by the database from the hits
--     that arrive, never from what the worker says). The worker stops keeping hits past that point (the counters
--     stay exact and the rule says `truncated`); the database refuses what would pass it by more than a margin of
--     1 MiB (the worker measures the evidence in Rust, the database in `octet_length(evidence::text)`).
--   * `policy_simulation_claim` hands the worker the evidence already kept (a resumed simulation continues the
--     account). Its result type changes, so it is dropped and created again (its only callers are the worker and
--     the tests of 04-T4).
--   * `policy_simulations_open` and `policy_simulations_expired` list simulations of ALL organizations, so they are
--     the system's: a session of a person (even an administrator's) is refused with 42501.

ALTER TABLE tarantula.policy_simulations ADD COLUMN evidence_bytes bigint NOT NULL DEFAULT 0 CHECK (evidence_bytes >= 0);

-- ---------------------------------------------------------------------------------------------
-- The system's listings: no session of a person
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.policy_simulations_open(p_limit integer)
RETURNS TABLE (r_organization_id text, r_id text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT sim.organization_id, sim.id
    FROM tarantula.policy_simulations sim
    WHERE sim.status = 'running' AND sim.expires_at > clock_timestamp()
        AND (sim.claimed_until IS NULL OR sim.claimed_until < clock_timestamp())
    ORDER BY sim.created_at, sim.id
    LIMIT LEAST(GREATEST(p_limit, 1), 1000);
END
$$;

CREATE OR REPLACE FUNCTION tarantula.policy_simulations_expired(p_limit integer)
RETURNS TABLE (r_organization_id text, r_id text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT sim.organization_id, sim.id
    FROM tarantula.policy_simulations sim
    WHERE sim.expires_at <= clock_timestamp()
    ORDER BY sim.expires_at, sim.id
    LIMIT LEAST(GREATEST(p_limit, 1), 1000);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Claim: the same, plus the evidence already kept
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.policy_simulation_claim(text, text, integer);

CREATE FUNCTION tarantula.policy_simulation_claim(p_organization_id text, p_id text, p_lease_seconds integer)
RETURNS TABLE (r_policy_id text, r_revision bigint, r_document bytea, r_resume_after text, r_attempts integer, r_counts jsonb, r_evidence_bytes bigint)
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
    RETURN QUERY SELECT sim.policy_id, sim.source_revision, sim.document, sim.resume_after, sim.attempts, sim.counts, sim.evidence_bytes;
END
$$;

REVOKE ALL ON FUNCTION tarantula.policy_simulation_claim(text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.policy_simulation_claim(text, text, integer) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Progress: the ceilings are checked on what arrives
-- ---------------------------------------------------------------------------------------------

-- One finished part of a batch, in ONE transaction (same arguments and result as 0220): the hits of the part, the
-- new counters (the whole object: the worker is the only writer), the resume point (the last asset whose results
-- are ALL in this call or before it) and the lease. False when a cancellation was asked.
--   * at most 2 000 hits per call;
--   * per rule: `kept` declared = `kept` stored + hits of this call, and never above 5 000 (22023);
--   * the evidence of the simulation never passes 64 MiB + 1 MiB of margin (22023).
CREATE OR REPLACE FUNCTION tarantula.policy_simulation_progress(
    p_organization_id text, p_id text, p_attempt integer, p_after text,
    p_evaluated integer, p_errored integer, p_covered integer,
    p_counts jsonb, p_hits jsonb, p_lease_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    sim tarantula.policy_simulations%ROWTYPE;
    wrong_rules integer;
    incoming_bytes bigint;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'simulation work is the work of the system, not of a session' USING ERRCODE = '42501';
    END IF;
    IF p_evaluated < 0 OR p_errored < 0 OR p_covered < 0 OR p_lease_seconds NOT BETWEEN 10 AND 3600
        OR jsonb_typeof(p_counts) <> 'object' OR jsonb_typeof(p_hits) <> 'array'
        OR jsonb_array_length(p_hits) > 2000 THEN
        RAISE EXCEPTION 'invalid progress' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO sim FROM tarantula.policy_simulations s WHERE s.id = p_id AND s.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such simulation' USING ERRCODE = 'PTA31';
    END IF;
    IF sim.status <> 'running' OR sim.attempts IS DISTINCT FROM p_attempt THEN
        RAISE EXCEPTION 'the simulation was taken over by another worker' USING ERRCODE = 'PTS04';
    END IF;
    SELECT count(*) INTO wrong_rules FROM (
        SELECT COALESCE(declared.rule_id, arriving.rule_id) AS rule_id,
            COALESCE(declared.kept, -1) AS declared_kept,
            COALESCE((sim.counts -> COALESCE(declared.rule_id, arriving.rule_id) ->> 'kept')::bigint, 0) + COALESCE(arriving.n, 0) AS expected_kept
        FROM (SELECT item.key AS rule_id, COALESCE((item.value ->> 'kept')::bigint, 0) AS kept FROM jsonb_each(p_counts) AS item) AS declared
        FULL JOIN (SELECT hit.rule_id, count(*) AS n FROM jsonb_to_recordset(p_hits) AS hit (rule_id text) GROUP BY hit.rule_id) AS arriving
            ON arriving.rule_id = declared.rule_id
    ) AS per_rule
    WHERE per_rule.declared_kept <> per_rule.expected_kept OR per_rule.expected_kept > 5000;
    IF wrong_rules > 0 THEN
        RAISE EXCEPTION 'a rule keeps at most 5000 hits, and the declared count is the stored one plus the arriving hits' USING ERRCODE = '22023';
    END IF;
    SELECT COALESCE(sum(octet_length(hit.evidence::text)), 0) INTO incoming_bytes
    FROM jsonb_to_recordset(p_hits) AS hit (evidence jsonb);
    IF sim.evidence_bytes + incoming_bytes > 68157440 THEN
        RAISE EXCEPTION 'a simulation keeps at most 64 MiB of evidence' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tarantula.policy_simulation_hits (organization_id, simulation_id, rule_id, asset_id, outcome, severity, reason, evidence)
    SELECT p_organization_id, sim.id, hit.rule_id, hit.asset_id, hit.outcome, hit.severity, hit.reason, hit.evidence
    FROM jsonb_to_recordset(p_hits) AS hit (rule_id text, asset_id text, outcome text, severity text, reason text, evidence jsonb);
    UPDATE tarantula.policy_simulations
    SET counts = p_counts, assets_evaluated = assets_evaluated + p_evaluated, assets_errored = assets_errored + p_errored,
        assets_covered_elsewhere = assets_covered_elsewhere + p_covered, resume_after = p_after,
        evidence_bytes = sim.evidence_bytes + incoming_bytes,
        claimed_until = clock_timestamp() + make_interval(secs => p_lease_seconds)
    WHERE id = sim.id;
    RETURN NOT sim.cancel_requested;
END
$$;
