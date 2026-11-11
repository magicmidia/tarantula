-- 05-T2, correction of the review of the Senior (REV2). 0400 is immutable (checksum): every change here replaces a
-- routine of 0400 with `CREATE OR REPLACE` (nothing else replaced these routines: checked with `grep` in
-- `migrations/`, LICOES 12) or adds an index.
--
--   * A signed package carries at most 16 scopes (`contracts::operation_package::MAX_DISCOVERY_SCOPES`) and the SERVER
--     used to CUT the 17th in silence. Now the 17th scope that is not removed of one (organization, AGENT) is
--     REFUSED by the guard of the revisions (`PTA46`, the API answers `422 too_many_entries`). Rule for the
--     tombstones: only scopes that are `enabled` or `disabled` count; a removed scope is a tombstone, and a tombstone
--     that does not fit in the package is left out, which is the same thing for the AGENT (a scope that is not in
--     the package is not used: fail closed).
--   * `discovery_ingest_batch`: (1) a run is never given more hosts than it asked for: `received + n` over
--     `effective_hosts` refuses the batch like any other overrun (the run fails `agent_out_of_scope`, audited,
--     nothing of the batch is written); (2) `via = tcp` is true for a run that uses ANY protocol over TCP
--     (`tcp`, `ssh_banner`, `telnet_banner`), not only the one called `tcp` (it was a false `agent_out_of_scope`).
--   * `discovery_run_create` also compares the window of the grant (`valid_from`, `valid_until`) with the clock of
--     the database: the API decides with the clock it was given, the database does not trust it (defence in depth).
--   * `discovery_register_commit` re-checks, under the row lock of step 1, what the API decided before: the candidate
--     is not final or ignored, a `link` names an asset of `matched_asset_ids`, the asset is not deleted and, for a
--     `link`, has no site or the site of the candidate (the same private range repeats between sites). `create` over
--     a `known` candidate is refused. Refusal: `PTA47`.
--   * `discovery_run_final`: the event `discovery.run_finished` was never written. Its Rust query read
--     `discovery_runs` as the runtime role in the context of an AGENT session or of the supervisor, where no person
--     is signed in, so the read policy (an ACTIVE member) hid the row. The routine reads it as the owner, in the
--     organization of the context (PTA20), and the Rust side uses it.
--   * Indexes of the expressions `discovery_match` compares (the normalized serial and the management address),
--     partial on the assets that are not deleted, so that the match of a host is not a scan of the inventory.
--
-- Reading policy (documented, not changed): the RLS of the read side lets any ACTIVE member of an active organization
-- read the five discovery tables, the Reader included. "The Reader sees no candidates" (L4) and "an Operator sees the
-- sites of its own grants" are rules of the APPLICATION (`discovery::coverage`, `discovery_api`), not of the database;
-- a direct read as the runtime role bypasses them. They are tested at the API and listed as a debt in the contract.

-- ---------------------------------------------------------------------------------------------
-- Indexes of the match
-- ---------------------------------------------------------------------------------------------

CREATE INDEX assets_discovery_serial ON tarantula.assets (
    organization_id, (upper(regexp_replace(btrim(COALESCE(serial_number, '')), '\s+', '', 'g'))))
    WHERE deleted_at IS NULL;
CREATE INDEX assets_discovery_ip ON tarantula.assets (organization_id, management_ip) WHERE deleted_at IS NULL;

-- ---------------------------------------------------------------------------------------------
-- Scopes: the 17th scope of an AGENT is refused, not cut
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.discovery_scope_revisions_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    previous tarantula.discovery_scope_revisions%ROWTYPE;
    had_previous boolean;
    entry cidr;
    port integer;
    seen text[] := '{}';
    item text;
    profile record;
    others integer;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'a discovery scope revision is history and is never rewritten' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:discovery-scope:' || NEW.scope_id, 0));
    IF NOT EXISTS (SELECT 1 FROM tarantula.discovery_scopes scope
                   WHERE scope.id = NEW.scope_id AND scope.organization_id = NEW.organization_id) THEN
        RAISE EXCEPTION 'the scope is not of this organization' USING ERRCODE = '23503';
    END IF;
    SELECT * INTO previous FROM tarantula.discovery_scope_revisions WHERE scope_id = NEW.scope_id ORDER BY revision DESC LIMIT 1;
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
            RAISE EXCEPTION 'a removed scope is final' USING ERRCODE = '42501';
        END IF;
    END IF;
    IF NEW.changed_by IS DISTINCT FROM tarantula.current_user_id() THEN
        RAISE EXCEPTION 'a revision names the person who made it' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'removed' THEN
        NEW.created_at := clock_timestamp();
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    END IF;

    -- The name is unique among the scopes of the organization that are not removed (case ignored). This lock is
    -- taken by every revision that is not a tombstone, so the count below is not a race either.
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:discovery-scope-name:' || NEW.organization_id, 0));
    IF EXISTS (
        SELECT 1 FROM tarantula.discovery_scope_revisions other
        WHERE other.organization_id = NEW.organization_id AND other.scope_id <> NEW.scope_id
            AND lower(other.name) = lower(NEW.name) AND other.state <> 'removed'
            AND other.revision = (SELECT max(newest.revision) FROM tarantula.discovery_scope_revisions newest
                                  WHERE newest.scope_id = other.scope_id)) THEN
        RAISE EXCEPTION 'another scope of the organization has this name' USING ERRCODE = '23505',
            CONSTRAINT = 'discovery_scope_name_per_organization';
    END IF;
    -- The package of an AGENT has room for 16 scopes: this one would be the 17th that is not removed.
    SELECT count(*) INTO others
    FROM tarantula.discovery_scope_revisions other
    WHERE other.organization_id = NEW.organization_id AND other.agent_instance_id = NEW.agent_instance_id
        AND other.scope_id <> NEW.scope_id AND other.state <> 'removed'
        AND other.revision = (SELECT max(newest.revision) FROM tarantula.discovery_scope_revisions newest
                              WHERE newest.scope_id = other.scope_id);
    IF others >= 16 THEN
        RAISE EXCEPTION 'an AGENT serves at most 16 scopes that are not removed (the signed package holds 16)' USING ERRCODE = 'PTA46';
    END IF;

    FOREACH entry IN ARRAY NEW.allow LOOP
        IF family(entry) <> 4 THEN
            RAISE EXCEPTION 'a scope is IPv4 only' USING ERRCODE = '23514';
        END IF;
        IF tarantula.discovery_hard_denied(entry) THEN
            RAISE EXCEPTION 'a range of the fixed denial list is never probed' USING ERRCODE = '23514';
        END IF;
        IF NOT tarantula.discovery_private(entry) THEN
            RAISE EXCEPTION 'a scope holds private ranges only' USING ERRCODE = '23514';
        END IF;
    END LOOP;
    FOREACH entry IN ARRAY NEW.exclude LOOP
        IF family(entry) <> 4 THEN
            RAISE EXCEPTION 'a scope is IPv4 only' USING ERRCODE = '23514';
        END IF;
    END LOOP;
    FOREACH port IN ARRAY NEW.tcp_ports LOOP
        IF port NOT BETWEEN 1 AND 65535 OR port = ANY (seen::integer[]) THEN
            RAISE EXCEPTION 'a port is 1 to 65535 and listed once' USING ERRCODE = '23514';
        END IF;
        seen := seen || port::text;
    END LOOP;
    seen := '{}';
    FOREACH item IN ARRAY NEW.protocols LOOP
        IF item = ANY (seen) THEN
            RAISE EXCEPTION 'a protocol is listed once' USING ERRCODE = '23514';
        END IF;
        seen := seen || item;
    END LOOP;
    seen := '{}';
    FOREACH item IN ARRAY NEW.credential_ids LOOP
        IF item = ANY (seen) THEN
            RAISE EXCEPTION 'a credential is listed once' USING ERRCODE = '23514';
        END IF;
        seen := seen || item;
        SELECT p.kind, p.purpose, p.deleted_at INTO profile
        FROM tarantula.credential_profiles p WHERE p.organization_id = NEW.organization_id AND p.id = item;
        IF NOT FOUND OR profile.purpose <> 'discovery' OR profile.deleted_at IS NOT NULL
            OR NOT (profile.kind = 'snmp_v3' OR (profile.kind = 'snmp_v2c' AND NEW.allow_snmp_v2c)) THEN
            RAISE EXCEPTION 'a scope takes only SNMP credentials made for discovery' USING ERRCODE = 'PTA45';
        END IF;
    END LOOP;
    IF NEW.state = 'enabled' AND NOT EXISTS (
        SELECT 1 FROM tarantula.agent_organization_bindings binding
        JOIN tarantula.agent_identities identity ON identity.agent_instance_id = binding.agent_instance_id
        WHERE binding.agent_instance_id = NEW.agent_instance_id AND binding.organization_id = NEW.organization_id
            AND binding.status = 'active' AND identity.status = 'active') THEN
        RAISE EXCEPTION 'the AGENT of a scope is bound to the organization and active' USING ERRCODE = 'PTA44';
    END IF;
    NEW.created_at := clock_timestamp();
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Creating a run: the window of the grant against the clock of the database
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.discovery_run_create(
    p_organization_id text, p_run_id text, p_scope_id text, p_job_id text, p_targets cidr[], p_tcp_ports integer[],
    p_protocols text[], p_grant_id text, p_authorized_until timestamptz)
RETURNS TABLE (run_id text, scope_revision bigint, effective_hosts integer, created_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revision_row tarantula.discovery_scope_revisions%ROWTYPE;
    grant_row record;
    open_runs integer;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL OR p_targets IS NULL OR p_job_id IS NULL OR p_grant_id IS NULL THEN
        RAISE EXCEPTION 'invalid discovery run request' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:discovery-runs:' || p_organization_id, 0));
    SELECT * INTO revision_row FROM tarantula.discovery_scope_revisions
    WHERE scope_id = p_scope_id AND organization_id = p_organization_id ORDER BY revision DESC LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such scope in this organization' USING ERRCODE = 'PTA41';
    END IF;
    IF revision_row.state <> 'enabled' THEN
        RAISE EXCEPTION 'the scope is not enabled' USING ERRCODE = 'PTA41';
    END IF;
    -- The grant: the caller's, of this organization, for discovery, active, whole scope or the site of the scope,
    -- and valid NOW by the clock of the database (the API decided with the clock it was given).
    SELECT g.valid_until, g.valid_from INTO grant_row FROM tarantula.operator_grants g
    WHERE g.id = p_grant_id AND g.organization_id = p_organization_id AND g.user_id = tarantula.current_user_id()
        AND g.capability = 'discovery.run' AND g.status = 'active'
        AND g.valid_from <= clock_timestamp() AND g.valid_until > clock_timestamp()
        AND (g.scope_kind = 'organization' OR (g.scope_kind = 'site' AND g.scope_site_id IS NOT DISTINCT FROM revision_row.site_id))
    FOR SHARE;
    IF NOT FOUND OR grant_row.valid_until < p_authorized_until THEN
        RAISE EXCEPTION 'the grant does not cover this scope' USING ERRCODE = 'PTA40';
    END IF;
    SELECT count(*) INTO open_runs FROM tarantula.discovery_runs r
    WHERE r.organization_id = p_organization_id AND r.state IN ('queued', 'running');
    IF open_runs >= 2 OR EXISTS (SELECT 1 FROM tarantula.discovery_runs r
                                 WHERE r.organization_id = p_organization_id AND r.scope_id = p_scope_id
                                     AND r.state IN ('queued', 'running')) THEN
        RAISE EXCEPTION 'the limit of open discovery runs is reached' USING ERRCODE = 'PTA42';
    END IF;
    RETURN QUERY
    INSERT INTO tarantula.discovery_runs AS r(id, organization_id, scope_id, scope_revision, agent_instance_id, job_id,
        targets, tcp_ports, protocols, effective_hosts, grant_id, authorized_until, requested_by)
    VALUES (p_run_id, p_organization_id, p_scope_id, revision_row.revision, revision_row.agent_instance_id, p_job_id,
        p_targets, COALESCE(p_tcp_ports, '{}'), p_protocols, 1, p_grant_id, p_authorized_until, tarantula.current_user_id())
    RETURNING r.id, r.scope_revision, r.effective_hosts, r.created_at;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- A batch of the AGENT: a ceiling per run and `via = tcp` for every TCP protocol
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.discovery_ingest_batch(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_job_id text, p_fencing_token bigint, p_seq bigint,
    p_payload_sha256 bytea, p_payload_bytes integer, p_hosts jsonb, p_sanitized integer)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    job_row tarantula.jobs%ROWTYPE;
    run_row tarantula.discovery_runs%ROWTYPE;
    revision_row tarantula.discovery_scope_revisions%ROWTYPE;
    saved bytea;
    entry jsonb;
    host_ip inet;
    violations integer := 0;
    serial_value text;
    chassis_value text;
    matched record;
    candidate tarantula.discovery_candidates%ROWTYPE;
    changed boolean;
    new_state text;
    candidate_id text;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL OR p_job_id IS NULL
        OR p_fencing_token IS NULL OR p_seq IS NULL OR p_seq NOT BETWEEN 1 AND 1000000
        OR p_payload_sha256 IS NULL OR octet_length(p_payload_sha256) <> 32 OR p_hosts IS NULL
        OR jsonb_typeof(p_hosts) <> 'array' OR jsonb_array_length(p_hosts) > 200 OR p_sanitized < 0 THEN
        RAISE EXCEPTION 'invalid discovery batch' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO job_row FROM tarantula.jobs j
    WHERE j.organization_id = p_organization_id AND j.id = p_job_id AND j.kind = 'discovery.run' FOR UPDATE;
    IF NOT FOUND OR job_row.agent_instance_id IS DISTINCT FROM p_agent OR job_row.fencing_token <> p_fencing_token
        OR job_row.state <> 'running' OR job_row.lease_expires_at <= clock_timestamp() THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'stale';
    END IF;
    SELECT * INTO run_row FROM tarantula.discovery_runs r
    WHERE r.organization_id = p_organization_id AND r.job_id = p_job_id FOR UPDATE;
    IF NOT FOUND OR run_row.state <> 'running' THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'stale';
    END IF;
    SELECT b.payload_sha256 INTO saved FROM tarantula.discovery_batches b
    WHERE b.organization_id = p_organization_id AND b.run_id = run_row.id AND b.seq = p_seq;
    IF FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN CASE WHEN saved = p_payload_sha256 THEN 'duplicate' ELSE 'conflict' END;
    END IF;
    SELECT * INTO revision_row FROM tarantula.discovery_scope_revisions r
    WHERE r.organization_id = p_organization_id AND r.scope_id = run_row.scope_id AND r.revision = run_row.scope_revision;

    -- A run is never given more hosts than the effective hosts it asked for (a host is reported once per run).
    IF COALESCE((run_row.summary ->> 'received_hosts')::integer, 0) + jsonb_array_length(p_hosts) > run_row.effective_hosts THEN
        violations := violations + 1;
    END IF;
    -- Every host must be an EFFECTIVE target of THIS run and the evidence must stay inside what the run asked.
    FOR entry IN SELECT value FROM jsonb_array_elements(p_hosts) LOOP
        host_ip := (entry ->> 'ip')::inet;
        IF NOT EXISTS (SELECT 1 FROM unnest(run_row.targets) AS target WHERE host_ip <<= target)
            OR EXISTS (SELECT 1 FROM unnest(revision_row.exclude) AS excluded WHERE host_ip <<= excluded)
            OR tarantula.discovery_hard_denied(host_ip) THEN
            violations := violations + 1;
            CONTINUE;
        END IF;
        -- `icmp` is itself; `tcp` is the way of every protocol that runs over TCP (the snmp of the run is UDP).
        IF NOT COALESCE((entry ->> 'via') = 'icmp' AND 'icmp' = ANY (run_row.protocols), false)
            AND NOT COALESCE((entry ->> 'via') = 'tcp'
                AND run_row.protocols && ARRAY['tcp', 'ssh_banner', 'telnet_banner']::text[], false) THEN
            violations := violations + 1;
            CONTINUE;
        END IF;
        IF entry ? 'ports' AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(entry -> 'ports') p
                                       WHERE NOT (p::integer = ANY (run_row.tcp_ports))) THEN
            violations := violations + 1;
            CONTINUE;
        END IF;
        IF (entry ? 'ssh_banner' AND NOT ('ssh_banner' = ANY (run_row.protocols)))
            OR (entry ? 'telnet_banner' AND NOT ('telnet_banner' = ANY (run_row.protocols)))
            OR (entry ? 'snmp' AND (NOT ('snmp' = ANY (run_row.protocols))
                OR NOT ((entry -> 'snmp' ->> 'credential_id') = ANY (revision_row.credential_ids))
                OR ((entry -> 'snmp' ->> 'version') = 'v2c' AND NOT revision_row.allow_snmp_v2c))) THEN
            violations := violations + 1;
        END IF;
    END LOOP;
    IF violations > 0 THEN
        UPDATE tarantula.jobs SET state = 'failed', failure_code = 'agent_out_of_scope', lease_holder = NULL, lease_expires_at = NULL
        WHERE organization_id = p_organization_id AND id = p_job_id AND state = 'running';
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'discovery.result_out_of_scope', 'denied', gen_random_uuid()::text,
                jsonb_build_object('run_id', run_row.id, 'count', violations));
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'out_of_scope';
    END IF;

    INSERT INTO tarantula.discovery_batches(organization_id, run_id, seq, payload_sha256, host_count, payload_bytes)
    VALUES (p_organization_id, run_row.id, p_seq, p_payload_sha256, jsonb_array_length(p_hosts), COALESCE(p_payload_bytes, 0));
    FOR entry IN SELECT value FROM jsonb_array_elements(p_hosts) LOOP
        host_ip := (entry ->> 'ip')::inet;
        serial_value := NULLIF(upper(regexp_replace(btrim(COALESCE(entry -> 'snmp' ->> 'serial', '')), '\s+', '', 'g')), '');
        chassis_value := NULLIF(upper(regexp_replace(btrim(COALESCE(entry -> 'snmp' ->> 'chassis_id', '')), '\s+', '', 'g')), '');
        SELECT m.state, m.match_kind, m.asset_ids INTO matched
        FROM tarantula.discovery_match(p_organization_id, revision_row.site_id, host_ip, serial_value, chassis_value) m;
        SELECT * INTO candidate FROM tarantula.discovery_candidates c
        WHERE c.organization_id = p_organization_id AND c.agent_instance_id = run_row.agent_instance_id AND c.ip = host_ip
        FOR UPDATE;
        IF NOT FOUND THEN
            INSERT INTO tarantula.discovery_candidates(organization_id, agent_instance_id, ip, site_id, scope_id, state, match_kind,
                matched_asset_ids, serial_norm, chassis_norm, evidence)
            VALUES (p_organization_id, run_row.agent_instance_id, host_ip, revision_row.site_id, run_row.scope_id, matched.state,
                matched.match_kind, matched.asset_ids, serial_value, chassis_value, entry)
            RETURNING id INTO candidate_id;
        ELSE
            candidate_id := candidate.id;
            changed := (candidate.serial_norm IS NOT NULL AND serial_value IS NOT NULL AND candidate.serial_norm <> serial_value)
                OR (candidate.chassis_norm IS NOT NULL AND chassis_value IS NOT NULL AND candidate.chassis_norm <> chassis_value);
            new_state := CASE
                WHEN candidate.state = 'registered' THEN 'registered'
                WHEN candidate.state = 'ignored' AND NOT changed THEN 'ignored'
                ELSE matched.state END;
            UPDATE tarantula.discovery_candidates SET
                state = new_state, match_kind = matched.match_kind, matched_asset_ids = matched.asset_ids,
                site_id = revision_row.site_id, scope_id = run_row.scope_id,
                serial_norm = CASE WHEN changed OR candidate.serial_norm IS NULL THEN COALESCE(serial_value, serial_norm) ELSE serial_norm END,
                chassis_norm = CASE WHEN changed OR candidate.chassis_norm IS NULL THEN COALESCE(chassis_value, chassis_norm) ELSE chassis_norm END,
                identity_changed_at = CASE WHEN changed THEN clock_timestamp() ELSE identity_changed_at END,
                ignored_by = CASE WHEN new_state = 'ignored' THEN ignored_by ELSE NULL END,
                ignored_at = CASE WHEN new_state = 'ignored' THEN ignored_at ELSE NULL END,
                last_seen_at = clock_timestamp(), seen_count = seen_count + 1, evidence = entry,
                revision = CASE WHEN new_state IS DISTINCT FROM candidate.state OR matched.match_kind IS DISTINCT FROM candidate.match_kind
                    OR matched.asset_ids IS DISTINCT FROM candidate.matched_asset_ids OR changed THEN revision + 1 ELSE revision END
            WHERE id = candidate.id;
        END IF;
        INSERT INTO tarantula.discovery_observations(organization_id, candidate_id, run_id, batch_seq, scope_id, site_id, evidence)
        VALUES (p_organization_id, candidate_id, run_row.id, p_seq, run_row.scope_id, revision_row.site_id, entry);
    END LOOP;
    UPDATE tarantula.discovery_runs SET summary = summary || jsonb_build_object(
        'batches', COALESCE((summary ->> 'batches')::integer, 0) + 1,
        'received_hosts', COALESCE((summary ->> 'received_hosts')::integer, 0) + jsonb_array_length(p_hosts),
        'sanitized_fields', COALESCE((summary ->> 'sanitized_fields')::integer, 0) + p_sanitized)
    WHERE id = run_row.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN CASE WHEN job_row.cancel_requested_at IS NOT NULL THEN 'cancel_requested' ELSE 'ok' END;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Register, step 2: the database re-checks what the API decided
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.discovery_register_commit(p_candidate_id text, p_resolution text, p_asset_id text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    candidate tarantula.discovery_candidates%ROWTYPE;
    asset_row record;
    new_revision bigint;
BEGIN
    IF p_resolution NOT IN ('create', 'link') OR p_asset_id IS NULL OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'invalid registration' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO candidate FROM tarantula.discovery_candidates c
    WHERE c.id = p_candidate_id AND c.organization_id = tarantula.current_organization_id() FOR UPDATE;
    IF NOT FOUND OR candidate.state IN ('registered', 'ignored') THEN
        RAISE EXCEPTION 'no such open candidate in this organization' USING ERRCODE = 'PTA43';
    END IF;
    SELECT a.site_id, a.deleted_at INTO asset_row FROM tarantula.assets a
    WHERE a.organization_id = tarantula.current_organization_id() AND a.id = p_asset_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such asset in this organization' USING ERRCODE = '23503';
    END IF;
    IF asset_row.deleted_at IS NOT NULL
        OR (p_resolution = 'create' AND candidate.state = 'known')
        OR (p_resolution = 'link' AND NOT (p_asset_id = ANY (candidate.matched_asset_ids)))
        OR (p_resolution = 'link' AND asset_row.site_id IS NOT NULL AND asset_row.site_id IS DISTINCT FROM candidate.site_id) THEN
        RAISE EXCEPTION 'this registration is not allowed for this candidate and asset' USING ERRCODE = 'PTA47';
    END IF;
    UPDATE tarantula.discovery_candidates SET state = 'registered', registered_asset_id = p_asset_id,
        registered_resolution = p_resolution, registered_by = tarantula.current_user_id(), registered_at = clock_timestamp(),
        ignored_by = NULL, ignored_at = NULL, revision = revision + 1
    WHERE id = candidate.id
    RETURNING revision INTO new_revision;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN new_revision;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The final state of the run of a job (for the event `discovery.run_finished`)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.discovery_run_final(p_organization_id text, p_job_id text)
RETURNS TABLE (run_id text, scope_id text, state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT r.id, r.scope_id, r.state FROM tarantula.discovery_runs r
    WHERE r.organization_id = p_organization_id AND r.job_id = p_job_id
        AND r.state IN ('completed', 'partial', 'failed', 'cancelled', 'expired');
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.discovery_run_final(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.discovery_run_final(text, text) TO tarantula_runtime;
