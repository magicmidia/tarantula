-- 05-T2 (DEC-022/030/071/074/075/105/126 #4): network discovery on the SERVER. Scopes with immutable revisions,
-- runs, candidates with evidence, an idempotent register. Nothing here sweeps by itself: a person WITH a grant
-- asks for a run over targets inside a scope an administrator wrote; the AGENT probes and reports; a person with
-- `discovery.triage` registers (or ignores) what was found.
--
--   * `discovery_scopes` + `discovery_scope_revisions`: what MAY be probed, by which AGENT, with which protocols
--     and limits. A revision is history (a trigger refuses UPDATE/DELETE, also to the owner); changing a scope is
--     the next revision, removing it a tombstone; the id is never reused. The rules of a scope (IPv4, private
--     ranges, the fixed denial list, ceilings, credentials of the purpose `discovery`) are in the trigger: the API
--     checks them first (`contracts::cidr`), the owner meets them too.
--   * `discovery_runs`: the domain of ONE job (`jobs.kind = 'discovery.run'`): targets, effective hosts, state,
--     summary, the grant it was accepted with and ITS validity (`authorized_until`: DEC-071, the run is never
--     dispatched or started after it). The trigger `discovery_runs_guard` re-checks, on INSERT and also for the
--     owner, that every target is inside the scope and that the effective hosts fit the ceiling (layer 2 of S2-2;
--     layer 1 is the API, layer 3 the AGENT with the signed package). The state of a run is a PROJECTION of the
--     state of its job (`jobs_discovery_sync`), so every way of closing a job (the AGENT, the supervisor, a
--     person) keeps the run right, and the run only moves along legal edges (`discovery_runs_guard`).
--   * `discovery_candidates`: ONE live row per (organization, AGENT, IP) (M5): the same private range in two
--     organizations, or in two sites of one organization served by different AGENTs, are different rows and never
--     merge. `discovery_observations` and `discovery_batches` are append-only trails (retention 90 days,
--     provisional). A batch is idempotent by (run, seq).
--   * The routines are SECURITY DEFINER with a fixed search_path, REVOKEd from PUBLIC, and answer PTA20 when the
--     organization of the context is not the one asked for. The runtime has SELECT only (and INSERT of scopes and
--     revisions, under policy and trigger): every other write is a routine.
--
-- Error codes: PTA20 context, PTA01 AGENT session or binding, PTA40 grant does not cover, PTA41 scope not enabled,
-- PTA42 limit reached, PTA43 candidate not found, PTA44 the AGENT of a scope is not bound, PTA45 credential not
-- allowed in a scope, 23505 name taken, 42501 refused (role, state machine, scope).

-- ---------------------------------------------------------------------------------------------
-- The purpose `discovery` of a credential profile (the guards of 0191 and 0270 already refuse it as an asset
-- credential, as a Git credential and as a notification secret)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.credential_profiles DROP CONSTRAINT credential_profiles_purpose_known;
ALTER TABLE tarantula.credential_profiles
    ADD CONSTRAINT credential_profiles_purpose_known CHECK (purpose IN ('asset', 'git_export', 'notification', 'discovery'));

-- ---------------------------------------------------------------------------------------------
-- Pure helpers (the same arithmetic as `contracts::cidr`)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.discovery_hard_denied(p_range inet) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT p_range && ANY (ARRAY['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '100.100.100.200/32',
        '224.0.0.0/4', '240.0.0.0/4', '255.255.255.255/32']::inet[])
$$;

CREATE FUNCTION tarantula.discovery_private(p_range inet) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT p_range <<= ANY (ARRAY['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10']::inet[])
$$;

-- The disjoint intervals [lo, hi] (as integers) of a list of networks.
CREATE FUNCTION tarantula.discovery_ranges(p_nets cidr[]) RETURNS TABLE (lo bigint, hi bigint)
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT min(grouped.lo), max(grouped.hi)
    FROM (
        SELECT ordered.lo, ordered.hi,
               count(*) FILTER (WHERE ordered.previous_hi IS NULL OR ordered.lo > ordered.previous_hi + 1)
                   OVER (ORDER BY ordered.lo, ordered.hi ROWS UNBOUNDED PRECEDING) AS island
        FROM (
            SELECT bounds.lo, bounds.hi,
                   max(bounds.hi) OVER (ORDER BY bounds.lo, bounds.hi ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS previous_hi
            FROM (
                SELECT (host(network(net))::inet - '0.0.0.0'::inet) AS lo,
                       (host(broadcast(net))::inet - '0.0.0.0'::inet) AS hi
                FROM unnest(p_nets) AS net
            ) bounds
        ) ordered
    ) grouped
    GROUP BY grouped.island
$$;

-- Unique addresses of the targets minus the exclusions (both lists are merged first, so overlap counts once).
CREATE FUNCTION tarantula.discovery_effective_hosts(p_targets cidr[], p_exclude cidr[]) RETURNS bigint
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT (COALESCE((SELECT sum(t.hi - t.lo + 1) FROM tarantula.discovery_ranges(p_targets) t), 0)
          - COALESCE((SELECT sum(GREATEST(0, LEAST(t.hi, e.hi) - GREATEST(t.lo, e.lo) + 1))
                      FROM tarantula.discovery_ranges(p_targets) t, tarantula.discovery_ranges(p_exclude) e), 0))::bigint
$$;

CREATE FUNCTION tarantula.discovery_truncate_refused() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the history of discovery is never truncated' USING ERRCODE = '42501';
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Scopes and their immutable revisions
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.discovery_scopes (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    created_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id)
);

CREATE TABLE tarantula.discovery_scope_revisions (
    organization_id text NOT NULL,
    scope_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    state text NOT NULL CHECK (state IN ('enabled', 'disabled', 'removed')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    site_id text CHECK (site_id IS NULL OR char_length(site_id) BETWEEN 1 AND 64),
    -- The AGENT that probes: bound to the organization and active (the trigger checks it).
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    allow cidr[] NOT NULL CHECK (cardinality(allow) BETWEEN 1 AND 64),
    exclude cidr[] NOT NULL DEFAULT '{}' CHECK (cardinality(exclude) <= 256),
    tcp_ports integer[] NOT NULL DEFAULT '{}' CHECK (cardinality(tcp_ports) <= 16),
    protocols text[] NOT NULL CHECK (cardinality(protocols) BETWEEN 1 AND 5
        AND protocols <@ ARRAY['icmp', 'tcp', 'ssh_banner', 'telnet_banner', 'snmp']::text[]),
    -- Profiles of the purpose `discovery` (at most 3, the order is the priority); never a secret.
    credential_ids text[] NOT NULL DEFAULT '{}' CHECK (cardinality(credential_ids) <= 3),
    -- The community of v2c travels in the clear to every host that answers: off unless an administrator says so.
    allow_snmp_v2c boolean NOT NULL DEFAULT false,
    window_days smallint CHECK (window_days IS NULL OR window_days BETWEEN 1 AND 127),
    window_start_minute smallint CHECK (window_start_minute IS NULL OR window_start_minute BETWEEN 0 AND 1439),
    window_end_minute smallint CHECK (window_end_minute IS NULL OR window_end_minute BETWEEN 0 AND 1439),
    max_hosts integer NOT NULL CHECK (max_hosts BETWEEN 1 AND 4096),
    rate_hosts_per_second integer NOT NULL CHECK (rate_hosts_per_second BETWEEN 1 AND 50),
    concurrency integer NOT NULL CHECK (concurrency BETWEEN 1 AND 64),
    changed_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (scope_id, revision),
    UNIQUE (organization_id, scope_id, revision),
    FOREIGN KEY (organization_id, scope_id) REFERENCES tarantula.discovery_scopes (organization_id, id),
    FOREIGN KEY (organization_id, site_id) REFERENCES tarantula.sites (organization_id, id),
    CONSTRAINT discovery_scope_window_shape CHECK (
        (window_days IS NULL) = (window_start_minute IS NULL)
        AND (window_days IS NULL) = (window_end_minute IS NULL)
        AND (window_start_minute IS NULL OR window_start_minute < window_end_minute))
);
CREATE INDEX discovery_scope_revisions_by_agent ON tarantula.discovery_scope_revisions (organization_id, agent_instance_id, scope_id, revision DESC);
CREATE INDEX discovery_scope_revisions_by_organization ON tarantula.discovery_scope_revisions (organization_id, scope_id, revision DESC);

CREATE FUNCTION tarantula.discovery_scope_revisions_guard() RETURNS trigger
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

    -- The name is unique among the scopes of the organization that are not removed (case ignored).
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
CREATE TRIGGER discovery_scope_revisions_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.discovery_scope_revisions
    FOR EACH ROW EXECUTE FUNCTION tarantula.discovery_scope_revisions_guard();
CREATE FUNCTION tarantula.discovery_scopes_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'a discovery scope is never rewritten or deleted; its id is never reused' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER discovery_scopes_frozen BEFORE UPDATE OR DELETE ON tarantula.discovery_scopes
    FOR EACH ROW EXECUTE FUNCTION tarantula.discovery_scopes_frozen();
CREATE TRIGGER discovery_scopes_truncate BEFORE TRUNCATE ON tarantula.discovery_scopes
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.discovery_truncate_refused();
CREATE TRIGGER discovery_scope_revisions_truncate BEFORE TRUNCATE ON tarantula.discovery_scope_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.discovery_truncate_refused();

-- A credential profile that an enabled or disabled scope still lists cannot be deleted (the code every
-- other use answers: 23503, `409 credential_in_use`).
CREATE FUNCTION tarantula.credential_profiles_discovery_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    used boolean;
BEGIN
    IF NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL THEN
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT EXISTS (
            SELECT 1 FROM tarantula.discovery_scope_revisions revision
            WHERE revision.organization_id = OLD.organization_id AND OLD.id = ANY (revision.credential_ids)
                AND revision.state <> 'removed'
                AND revision.revision = (SELECT max(newest.revision) FROM tarantula.discovery_scope_revisions newest
                                         WHERE newest.scope_id = revision.scope_id)) INTO used;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        IF used THEN
            RAISE EXCEPTION 'the credential profile is used by a discovery scope' USING ERRCODE = '23503';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER credential_profiles_discovery_guard BEFORE UPDATE ON tarantula.credential_profiles
    FOR EACH ROW EXECUTE FUNCTION tarantula.credential_profiles_discovery_guard();

-- ---------------------------------------------------------------------------------------------
-- Runs
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.discovery_runs (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    scope_id text NOT NULL,
    scope_revision bigint NOT NULL,
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    job_id text NOT NULL CHECK (char_length(job_id) BETWEEN 1 AND 64),
    targets cidr[] NOT NULL CHECK (cardinality(targets) BETWEEN 1 AND 64),
    tcp_ports integer[] NOT NULL DEFAULT '{}' CHECK (cardinality(tcp_ports) <= 16),
    protocols text[] NOT NULL CHECK (cardinality(protocols) BETWEEN 1 AND 5),
    effective_hosts integer NOT NULL CHECK (effective_hosts BETWEEN 0 AND 4096),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled', 'expired')),
    wait_reason text CHECK (wait_reason IS NULL OR wait_reason IN (
        'agent_outdated', 'waiting_agent', 'waiting_package', 'waiting_window', 'waiting_slot', 'organization_suspended')),
    failure_code text CHECK (failure_code IS NULL OR failure_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    stopped_reason text CHECK (stopped_reason IS NULL OR stopped_reason IN ('window_closed', 'deadline', 'agent_limit')),
    summary jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(summary) = 'object' AND octet_length(summary::text) <= 8192),
    -- The grant it was accepted with (audit) and the first second WITHOUT its permission (DEC-071).
    grant_id text NOT NULL CHECK (char_length(grant_id) BETWEEN 1 AND 64),
    authorized_until timestamptz NOT NULL,
    requested_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, job_id),
    FOREIGN KEY (organization_id, scope_id, scope_revision)
        REFERENCES tarantula.discovery_scope_revisions (organization_id, scope_id, revision),
    FOREIGN KEY (organization_id, job_id) REFERENCES tarantula.jobs (organization_id, id),
    CONSTRAINT discovery_runs_finished CHECK (
        (state IN ('completed', 'partial', 'failed', 'cancelled', 'expired')) = (finished_at IS NOT NULL)),
    CONSTRAINT discovery_runs_failure_code CHECK ((state = 'failed') = (failure_code IS NOT NULL)),
    CONSTRAINT discovery_runs_wait_while_queued CHECK (wait_reason IS NULL OR state = 'queued')
);
CREATE INDEX discovery_runs_by_organization ON tarantula.discovery_runs (organization_id, seq DESC);
CREATE INDEX discovery_runs_by_agent ON tarantula.discovery_runs (organization_id, agent_instance_id, state, seq);
-- At most ONE open run per scope (the second answers `429 discovery_limit_reached`).
CREATE UNIQUE INDEX discovery_runs_one_open_per_scope ON tarantula.discovery_runs (organization_id, scope_id)
    WHERE state IN ('queued', 'running');

-- The one exception to the append-only trails: the purge routine (owner role, transaction-local switch).
CREATE FUNCTION tarantula.discovery_purging() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT COALESCE(current_setting('tarantula.discovery_purge', true), '') = 'on'
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_runs'::regclass)
$$;

CREATE FUNCTION tarantula.discovery_runs_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revision_row tarantula.discovery_scope_revisions%ROWTYPE;
    target cidr;
    port integer;
    protocol text;
    newest bigint;
    job_kind text;
    organization_status text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF tarantula.discovery_purging() AND OLD.state IN ('completed', 'partial', 'failed', 'cancelled', 'expired') THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'a discovery run is history and is never deleted' USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'INSERT' THEN
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT * INTO revision_row FROM tarantula.discovery_scope_revisions
        WHERE organization_id = NEW.organization_id AND scope_id = NEW.scope_id AND revision = NEW.scope_revision;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'the scope revision does not exist in this organization' USING ERRCODE = '23503';
        END IF;
        SELECT max(x.revision) INTO newest FROM tarantula.discovery_scope_revisions x WHERE x.scope_id = NEW.scope_id;
        IF revision_row.state <> 'enabled' OR revision_row.revision <> newest THEN
            RAISE EXCEPTION 'a run is asked on the current revision of an enabled scope' USING ERRCODE = '42501';
        END IF;
        IF NEW.agent_instance_id <> revision_row.agent_instance_id THEN
            RAISE EXCEPTION 'a run belongs to the AGENT of its scope' USING ERRCODE = '42501';
        END IF;
        -- Layer 2 of S2-2: every target is INSIDE a permitted range and none touches the fixed denial list.
        FOREACH target IN ARRAY NEW.targets LOOP
            IF family(target) <> 4 OR tarantula.discovery_hard_denied(target) THEN
                RAISE EXCEPTION 'a target of the fixed denial list is never probed' USING ERRCODE = '42501';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM unnest(revision_row.allow) AS entry WHERE target <<= entry) THEN
                RAISE EXCEPTION 'a target outside the scope is never probed' USING ERRCODE = '42501';
            END IF;
        END LOOP;
        FOREACH port IN ARRAY NEW.tcp_ports LOOP
            IF NOT (port = ANY (revision_row.tcp_ports)) THEN
                RAISE EXCEPTION 'a port outside the scope is never probed' USING ERRCODE = '42501';
            END IF;
        END LOOP;
        FOREACH protocol IN ARRAY NEW.protocols LOOP
            IF NOT (protocol = ANY (revision_row.protocols)) THEN
                RAISE EXCEPTION 'a protocol outside the scope is never used' USING ERRCODE = '42501';
            END IF;
        END LOOP;
        -- The count is OURS (the caller's number is overwritten): unique addresses minus the exclusions.
        NEW.effective_hosts := LEAST(tarantula.discovery_effective_hosts(NEW.targets, revision_row.exclude), 2147483647);
        IF NEW.effective_hosts < 1 OR NEW.effective_hosts > LEAST(revision_row.max_hosts, 4096) THEN
            RAISE EXCEPTION 'the effective hosts are over the ceiling of the scope' USING ERRCODE = '42501';
        END IF;
        SELECT job.kind INTO job_kind FROM tarantula.jobs job WHERE job.organization_id = NEW.organization_id AND job.id = NEW.job_id;
        IF job_kind IS DISTINCT FROM 'discovery.run' THEN
            RAISE EXCEPTION 'a run is the domain of a discovery job' USING ERRCODE = '23503';
        END IF;
        SELECT status INTO organization_status FROM tarantula.organizations WHERE id = NEW.organization_id;
        IF organization_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'a run is accepted in an active organization' USING ERRCODE = '42501';
        END IF;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        NEW.state := 'queued';
        NEW.wait_reason := COALESCE(NEW.wait_reason, 'waiting_agent');
        NEW.failure_code := NULL;
        NEW.stopped_reason := NULL;
        NEW.summary := '{}'::jsonb;
        NEW.started_at := NULL;
        NEW.finished_at := NULL;
        NEW.created_at := clock_timestamp();
        NEW.updated_at := NEW.created_at;
        NEW.revision := 1;
        RETURN NEW;
    END IF;

    -- UPDATE: identity never changes; a final run is frozen; only the legal edges move the state.
    IF NEW.id <> OLD.id OR NEW.seq <> OLD.seq OR NEW.organization_id <> OLD.organization_id OR NEW.scope_id <> OLD.scope_id
        OR NEW.scope_revision <> OLD.scope_revision OR NEW.agent_instance_id <> OLD.agent_instance_id
        OR NEW.job_id <> OLD.job_id OR NEW.targets <> OLD.targets OR NEW.tcp_ports <> OLD.tcp_ports
        OR NEW.protocols <> OLD.protocols OR NEW.effective_hosts <> OLD.effective_hosts OR NEW.grant_id <> OLD.grant_id
        OR NEW.authorized_until <> OLD.authorized_until OR NEW.requested_by <> OLD.requested_by
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'what a discovery run was asked is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'partial', 'failed', 'cancelled', 'expired') THEN
        RAISE EXCEPTION 'a finished discovery run is frozen' USING ERRCODE = '42501';
    END IF;
    IF NEW.state <> OLD.state AND (OLD.state, NEW.state) NOT IN (
        ('queued', 'running'), ('queued', 'failed'), ('queued', 'cancelled'), ('queued', 'expired'),
        ('running', 'completed'), ('running', 'partial'), ('running', 'failed'), ('running', 'cancelled')) THEN
        RAISE EXCEPTION 'invalid discovery run transition % -> %', OLD.state, NEW.state USING ERRCODE = '42501';
    END IF;
    IF NEW.state <> 'queued' THEN
        NEW.wait_reason := NULL;
    END IF;
    IF NEW.summary IS DISTINCT FROM OLD.summary AND OLD.state <> 'running' THEN
        RAISE EXCEPTION 'the summary of a run is written while it runs' USING ERRCODE = '42501';
    END IF;
    IF NEW.stopped_reason IS DISTINCT FROM OLD.stopped_reason AND OLD.state <> 'running' THEN
        RAISE EXCEPTION 'the early stop of a run is recorded while it runs' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'running' AND OLD.state = 'queued' THEN
        NEW.started_at := clock_timestamp();
    END IF;
    IF NEW.state IN ('completed', 'partial', 'failed', 'cancelled', 'expired') THEN
        NEW.finished_at := clock_timestamp();
    END IF;
    NEW.updated_at := clock_timestamp();
    NEW.revision := OLD.revision + 1;
    RETURN NEW;
END
$$;
CREATE TRIGGER discovery_runs_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.discovery_runs
    FOR EACH ROW EXECUTE FUNCTION tarantula.discovery_runs_guard();
CREATE TRIGGER discovery_runs_truncate BEFORE TRUNCATE ON tarantula.discovery_runs
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.discovery_truncate_refused();

-- ---------------------------------------------------------------------------------------------
-- Batches (idempotency), candidates and their observations
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.discovery_batches (
    organization_id text NOT NULL,
    run_id text NOT NULL,
    seq bigint NOT NULL CHECK (seq BETWEEN 1 AND 1000000),
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    host_count integer NOT NULL CHECK (host_count BETWEEN 0 AND 200),
    payload_bytes integer NOT NULL CHECK (payload_bytes BETWEEN 0 AND 131072),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, run_id, seq),
    FOREIGN KEY (organization_id, run_id) REFERENCES tarantula.discovery_runs (organization_id, id)
);

CREATE TABLE tarantula.discovery_candidates (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    -- The AGENT of the scope that saw it: with the IP, the identity of a candidate (M5).
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    ip inet NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    site_id text,
    scope_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('new', 'known', 'ambiguous', 'ignored', 'registered')),
    match_kind text CHECK (match_kind IS NULL OR match_kind IN ('serial', 'chassis', 'serial_chassis', 'ip_only', 'multiple', 'conflict')),
    matched_asset_ids text[] NOT NULL DEFAULT '{}' CHECK (cardinality(matched_asset_ids) <= 50),
    registered_asset_id text CHECK (registered_asset_id IS NULL OR char_length(registered_asset_id) BETWEEN 1 AND 64),
    registered_resolution text CHECK (registered_resolution IS NULL OR registered_resolution IN ('create', 'link')),
    registered_by text REFERENCES tarantula.users (id),
    registered_at timestamptz,
    ignored_by text REFERENCES tarantula.users (id),
    ignored_at timestamptz,
    -- The identity the evidence showed (normalized): a change is signalled, never silently overwritten.
    serial_norm text CHECK (serial_norm IS NULL OR char_length(serial_norm) BETWEEN 1 AND 64),
    chassis_norm text CHECK (chassis_norm IS NULL OR char_length(chassis_norm) BETWEEN 1 AND 64),
    identity_changed_at timestamptz,
    first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen_count bigint NOT NULL DEFAULT 1 CHECK (seen_count >= 1),
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 8192),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, agent_instance_id, ip),
    FOREIGN KEY (organization_id, site_id) REFERENCES tarantula.sites (organization_id, id),
    CONSTRAINT discovery_candidates_registered_shape CHECK (
        (state = 'registered') = (registered_asset_id IS NOT NULL)
        AND (state = 'registered') = (registered_resolution IS NOT NULL)),
    CONSTRAINT discovery_candidates_known_has_match CHECK (state <> 'known' OR cardinality(matched_asset_ids) = 1)
);
-- ONE asset per `create` (the race of two registrations ends in one asset); a `link` may reuse an asset that
-- another candidate (another AGENT seeing the same host) already linked.
CREATE UNIQUE INDEX discovery_candidates_one_asset_per_create ON tarantula.discovery_candidates (organization_id, registered_asset_id)
    WHERE registered_resolution = 'create';
CREATE INDEX discovery_candidates_by_organization ON tarantula.discovery_candidates (organization_id, ip, id);
CREATE INDEX discovery_candidates_by_state ON tarantula.discovery_candidates (organization_id, state, last_seen_at DESC, id);

CREATE TABLE tarantula.discovery_observations (
    seq bigint GENERATED ALWAYS AS IDENTITY,
    organization_id text NOT NULL,
    candidate_id text NOT NULL,
    run_id text NOT NULL,
    batch_seq bigint NOT NULL,
    scope_id text NOT NULL,
    site_id text,
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 8192),
    -- The CENTRAL instant (the AGENT clock is not trusted, DEC-036).
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, seq),
    FOREIGN KEY (organization_id, candidate_id) REFERENCES tarantula.discovery_candidates (organization_id, id),
    FOREIGN KEY (organization_id, run_id) REFERENCES tarantula.discovery_runs (organization_id, id)
);
CREATE INDEX discovery_observations_by_candidate ON tarantula.discovery_observations (organization_id, candidate_id, seq DESC);
CREATE INDEX discovery_observations_by_site ON tarantula.discovery_observations (organization_id, site_id, candidate_id);
CREATE INDEX discovery_observations_by_age ON tarantula.discovery_observations (observed_at);

CREATE FUNCTION tarantula.discovery_trail_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' AND tarantula.discovery_purging() THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'the trail of discovery is append-only' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER discovery_batches_guard BEFORE UPDATE OR DELETE ON tarantula.discovery_batches
    FOR EACH ROW EXECUTE FUNCTION tarantula.discovery_trail_guard();
CREATE TRIGGER discovery_observations_guard BEFORE UPDATE OR DELETE ON tarantula.discovery_observations
    FOR EACH ROW EXECUTE FUNCTION tarantula.discovery_trail_guard();
CREATE TRIGGER discovery_batches_truncate BEFORE TRUNCATE ON tarantula.discovery_batches
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.discovery_truncate_refused();
CREATE TRIGGER discovery_observations_truncate BEFORE TRUNCATE ON tarantula.discovery_observations
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.discovery_truncate_refused();

CREATE FUNCTION tarantula.discovery_candidates_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF tarantula.discovery_purging() AND OLD.state <> 'registered' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'a candidate is never deleted but by the purge, and a registered one never' USING ERRCODE = '42501';
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.agent_instance_id <> OLD.agent_instance_id
        OR NEW.ip <> OLD.ip OR NEW.first_seen_at <> OLD.first_seen_at THEN
        RAISE EXCEPTION 'the identity of a candidate is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state = 'registered' AND (
        NEW.state <> 'registered' OR NEW.registered_asset_id <> OLD.registered_asset_id
        OR NEW.registered_resolution <> OLD.registered_resolution OR NEW.registered_by IS DISTINCT FROM OLD.registered_by) THEN
        RAISE EXCEPTION 'a registered candidate keeps its link' USING ERRCODE = '42501';
    END IF;
    IF OLD.state <> 'registered' AND NEW.state = 'registered' AND NEW.registered_by IS NULL THEN
        RAISE EXCEPTION 'a registration names the person who made it' USING ERRCODE = '42501';
    END IF;
    IF NEW.seen_count < OLD.seen_count OR NEW.last_seen_at < OLD.last_seen_at THEN
        RAISE EXCEPTION 'what was seen only grows' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER discovery_candidates_guard BEFORE UPDATE OR DELETE ON tarantula.discovery_candidates
    FOR EACH ROW EXECUTE FUNCTION tarantula.discovery_candidates_guard();
CREATE TRIGGER discovery_candidates_truncate BEFORE TRUNCATE ON tarantula.discovery_candidates
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.discovery_truncate_refused();

-- ---------------------------------------------------------------------------------------------
-- The state of a run is a projection of the state of its job
-- ---------------------------------------------------------------------------------------------

-- BEFORE: a discovery job is handed out, and started, only inside the validity it was accepted with, and a job
-- is never handed out in an organization that is suspended (the declared exception to DEC-071, Pergunta 11).
CREATE FUNCTION tarantula.jobs_discovery_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    valid_until timestamptz;
    organization_status text;
BEGIN
    IF NEW.state = 'dispatched' OR (OLD.state = 'dispatched' AND NEW.state = 'running') THEN
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT run.authorized_until INTO valid_until FROM tarantula.discovery_runs run
        WHERE run.organization_id = OLD.organization_id AND run.job_id = OLD.id;
        SELECT status INTO organization_status FROM tarantula.organizations WHERE id = OLD.organization_id;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        IF valid_until IS NULL OR valid_until <= clock_timestamp() THEN
            RAISE EXCEPTION 'a discovery run is never handed out or started after the validity it was accepted with' USING ERRCODE = '42501';
        END IF;
        IF NEW.state = 'dispatched' AND organization_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'a discovery run is not handed out in a suspended organization' USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER jobs_discovery_guard BEFORE UPDATE ON tarantula.jobs
    FOR EACH ROW WHEN (OLD.kind = 'discovery.run' AND (NEW.state IS DISTINCT FROM OLD.state OR NEW.fencing_token IS DISTINCT FROM OLD.fencing_token))
    EXECUTE FUNCTION tarantula.jobs_discovery_guard();

-- AFTER: the run follows the job (and the audit of the transition is written ONCE, here: nobody acted, DEC-105:
-- ids, counts and codes only).
CREATE FUNCTION tarantula.jobs_discovery_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    target text;
    code text;
    run_row tarantula.discovery_runs%ROWTYPE;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO run_row FROM tarantula.discovery_runs WHERE organization_id = NEW.organization_id AND job_id = NEW.id;
    IF NOT FOUND OR run_row.state IN ('completed', 'partial', 'failed', 'cancelled', 'expired') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    END IF;
    IF NEW.state = 'running' THEN
        target := 'running';
    ELSIF NEW.state = 'dispatched' THEN
        -- Handed out, not started: nobody is waiting any more (the reason is cleared), the run stays queued.
        UPDATE tarantula.discovery_runs SET wait_reason = NULL WHERE id = run_row.id AND wait_reason IS NOT NULL;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    ELSIF NEW.state = 'completed' THEN
        target := CASE WHEN run_row.stopped_reason IS NOT NULL THEN 'partial' ELSE 'completed' END;
    ELSIF NEW.state = 'failed' THEN
        target := 'failed';
        code := COALESCE(NEW.failure_code, 'agent_failed');
    ELSIF NEW.state = 'cancelled' THEN
        IF NEW.closed_reason = 'authorization_expired' THEN
            target := 'failed';
            code := 'authorization_expired';
        ELSIF NEW.closed_reason = 'scope_changed' THEN
            target := 'failed';
            code := 'scope_changed';
        ELSIF NEW.closed_reason = 'not_started' THEN
            target := 'expired';
        ELSE
            target := 'cancelled';
        END IF;
    ELSE
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    END IF;
    IF run_row.state = target THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NEW;
    END IF;
    -- A queued run that never ran can end only by failing, cancelling or expiring (never `completed`).
    UPDATE tarantula.discovery_runs SET state = target, failure_code = code WHERE id = run_row.id;
    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, NEW.organization_id, 'discovery.run_' || CASE target WHEN 'running' THEN 'started' ELSE target END,
            CASE target WHEN 'failed' THEN 'failed' ELSE 'completed' END, gen_random_uuid()::text,
            jsonb_strip_nulls(jsonb_build_object('run_id', run_row.id, 'scope_id', run_row.scope_id,
                'target_count', cardinality(run_row.targets), 'host_count', run_row.effective_hosts,
                'grant_id', run_row.grant_id, 'code', code)));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;
CREATE TRIGGER jobs_discovery_sync AFTER UPDATE ON tarantula.jobs
    FOR EACH ROW WHEN (OLD.kind = 'discovery.run' AND NEW.state IS DISTINCT FROM OLD.state)
    EXECUTE FUNCTION tarantula.jobs_discovery_sync();

-- ---------------------------------------------------------------------------------------------
-- Row security: FORCED everywhere
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.discovery_scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_scopes FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_scope_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_scope_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_batches FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_candidates ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_candidates FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.discovery_observations FORCE ROW LEVEL SECURITY;

-- Reading: any active member of an active organization (the application narrows an operator to the sites of
-- the grants of its own: S2-15) and the global administrator.
CREATE POLICY discovery_scopes_read ON tarantula.discovery_scopes FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id()
        AND EXISTS (SELECT 1 FROM tarantula.organizations organization
                    JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                    WHERE organization.id = discovery_scopes.organization_id AND organization.status = 'active'
                        AND membership.user_id = tarantula.current_user_id() AND membership.status = 'active')));
CREATE POLICY discovery_scope_revisions_read ON tarantula.discovery_scope_revisions FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id()
        AND EXISTS (SELECT 1 FROM tarantula.organizations organization
                    JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                    WHERE organization.id = discovery_scope_revisions.organization_id AND organization.status = 'active'
                        AND membership.user_id = tarantula.current_user_id() AND membership.status = 'active')));
CREATE POLICY discovery_runs_read ON tarantula.discovery_runs FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id()
        AND EXISTS (SELECT 1 FROM tarantula.organizations organization
                    JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                    WHERE organization.id = discovery_runs.organization_id AND organization.status = 'active'
                        AND membership.user_id = tarantula.current_user_id() AND membership.status = 'active')));
CREATE POLICY discovery_candidates_read ON tarantula.discovery_candidates FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id()
        AND EXISTS (SELECT 1 FROM tarantula.organizations organization
                    JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                    WHERE organization.id = discovery_candidates.organization_id AND organization.status = 'active'
                        AND membership.user_id = tarantula.current_user_id() AND membership.status = 'active')));
CREATE POLICY discovery_observations_read ON tarantula.discovery_observations FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id()
        AND EXISTS (SELECT 1 FROM tarantula.organizations organization
                    JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                    WHERE organization.id = discovery_observations.organization_id AND organization.status = 'active'
                        AND membership.user_id = tarantula.current_user_id() AND membership.status = 'active')));

-- Writing a scope: an administrator of the organization (global included), in the request.
CREATE POLICY discovery_scopes_insert ON tarantula.discovery_scopes FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id) AND created_by = tarantula.current_user_id());
CREATE POLICY discovery_scope_revisions_insert ON tarantula.discovery_scope_revisions FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));

-- Everything else is written by the routines (the owner role), never by the runtime. The owner has a policy on
-- every table so that its own statements REACH the guards (a trigger that raises) instead of seeing no row.
CREATE POLICY discovery_scopes_owner_role ON tarantula.discovery_scopes
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_scopes'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_scopes'::regclass));
CREATE POLICY discovery_scope_revisions_owner_role ON tarantula.discovery_scope_revisions
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_scope_revisions'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_scope_revisions'::regclass));
CREATE POLICY discovery_runs_owner_role ON tarantula.discovery_runs
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_runs'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_runs'::regclass));
CREATE POLICY discovery_batches_owner_role ON tarantula.discovery_batches
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_batches'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_batches'::regclass));
CREATE POLICY discovery_candidates_owner_role ON tarantula.discovery_candidates
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_candidates'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_candidates'::regclass));
CREATE POLICY discovery_observations_owner_role ON tarantula.discovery_observations
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_observations'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.discovery_observations'::regclass));

REVOKE ALL ON tarantula.discovery_scopes, tarantula.discovery_scope_revisions, tarantula.discovery_runs,
    tarantula.discovery_batches, tarantula.discovery_candidates, tarantula.discovery_observations FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.discovery_scopes, tarantula.discovery_scope_revisions TO tarantula_runtime;
GRANT SELECT ON tarantula.discovery_runs, tarantula.discovery_candidates, tarantula.discovery_observations TO tarantula_runtime;

-- What the system records (nobody acted): the run transitions and the batch refused for leaving its scope.
CREATE POLICY audit_events_discovery_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND action IN ('discovery.run_started', 'discovery.run_completed', 'discovery.run_partial', 'discovery.run_failed',
                       'discovery.run_cancelled', 'discovery.run_expired', 'discovery.result_out_of_scope')
        AND outcome IN ('completed', 'failed', 'denied')
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass));

-- ---------------------------------------------------------------------------------------------
-- Creating a run (the job is accepted by the caller in the same transaction)
-- ---------------------------------------------------------------------------------------------

-- Re-checks, under lock, that the grant is the caller's, active and covers the scope; applies the limits of
-- the organization (2 open runs) and of the scope (1). The grant window ends at `p_authorized_until` or later.
CREATE FUNCTION tarantula.discovery_run_create(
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
    -- The grant: the caller's, of this organization, for discovery, active, whole scope or the site of the scope.
    SELECT g.valid_until, g.valid_from INTO grant_row FROM tarantula.operator_grants g
    WHERE g.id = p_grant_id AND g.organization_id = p_organization_id AND g.user_id = tarantula.current_user_id()
        AND g.capability = 'discovery.run' AND g.status = 'active'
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
-- Dispatch: the runs an AGENT may be given now (05-T0: the minor is filtered IN the query)
-- ---------------------------------------------------------------------------------------------

-- Reads the queued runs of THIS AGENT in this organization in order of arrival and decides, for each, whether it
-- may go now or WHY it waits, writing the reason (what the API shows). Returns the runs to hand out, locked for
-- the transaction of the caller (`FOR UPDATE SKIP LOCKED`). At most one run per AGENT is in motion: the others wait
-- their turn (`waiting_slot`). An organization that is suspended hands out nothing (the declared exception to
-- DEC-071: the package is empty, the AGENT would refuse it). A run whose authorization ended, or whose scope
-- moved on, is never handed out (the supervisor closes it).
CREATE FUNCTION tarantula.discovery_dispatch_candidates(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer, p_negotiated_minor integer, p_required_minor integer)
RETURNS TABLE (run_id text, job_id text, scope_id text, scope_revision bigint, targets text[], tcp_ports integer[],
               protocols text[], max_hosts integer, rate_hosts_per_second integer, concurrency integer, attempt integer,
               authorized_until_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
    busy boolean;
    picked integer := 0;
    candidate record;
    reason text;
    now_utc timestamp := clock_timestamp() AT TIME ZONE 'UTC';
    weekday integer := extract(isodow FROM now_utc)::integer - 1;
    minute_of_day integer := extract(hour FROM now_utc)::integer * 60 + extract(minute FROM now_utc)::integer;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 16 OR p_negotiated_minor IS NULL OR p_required_minor IS NULL THEN
        RAISE EXCEPTION 'invalid dispatch request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active' INTO organization_active FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    SELECT EXISTS (
        SELECT 1 FROM tarantula.discovery_runs run
        JOIN tarantula.jobs job ON job.organization_id = run.organization_id AND job.id = run.job_id
        WHERE run.organization_id = p_organization_id AND run.agent_instance_id = p_agent AND run.state IN ('queued', 'running')
            AND (job.state = 'running' OR (job.state = 'dispatched' AND job.lease_expires_at > clock_timestamp()))) INTO busy;
    FOR candidate IN
        SELECT run.id AS run_id, run.job_id, run.scope_id, run.scope_revision, run.wait_reason AS current_reason,
               run.targets, run.tcp_ports, run.protocols, run.authorized_until, job.attempt,
               revision_row.state AS scope_state, revision_row.max_hosts, revision_row.rate_hosts_per_second,
               revision_row.concurrency, revision_row.window_days, revision_row.window_start_minute,
               revision_row.window_end_minute, revision_row.created_at AS scope_created_at,
               revision_row.revision = (SELECT max(newest.revision) FROM tarantula.discovery_scope_revisions newest
                                        WHERE newest.scope_id = revision_row.scope_id) AS scope_is_current
        FROM tarantula.discovery_runs run
        JOIN tarantula.jobs job ON job.organization_id = run.organization_id AND job.id = run.job_id
        JOIN tarantula.discovery_scope_revisions revision_row ON revision_row.organization_id = run.organization_id
            AND revision_row.scope_id = run.scope_id AND revision_row.revision = run.scope_revision
        WHERE run.organization_id = p_organization_id AND run.agent_instance_id = p_agent AND run.state = 'queued'
            AND job.cancel_requested_at IS NULL
            AND (job.state = 'accepted' OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp()))
        ORDER BY run.seq
        FOR UPDATE OF job SKIP LOCKED
    LOOP
        IF candidate.authorized_until <= clock_timestamp() OR NOT candidate.scope_is_current OR candidate.scope_state <> 'enabled' THEN
            CONTINUE;
        END IF;
        reason := CASE
            WHEN NOT organization_active THEN 'organization_suspended'
            -- 05-T0 (H2): a session that did not negotiate the minor of discovery is never offered a run.
            WHEN p_negotiated_minor < p_required_minor THEN 'agent_outdated'
            -- The AGENT has confirmed a package ISSUED after this revision of the scope existed.
            WHEN NOT EXISTS (
                SELECT 1 FROM tarantula.operation_packages package
                WHERE package.agent_instance_id = p_agent AND package.organization_id = p_organization_id
                    AND package.acked_revision = package.revision AND package.ack_stored IS TRUE
                    AND package.valid_until > clock_timestamp() AND package.issued_at >= candidate.scope_created_at)
                THEN 'waiting_package'
            WHEN candidate.window_days IS NOT NULL AND NOT (
                ((candidate.window_days >> weekday) & 1) = 1
                AND minute_of_day >= candidate.window_start_minute AND minute_of_day < candidate.window_end_minute)
                THEN 'waiting_window'
            WHEN busy OR picked >= 1 THEN 'waiting_slot'
            ELSE NULL END;
        IF reason IS DISTINCT FROM candidate.current_reason THEN
            UPDATE tarantula.discovery_runs SET wait_reason = reason WHERE id = candidate.run_id AND state = 'queued';
        END IF;
        IF reason IS NULL AND picked < p_limit THEN
            picked := picked + 1;
            run_id := candidate.run_id;
            job_id := candidate.job_id;
            scope_id := candidate.scope_id;
            scope_revision := candidate.scope_revision;
            targets := ARRAY(SELECT t::text FROM unnest(candidate.targets) AS t);
            tcp_ports := candidate.tcp_ports;
            protocols := candidate.protocols;
            max_hosts := candidate.max_hosts;
            rate_hosts_per_second := candidate.rate_hosts_per_second;
            concurrency := candidate.concurrency;
            attempt := candidate.attempt;
            authorized_until_unix := floor(extract(epoch FROM candidate.authorized_until))::bigint;
            RETURN NEXT;
        END IF;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The scopes of the signed package of an AGENT (NULL when this AGENT has no scope at all: the content of its
-- package, and so its hash, stays what it was before discovery existed)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.discovery_package_scopes(p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    authority record;
    result jsonb;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid package request' USING ERRCODE = '22023';
    END IF;
    SELECT a.binding_revision, a.is_active INTO authority FROM tarantula.operation_package_authority(p_agent, p_epoch, p_organization_id) a;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF NOT EXISTS (SELECT 1 FROM tarantula.discovery_scope_revisions r
                   WHERE r.organization_id = p_organization_id AND r.agent_instance_id = p_agent) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN NULL;
    END IF;
    IF NOT authority.is_active THEN
        -- A suspended organization (or a revoked binding) issues an EMPTY package: it authorizes nothing.
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN '[]'::jsonb;
    END IF;
    SELECT COALESCE(jsonb_agg(entry.document ORDER BY entry.is_enabled DESC, entry.created_at DESC, entry.scope_id), '[]'::jsonb)
    INTO result
    FROM (
        SELECT latest.scope_id, latest.created_at, latest.state = 'enabled' AS is_enabled,
               CASE WHEN latest.state = 'enabled' THEN jsonb_build_object(
                   'scope_id', latest.scope_id, 'revision', latest.revision, 'state', latest.state,
                   'allow', to_jsonb(ARRAY(SELECT a::text FROM unnest(latest.allow) a)),
                   'exclude', to_jsonb(ARRAY(SELECT e::text FROM unnest(latest.exclude) e)),
                   'tcp_ports', to_jsonb(latest.tcp_ports), 'protocols', to_jsonb(latest.protocols),
                   'credentials', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                           'credential_id', c.id, 'priority', ordinal.pos, 'secret_revision', c.secret_revision,
                           'expires_at_unix_seconds', COALESCE(floor(extract(epoch FROM c.expires_at))::bigint, 0))
                           ORDER BY ordinal.pos)
                       FROM unnest(latest.credential_ids) WITH ORDINALITY AS ordinal(credential_id, pos)
                       JOIN tarantula.credential_profiles c ON c.organization_id = latest.organization_id AND c.id = ordinal.credential_id
                       WHERE c.deleted_at IS NULL), '[]'::jsonb),
                   'allow_snmp_v2c', latest.allow_snmp_v2c,
                   'window', CASE WHEN latest.window_days IS NULL THEN NULL ELSE jsonb_build_object(
                       'days_mask', latest.window_days, 'start_minute_utc', latest.window_start_minute,
                       'end_minute_utc', latest.window_end_minute) END,
                   'max_hosts', latest.max_hosts, 'rate_hosts_per_second', latest.rate_hosts_per_second,
                   'concurrency', latest.concurrency)
                   -- A tombstone carries no list: the AGENT stops using the scope.
                   ELSE jsonb_build_object('scope_id', latest.scope_id, 'revision', latest.revision, 'state', latest.state) END AS document
        FROM (
            SELECT DISTINCT ON (r.scope_id) r.* FROM tarantula.discovery_scope_revisions r
            WHERE r.organization_id = p_organization_id ORDER BY r.scope_id, r.revision DESC
        ) latest
        WHERE latest.agent_instance_id = p_agent
        ORDER BY (latest.state = 'enabled') DESC, latest.created_at DESC, latest.scope_id
        LIMIT p_limit
    ) entry;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN result;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Matching a candidate with the inventory (inside ONE organization; nothing is linked by itself)
-- ---------------------------------------------------------------------------------------------

-- Strong rules: the normalized serial equals `assets.serial_number` (normalized), and the chassis equals the fact
-- `chassis_id` of the asset IF it exists (05-D1: the fact is not collected today, so this rule is inert in
-- production). Weak rule: the IP equals `management_ip` RESTRICTED TO THE SITE of the scope (M5: the same private
-- range repeats between sites). `known` only with EXACTLY one asset by each strong rule used and no other asset by
-- any rule; `ambiguous` for several, for strong and weak pointing at different assets, or only the weak one
-- (`ip_only`: an address is reused, it does not identify); otherwise `new`.
CREATE FUNCTION tarantula.discovery_match(p_organization_id text, p_site_id text, p_ip inet, p_serial_norm text, p_chassis_norm text)
RETURNS TABLE (state text, match_kind text, asset_ids text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    by_serial text[] := '{}';
    by_chassis text[] := '{}';
    by_ip text[] := '{}';
    strong text[];
    everything text[];
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF p_serial_norm IS NOT NULL THEN
        SELECT COALESCE(array_agg(a.id ORDER BY a.id), '{}') INTO by_serial FROM tarantula.assets a
        WHERE a.organization_id = p_organization_id AND a.deleted_at IS NULL
            AND upper(regexp_replace(btrim(COALESCE(a.serial_number, '')), '\s+', '', 'g')) = p_serial_norm;
    END IF;
    IF p_chassis_norm IS NOT NULL THEN
        SELECT COALESCE(array_agg(a.id ORDER BY a.id), '{}') INTO by_chassis FROM tarantula.assets a
        JOIN tarantula.asset_facts fact ON fact.organization_id = a.organization_id AND fact.asset_id = a.id AND fact.name = 'chassis_id'
        WHERE a.organization_id = p_organization_id AND a.deleted_at IS NULL
            AND jsonb_typeof(fact.value) = 'string'
            AND upper(regexp_replace(btrim(fact.value #>> '{}'), '\s+', '', 'g')) = p_chassis_norm;
    END IF;
    SELECT COALESCE(array_agg(a.id ORDER BY a.id), '{}') INTO by_ip FROM tarantula.assets a
    WHERE a.organization_id = p_organization_id AND a.deleted_at IS NULL AND a.management_ip = host(p_ip)
        AND a.site_id IS NOT DISTINCT FROM p_site_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    strong := ARRAY(SELECT DISTINCT x FROM unnest(by_serial || by_chassis) x ORDER BY x);
    everything := ARRAY(SELECT DISTINCT x FROM unnest(by_serial || by_chassis || by_ip) x ORDER BY x);
    IF cardinality(everything) > 50 THEN
        everything := everything[1:50];
    END IF;
    IF cardinality(everything) = 0 THEN
        RETURN QUERY SELECT 'new'::text, NULL::text, '{}'::text[];
    ELSIF cardinality(by_serial) <= 1 AND cardinality(by_chassis) <= 1 AND cardinality(strong) = 1
        AND cardinality(everything) = 1 THEN
        RETURN QUERY SELECT 'known'::text,
            CASE WHEN cardinality(by_serial) = 1 AND cardinality(by_chassis) = 1 THEN 'serial_chassis'
                 WHEN cardinality(by_serial) = 1 THEN 'serial' ELSE 'chassis' END,
            everything;
    ELSE
        RETURN QUERY SELECT 'ambiguous'::text,
            CASE WHEN cardinality(strong) = 0 THEN 'ip_only'
                 WHEN cardinality(strong) > 1 THEN 'multiple' ELSE 'conflict' END,
            everything;
    END IF;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Ingesting a batch of the AGENT (lease and fencing as in 03-T13; idempotent by (run, seq))
-- ---------------------------------------------------------------------------------------------

-- Returns: `ok`, `duplicate` (the same (run, seq) with the same content: nothing is applied twice), `conflict` (the
-- same (run, seq) with OTHER content), `stale` (not the AGENT, the fencing token or the state of a live lease),
-- `out_of_scope` (some host is outside the effective targets, the ports, the protocols or the credentials of the
-- run: NOTHING of the batch is written, the run FAILS `agent_out_of_scope` and the refusal is audited), or
-- `cancel_requested` (applied; the AGENT must stop). `p_hosts` is the validated JSON array of `Host`
-- (`contracts::discovery_batch`), already without control characters.
CREATE FUNCTION tarantula.discovery_ingest_batch(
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

    -- Every host must be an EFFECTIVE target of THIS run and the evidence must stay inside what the run asked.
    FOR entry IN SELECT value FROM jsonb_array_elements(p_hosts) LOOP
        host_ip := (entry ->> 'ip')::inet;
        IF NOT EXISTS (SELECT 1 FROM unnest(run_row.targets) AS target WHERE host_ip <<= target)
            OR EXISTS (SELECT 1 FROM unnest(revision_row.exclude) AS excluded WHERE host_ip <<= excluded)
            OR tarantula.discovery_hard_denied(host_ip) THEN
            violations := violations + 1;
            CONTINUE;
        END IF;
        IF NOT ((entry ->> 'via') = ANY (run_row.protocols)) THEN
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

-- The AGENT's own account of the end of a run (`JobFinish.report`): counts, `icmp_unavailable` and, if it stopped
-- early, why (the run is then `partial`). Written while the run runs, before its job is closed.
CREATE FUNCTION tarantula.discovery_record_summary(
    p_agent bytea, p_organization_id text, p_job_id text, p_fencing_token bigint, p_probed integer, p_alive integer,
    p_icmp_unavailable boolean, p_refused integer, p_stopped_reason text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    updated integer;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_stopped_reason IS NOT NULL AND p_stopped_reason NOT IN ('window_closed', 'deadline', 'agent_limit') THEN
        RAISE EXCEPTION 'invalid discovery summary' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.discovery_runs run SET
        summary = run.summary || jsonb_build_object('probed', p_probed, 'alive', p_alive,
            'icmp_unavailable', p_icmp_unavailable, 'refused', p_refused),
        stopped_reason = p_stopped_reason
    FROM tarantula.jobs job
    WHERE run.organization_id = p_organization_id AND run.job_id = p_job_id AND run.state = 'running'
        AND job.organization_id = run.organization_id AND job.id = run.job_id AND job.agent_instance_id = p_agent
        AND job.fencing_token = p_fencing_token;
    GET DIAGNOSTICS updated = ROW_COUNT;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN updated = 1;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Triage and register (idempotent; the match is recomputed UNDER the lock)
-- ---------------------------------------------------------------------------------------------

-- Re-evaluates the candidate against the inventory (caller holds the row lock). Moves a non-final candidate to the
-- state the inventory says; an ignored one stays ignored.
CREATE FUNCTION tarantula.discovery_candidate_refresh(p_candidate_id text) RETURNS tarantula.discovery_candidates
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    candidate tarantula.discovery_candidates%ROWTYPE;
    matched record;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO candidate FROM tarantula.discovery_candidates WHERE id = p_candidate_id
        AND organization_id = tarantula.current_organization_id() FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RAISE EXCEPTION 'no such candidate in this organization' USING ERRCODE = 'PTA43';
    END IF;
    IF candidate.state NOT IN ('registered') THEN
        SELECT m.state, m.match_kind, m.asset_ids INTO matched
        FROM tarantula.discovery_match(candidate.organization_id, candidate.site_id, candidate.ip, candidate.serial_norm, candidate.chassis_norm) m;
        UPDATE tarantula.discovery_candidates SET
            state = CASE WHEN candidate.state = 'ignored' THEN 'ignored' ELSE matched.state END,
            match_kind = matched.match_kind, matched_asset_ids = matched.asset_ids,
            revision = CASE WHEN candidate.match_kind IS DISTINCT FROM matched.match_kind
                OR candidate.matched_asset_ids IS DISTINCT FROM matched.asset_ids
                OR (candidate.state <> 'ignored' AND candidate.state IS DISTINCT FROM matched.state)
                THEN revision + 1 ELSE revision END
        WHERE id = candidate.id RETURNING * INTO candidate;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN candidate;
END
$$;

-- `ignore` / `restore`. Returns the outcome: `ok`, `revision_conflict`, `registered`.
CREATE FUNCTION tarantula.discovery_candidate_triage(p_candidate_id text, p_action text, p_expected_revision bigint)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    candidate tarantula.discovery_candidates%ROWTYPE;
    matched record;
BEGIN
    IF p_action NOT IN ('ignore', 'restore') OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'invalid triage' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO candidate FROM tarantula.discovery_candidates WHERE id = p_candidate_id
        AND organization_id = tarantula.current_organization_id() FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RAISE EXCEPTION 'no such candidate in this organization' USING ERRCODE = 'PTA43';
    END IF;
    IF candidate.state = 'registered' THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'registered';
    END IF;
    -- Idempotent: ignoring an ignored candidate (or restoring one that is not) changes nothing.
    IF (p_action = 'ignore' AND candidate.state = 'ignored') OR (p_action = 'restore' AND candidate.state <> 'ignored') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'ok';
    END IF;
    IF candidate.revision <> p_expected_revision THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'revision_conflict';
    END IF;
    IF p_action = 'ignore' THEN
        UPDATE tarantula.discovery_candidates SET state = 'ignored', ignored_by = tarantula.current_user_id(),
            ignored_at = clock_timestamp(), revision = revision + 1 WHERE id = candidate.id;
    ELSE
        SELECT m.state, m.match_kind, m.asset_ids INTO matched
        FROM tarantula.discovery_match(candidate.organization_id, candidate.site_id, candidate.ip, candidate.serial_norm, candidate.chassis_norm) m;
        UPDATE tarantula.discovery_candidates SET state = matched.state, match_kind = matched.match_kind,
            matched_asset_ids = matched.asset_ids, ignored_by = NULL, ignored_at = NULL, revision = revision + 1
        WHERE id = candidate.id;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN 'ok';
END
$$;

-- Step 1 of a registration: locks the candidate, recomputes the match and decides. Outcomes: `already` (idempotent:
-- the same resolution again), `registered_otherwise`, `revision_conflict`, `ignored`, `already_known` (create over a
-- known one), `ambiguity_unacknowledged`, `asset_not_matched` (link to an asset the match did not name), `proceed`.
CREATE FUNCTION tarantula.discovery_register_check(
    p_candidate_id text, p_resolution text, p_expected_revision bigint, p_acknowledge boolean, p_asset_id text)
RETURNS TABLE (outcome text, ip text, serial text, site_id text, asset_id text, matched_asset_ids text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    candidate tarantula.discovery_candidates%ROWTYPE;
BEGIN
    IF p_resolution NOT IN ('create', 'link') OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'invalid registration' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO candidate FROM tarantula.discovery_candidates c WHERE c.id = p_candidate_id
        AND c.organization_id = tarantula.current_organization_id() FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RAISE EXCEPTION 'no such candidate in this organization' USING ERRCODE = 'PTA43';
    END IF;
    IF candidate.state = 'registered' THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN QUERY SELECT CASE WHEN candidate.registered_resolution = p_resolution
                                  AND (p_resolution = 'create' OR candidate.registered_asset_id = p_asset_id)
                                 THEN 'already' ELSE 'registered_otherwise' END,
            NULL::text, NULL::text, NULL::text, candidate.registered_asset_id, candidate.matched_asset_ids;
        RETURN;
    END IF;
    IF candidate.revision <> p_expected_revision THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN QUERY SELECT 'revision_conflict'::text, NULL::text, NULL::text, NULL::text, NULL::text, candidate.matched_asset_ids;
        RETURN;
    END IF;
    candidate := tarantula.discovery_candidate_refresh(candidate.id);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF candidate.state = 'ignored' THEN
        RETURN QUERY SELECT 'ignored'::text, NULL::text, NULL::text, NULL::text, NULL::text, candidate.matched_asset_ids;
    ELSIF p_resolution = 'create' AND candidate.state = 'known' THEN
        RETURN QUERY SELECT 'already_known'::text, NULL::text, NULL::text, NULL::text, NULL::text, candidate.matched_asset_ids;
    ELSIF p_resolution = 'create' AND candidate.state = 'ambiguous' AND NOT COALESCE(p_acknowledge, false) THEN
        RETURN QUERY SELECT 'ambiguity_unacknowledged'::text, NULL::text, NULL::text, NULL::text, NULL::text, candidate.matched_asset_ids;
    ELSIF p_resolution = 'link' AND (p_asset_id IS NULL OR NOT (p_asset_id = ANY (candidate.matched_asset_ids))) THEN
        RETURN QUERY SELECT 'asset_not_matched'::text, NULL::text, NULL::text, NULL::text, NULL::text, candidate.matched_asset_ids;
    ELSE
        RETURN QUERY SELECT 'proceed'::text, host(candidate.ip), candidate.evidence -> 'snmp' ->> 'serial',
            candidate.site_id, p_asset_id, candidate.matched_asset_ids;
    END IF;
END
$$;

-- Step 2: marks the candidate registered with the asset the caller just created or chose. The unique index makes a
-- second `create` for the same asset impossible; the row is still locked by step 1 in the same transaction.
CREATE FUNCTION tarantula.discovery_register_commit(p_candidate_id text, p_resolution text, p_asset_id text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    new_revision bigint;
BEGIN
    IF p_resolution NOT IN ('create', 'link') OR p_asset_id IS NULL OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'invalid registration' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF NOT EXISTS (SELECT 1 FROM tarantula.assets a WHERE a.organization_id = tarantula.current_organization_id() AND a.id = p_asset_id) THEN
        RAISE EXCEPTION 'no such asset in this organization' USING ERRCODE = '23503';
    END IF;
    UPDATE tarantula.discovery_candidates SET state = 'registered', registered_asset_id = p_asset_id,
        registered_resolution = p_resolution, registered_by = tarantula.current_user_id(), registered_at = clock_timestamp(),
        ignored_by = NULL, ignored_at = NULL, revision = revision + 1
    WHERE id = p_candidate_id AND organization_id = tarantula.current_organization_id() AND state <> 'registered'
    RETURNING revision INTO new_revision;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF new_revision IS NULL THEN
        RAISE EXCEPTION 'no such open candidate in this organization' USING ERRCODE = 'PTA43';
    END IF;
    RETURN new_revision;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The supervisor (all organizations; item by item: one bad row never stops the others) and the retention
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.discovery_expire_runs(p_limit integer)
RETURNS TABLE (organization_id text, run_id text, job_id text, reason text, attempt integer, fencing_token bigint, job_state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    due record;
    moved record;
    why text;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    -- The list crosses organizations: only the system asks for it, never a person's session.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'a person does not run the supervisor' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR due IN
        SELECT run.id AS run_id, run.organization_id, run.job_id, job.state AS job_state, job.cancel_requested_at,
               job.lease_expires_at, job.started_at,
               CASE
                   WHEN job.state = 'running' AND job.cancel_requested_at IS NOT NULL AND job.lease_expires_at <= clock_timestamp()
                       THEN 'cancel_unanswered'
                   WHEN job.state = 'running' AND job.lease_expires_at <= clock_timestamp() THEN 'agent_lost'
                   WHEN job.state = 'running' THEN 'deadline_exceeded'
                   WHEN job.state IN ('accepted', 'dispatched') AND run.authorized_until <= clock_timestamp() THEN 'authorization_expired'
                   WHEN job.state = 'dispatched' AND job.cancel_requested_at IS NOT NULL THEN 'cancel_unanswered'
                   WHEN job.state = 'accepted' AND run.created_at + interval '24 hours' <= clock_timestamp() THEN 'not_started'
                   ELSE 'scope_changed' END AS why
        FROM tarantula.discovery_runs run
        JOIN tarantula.jobs job ON job.organization_id = run.organization_id AND job.id = run.job_id
        JOIN tarantula.discovery_scope_revisions revision_row ON revision_row.organization_id = run.organization_id
            AND revision_row.scope_id = run.scope_id AND revision_row.revision = run.scope_revision
        WHERE run.state IN ('queued', 'running')
            AND ((job.state = 'running' AND (job.lease_expires_at <= clock_timestamp()
                    OR job.started_at <= clock_timestamp() - interval '35 minutes'))
                OR (job.state IN ('accepted', 'dispatched') AND run.authorized_until <= clock_timestamp()
                    AND (job.state = 'accepted' OR job.lease_expires_at <= clock_timestamp()))
                OR (job.state = 'dispatched' AND job.cancel_requested_at IS NOT NULL AND job.lease_expires_at <= clock_timestamp())
                OR (job.state = 'accepted' AND (run.created_at + interval '24 hours' <= clock_timestamp()
                    OR revision_row.state <> 'enabled'
                    OR revision_row.revision <> (SELECT max(newest.revision) FROM tarantula.discovery_scope_revisions newest
                                                 WHERE newest.scope_id = revision_row.scope_id))))
        ORDER BY run.updated_at, run.id
        LIMIT p_limit
    LOOP
        BEGIN
            why := due.why;
            IF due.job_state = 'running' AND why <> 'cancel_unanswered' THEN
                UPDATE tarantula.jobs j SET state = 'failed', failure_code = why, lease_holder = NULL, lease_expires_at = NULL
                WHERE j.organization_id = due.organization_id AND j.id = due.job_id AND j.state = 'running'
                RETURNING j.attempt, j.fencing_token, j.state INTO moved;
            ELSE
                UPDATE tarantula.jobs j SET state = 'cancelled', closed_reason = why, lease_holder = NULL, lease_expires_at = NULL
                WHERE j.organization_id = due.organization_id AND j.id = due.job_id AND j.state IN ('accepted', 'dispatched', 'running')
                RETURNING j.attempt, j.fencing_token, j.state INTO moved;
            END IF;
            IF moved.attempt IS NOT NULL THEN
                organization_id := due.organization_id;
                run_id := due.run_id;
                job_id := due.job_id;
                reason := why;
                attempt := moved.attempt;
                fencing_token := moved.fencing_token;
                job_state := moved.state;
                RETURN NEXT;
            END IF;
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'discovery supervisor: run % not closed (%)', due.run_id, SQLSTATE;
        END;
        moved := NULL;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Retention (provisional, Pergunta 17): observations and batches after 90 days; closed runs after 365 days. A
-- candidate is not purged here (it is the memory of what the network showed). Item by item.
CREATE FUNCTION tarantula.discovery_purge(p_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    removed integer := 0;
    count_now integer;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'a person does not run the retention' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM set_config('tarantula.discovery_purge', 'on', true);
    DELETE FROM tarantula.discovery_observations WHERE (organization_id, seq) IN (
        SELECT o.organization_id, o.seq FROM tarantula.discovery_observations o
        WHERE o.observed_at < clock_timestamp() - interval '90 days' ORDER BY o.seq LIMIT p_limit);
    GET DIAGNOSTICS count_now = ROW_COUNT;
    removed := removed + count_now;
    DELETE FROM tarantula.discovery_batches WHERE (organization_id, run_id, seq) IN (
        SELECT b.organization_id, b.run_id, b.seq FROM tarantula.discovery_batches b
        WHERE b.received_at < clock_timestamp() - interval '90 days' ORDER BY b.received_at LIMIT p_limit);
    GET DIAGNOSTICS count_now = ROW_COUNT;
    removed := removed + count_now;
    DELETE FROM tarantula.discovery_runs WHERE id IN (
        SELECT r.id FROM tarantula.discovery_runs r
        WHERE r.finished_at < clock_timestamp() - interval '365 days'
            AND NOT EXISTS (SELECT 1 FROM tarantula.discovery_observations o WHERE o.organization_id = r.organization_id AND o.run_id = r.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.discovery_batches b WHERE b.organization_id = r.organization_id AND b.run_id = r.id)
        ORDER BY r.finished_at LIMIT p_limit);
    GET DIAGNOSTICS count_now = ROW_COUNT;
    removed := removed + count_now;
    PERFORM set_config('tarantula.discovery_purge', 'off', true);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN removed;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Who may call what
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON FUNCTION tarantula.discovery_hard_denied(inet), tarantula.discovery_private(inet),
    tarantula.discovery_ranges(cidr[]), tarantula.discovery_effective_hosts(cidr[], cidr[]),
    tarantula.discovery_truncate_refused(), tarantula.discovery_purging(),
    tarantula.discovery_scope_revisions_guard(), tarantula.discovery_scopes_frozen(),
    tarantula.credential_profiles_discovery_guard(), tarantula.discovery_runs_guard(),
    tarantula.discovery_trail_guard(), tarantula.discovery_candidates_guard(),
    tarantula.jobs_discovery_guard(), tarantula.jobs_discovery_sync(),
    tarantula.discovery_run_create(text, text, text, text, cidr[], integer[], text[], text, timestamptz),
    tarantula.discovery_dispatch_candidates(bytea, bigint, text, integer, integer, integer),
    tarantula.discovery_package_scopes(bytea, bigint, text, integer),
    tarantula.discovery_match(text, text, inet, text, text),
    tarantula.discovery_ingest_batch(bytea, bigint, text, text, bigint, bigint, bytea, integer, jsonb, integer),
    tarantula.discovery_record_summary(bytea, text, text, bigint, integer, integer, boolean, integer, text),
    tarantula.discovery_candidate_refresh(text),
    tarantula.discovery_candidate_triage(text, text, bigint),
    tarantula.discovery_register_check(text, text, bigint, boolean, text),
    tarantula.discovery_register_commit(text, text, text),
    tarantula.discovery_expire_runs(integer), tarantula.discovery_purge(integer)
    FROM PUBLIC;

-- The runtime calls the routines of the request and of the AGENT session; the supervisor and the retention are
-- called by the runtime too (the SERVER process), but refuse a call that carries a person.
GRANT EXECUTE ON FUNCTION tarantula.discovery_effective_hosts(cidr[], cidr[]),
    tarantula.discovery_run_create(text, text, text, text, cidr[], integer[], text[], text, timestamptz),
    tarantula.discovery_dispatch_candidates(bytea, bigint, text, integer, integer, integer),
    tarantula.discovery_package_scopes(bytea, bigint, text, integer),
    tarantula.discovery_ingest_batch(bytea, bigint, text, text, bigint, bigint, bytea, integer, jsonb, integer),
    tarantula.discovery_record_summary(bytea, text, text, bigint, integer, integer, boolean, integer, text),
    tarantula.discovery_candidate_triage(text, text, bigint),
    tarantula.discovery_register_check(text, text, bigint, boolean, text),
    tarantula.discovery_register_commit(text, text, text),
    tarantula.discovery_expire_runs(integer), tarantula.discovery_purge(integer)
    TO tarantula_runtime;
