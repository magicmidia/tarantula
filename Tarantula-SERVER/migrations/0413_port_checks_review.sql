-- 05-T4, correcao da revisao do Senior (0412 e imutavel: checksum). Tres regras entram na camada do banco, que vale
-- tambem para o dono do schema:
--
--   * B3: na forma `asset` o escopo escolhido tem de ser SEM site, do site do ativo, ou coberto pelo grant (organizacao,
--     ou site igual ao do escopo). O `management_ip` de um ativo e editavel por Operador (DEC-075): sem esta regra um
--     Operador com grant so no site A trocaria o IP para um endereco do escopo do site B e o AGENT sondaria la.
--   * B4: o verificador respeita a JANELA do escopo (minutos UTC do dia, a mesma regra do despacho da descoberta:
--     `PTA49` fora dela) e exige `tcp` entre os protocolos do escopo (`PTA48`). As portas pedidas NAO precisam estar em
--     `tcp_ports` do escopo (essas sao as da descoberta, nao as que uma pessoa pode olhar).
--   * B5: porta repetida no pedido e recusada (`42501`); a API ja a recusa antes com `400 duplicate_port`.
--
-- `port_check_asset_scopes` (a escolha de escopo da forma `asset`) passa a listar so escopos com `tcp`: um escopo sem
-- ele nao serve ao verificador e nao deve ser o "escolhido". `CREATE OR REPLACE` mantem gatilho e privilegios.

CREATE OR REPLACE FUNCTION tarantula.port_checks_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revision_row tarantula.discovery_scope_revisions%ROWTYPE;
    asset_row tarantula.assets%ROWTYPE;
    newest bigint;
    port integer;
    job_kind text;
    organization_status text;
    grant_row record;
    now_utc timestamp;
    weekday integer;
    minute_of_day integer;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a port check is history and is never deleted' USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'INSERT' THEN
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT * INTO revision_row FROM tarantula.discovery_scope_revisions
        WHERE organization_id = NEW.organization_id AND scope_id = NEW.scope_id AND revision = NEW.scope_revision;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'the scope revision does not exist in this organization' USING ERRCODE = '23503';
        END IF;
        SELECT max(x.revision) INTO newest FROM tarantula.discovery_scope_revisions x
        WHERE x.organization_id = NEW.organization_id AND x.scope_id = NEW.scope_id;
        IF revision_row.state <> 'enabled' OR revision_row.revision <> newest THEN
            RAISE EXCEPTION 'a port check is asked on the current revision of an enabled scope' USING ERRCODE = '42501';
        END IF;
        IF NEW.agent_instance_id <> revision_row.agent_instance_id THEN
            RAISE EXCEPTION 'a port check belongs to the AGENT of its scope' USING ERRCODE = '42501';
        END IF;
        -- S4-1 / S4-3 / S4-9: the fixed denial list, a private range, inside an `allow`, outside every `exclude`.
        IF tarantula.discovery_hard_denied(NEW.ip) THEN
            RAISE EXCEPTION 'an address of the fixed denial list is never checked' USING ERRCODE = '42501';
        END IF;
        IF NOT tarantula.discovery_private(NEW.ip) THEN
            RAISE EXCEPTION 'only a private address is checked' USING ERRCODE = '42501';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM unnest(revision_row.allow) AS entry WHERE NEW.ip <<= entry)
            OR EXISTS (SELECT 1 FROM unnest(revision_row.exclude) AS entry WHERE NEW.ip <<= entry) THEN
            RAISE EXCEPTION 'an address outside the scope is never checked' USING ERRCODE = '42501';
        END IF;
        FOREACH port IN ARRAY NEW.ports LOOP
            IF port NOT BETWEEN 1 AND 65535 THEN
                RAISE EXCEPTION 'a TCP port is 1 to 65535' USING ERRCODE = '42501';
            END IF;
        END LOOP;
        -- B5: a port asked twice is a malformed request (the report names each port once).
        IF (SELECT count(DISTINCT p) FROM unnest(NEW.ports) AS p) <> cardinality(NEW.ports) THEN
            RAISE EXCEPTION 'a port is asked once' USING ERRCODE = '42501';
        END IF;
        -- B4: the scope bounds HOW (it must list `tcp`; the ports asked need not be the ones it probes) and WHEN (its
        -- window, UTC minutes of the day, the same rule as the dispatch of discovery).
        IF NOT ('tcp' = ANY (revision_row.protocols)) THEN
            RAISE EXCEPTION 'a scope that does not list tcp is not a scope for a port check' USING ERRCODE = 'PTA48';
        END IF;
        IF revision_row.window_days IS NOT NULL THEN
            now_utc := clock_timestamp() AT TIME ZONE 'UTC';
            weekday := extract(isodow FROM now_utc)::integer - 1;
            minute_of_day := extract(hour FROM now_utc)::integer * 60 + extract(minute FROM now_utc)::integer;
            IF NOT (((revision_row.window_days >> weekday) & 1) = 1
                    AND minute_of_day >= revision_row.window_start_minute AND minute_of_day < revision_row.window_end_minute) THEN
                RAISE EXCEPTION 'the window of the scope is closed' USING ERRCODE = 'PTA49';
            END IF;
        END IF;
        IF NEW.mode = 'asset' THEN
            SELECT * INTO asset_row FROM tarantula.assets
            WHERE organization_id = NEW.organization_id AND id = NEW.asset_id AND deleted_at IS NULL;
            IF NOT FOUND OR asset_row.status = 'decommissioned' OR asset_row.management_ip IS DISTINCT FROM host(NEW.ip) THEN
                RAISE EXCEPTION 'the address of the asset form is the one of the inventory' USING ERRCODE = '42501';
            END IF;
            IF NOT tarantula.agent_serves_asset(NEW.agent_instance_id, NEW.organization_id, NEW.asset_id) THEN
                RAISE EXCEPTION 'the AGENT of the scope serves the asset' USING ERRCODE = '42501';
            END IF;
            -- B3: the `management_ip` of an asset is editable, so a grant on the asset (or on its site) must not reach
            -- the scope of ANOTHER site by editing it: the scope has no site, or the asset's site, or the grant covers it.
            IF revision_row.site_id IS NOT NULL AND revision_row.site_id IS DISTINCT FROM asset_row.site_id THEN
                SELECT g.scope_kind, g.scope_site_id INTO grant_row FROM tarantula.operator_grants g
                WHERE g.id = NEW.grant_id AND g.organization_id = NEW.organization_id;
                IF NOT FOUND OR NOT (grant_row.scope_kind = 'organization'
                    OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id IS NOT DISTINCT FROM revision_row.site_id)) THEN
                    RAISE EXCEPTION 'the scope of another site is not reached through an asset' USING ERRCODE = '42501';
                END IF;
            END IF;
        END IF;
        SELECT job.kind INTO job_kind FROM tarantula.jobs job WHERE job.organization_id = NEW.organization_id AND job.id = NEW.job_id;
        IF job_kind IS DISTINCT FROM 'port.check' THEN
            RAISE EXCEPTION 'a port check is the domain of a port.check job' USING ERRCODE = '23503';
        END IF;
        SELECT status INTO organization_status FROM tarantula.organizations WHERE id = NEW.organization_id;
        IF organization_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'a port check is accepted in an active organization' USING ERRCODE = '42501';
        END IF;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        NEW.state := 'queued';
        NEW.wait_reason := COALESCE(NEW.wait_reason, 'waiting_agent');
        NEW.failure_code := NULL;
        NEW.results := '[]'::jsonb;
        NEW.started_at := NULL;
        NEW.finished_at := NULL;
        NEW.created_at := clock_timestamp();
        NEW.updated_at := NEW.created_at;
        NEW.revision := 1;
        RETURN NEW;
    END IF;

    -- UPDATE: identity never changes; a final check is frozen; only the legal edges move the state.
    IF NEW.id <> OLD.id OR NEW.seq <> OLD.seq OR NEW.organization_id <> OLD.organization_id OR NEW.mode <> OLD.mode
        OR NEW.scope_id <> OLD.scope_id OR NEW.scope_revision <> OLD.scope_revision
        OR NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.agent_instance_id <> OLD.agent_instance_id
        OR NEW.job_id <> OLD.job_id OR NEW.ip <> OLD.ip OR NEW.ports <> OLD.ports OR NEW.grant_id <> OLD.grant_id
        OR NEW.authorized_until <> OLD.authorized_until OR NEW.requested_by <> OLD.requested_by
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'what a port check was asked is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'failed', 'cancelled', 'expired') THEN
        RAISE EXCEPTION 'a finished port check is frozen' USING ERRCODE = '42501';
    END IF;
    IF NEW.state <> OLD.state AND (OLD.state, NEW.state) NOT IN (
        ('queued', 'running'), ('queued', 'failed'), ('queued', 'cancelled'), ('queued', 'expired'),
        ('running', 'completed'), ('running', 'failed'), ('running', 'cancelled')) THEN
        RAISE EXCEPTION 'invalid port check transition % -> %', OLD.state, NEW.state USING ERRCODE = '42501';
    END IF;
    IF NEW.state <> 'queued' THEN
        NEW.wait_reason := NULL;
    END IF;
    IF NEW.results IS DISTINCT FROM OLD.results AND OLD.state <> 'running' THEN
        RAISE EXCEPTION 'the results of a check are written while it runs' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'running' AND OLD.state = 'queued' THEN
        NEW.started_at := clock_timestamp();
    END IF;
    IF NEW.state IN ('completed', 'failed', 'cancelled', 'expired') THEN
        NEW.finished_at := clock_timestamp();
    END IF;
    NEW.updated_at := clock_timestamp();
    NEW.revision := OLD.revision + 1;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.port_check_asset_scopes(p_organization_id text, p_asset_id text)
RETURNS TABLE (scope_id text, site_id text, allow text[], exclude text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT r.scope_id, r.site_id, ARRAY(SELECT a::text FROM unnest(r.allow) a), ARRAY(SELECT e::text FROM unnest(r.exclude) e)
    FROM (SELECT DISTINCT ON (x.scope_id) x.* FROM tarantula.discovery_scope_revisions x
          WHERE x.organization_id = p_organization_id ORDER BY x.scope_id, x.revision DESC) r
    WHERE r.state = 'enabled' AND 'tcp' = ANY (r.protocols) AND tarantula.agent_serves_asset(r.agent_instance_id, p_organization_id, p_asset_id)
    ORDER BY r.scope_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
