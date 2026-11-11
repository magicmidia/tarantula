-- 05-T5 (CONTRATO-OND-05; DEC-022/074/105/118/126 #4/131; P-52): topologia no SERVER.
--
--   * NOS: um por ativo gerenciado (identidade = o id do ativo, estavel a renomeacao e a troca de IP) e um por
--     vizinho nao gerenciado (identidade = o chassi que ele anuncia, unico por organizacao; sem chassi, o nome em
--     minusculas). Tudo o que um vizinho informa e ANUNCIO de um terceiro, forjavel (M6): nome, endereco e
--     descricao sao atributos atualizados no lugar; o vinculo vizinho -> ativo (`bound_asset_id`) e a confianca
--     `high` so existem com o enlace reverso confirmado pela coleta do PROPRIO ativo (regra do SERVER; o banco
--     recusa `high` com uma ponta que nao e ativo gerenciado e sem as duas pontas observadas).
--   * ENLACES: o par de pontas `(no, porta)` em ordem canonica (COLLATE "C": a mesma ordem de bytes do SERVER);
--     proveniencia OBRIGATORIA no banco (`source` nao nulo; enlace que nao e manual exige observacao, por CHECK e
--     por gatilho adiado que procura a linha em `topology_observations`; manual exige autor). Estados
--     active/conflict/replaced sao do SISTEMA (derivados das observacoes, reversiveis); rejected e removed sao de
--     PESSOA (o gatilho recusa a transicao sem sessao de usuario). `stale` (obsoleto) NAO e coluna: deriva na
--     leitura. Utilizacao de enlace (P-52) nao existe: nenhuma coluna a guarda.
--   * OBSERVACOES: append-only (so a purga SECURITY DEFINER apaga, e so de no nao vinculado sem enlace vivo).
--   * Tudo por organizacao: FK composta, RLS FORCE, contexto por transacao, `PTA20` e `REVOKE ... FROM PUBLIC` nas
--     rotinas. O minor negociado de cada AGENT e guardado (a rotina de despacho e o `refresh` o leem, H2).
--   * `dispatch_candidates` (0251) passa a NAO devolver `neighbors.collect`: o tipo tem a rotina propria, que filtra o
--     minor NA consulta (a fila de um AGENT antigo nao esconde o que vem atras dela; divida 2 de 05-T0).

-- ---------------------------------------------------------------------------------------------
-- O minor negociado de cada AGENT (so as rotinas abaixo o leem e escrevem)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.agent_protocol_minor (
    agent_instance_id bytea PRIMARY KEY REFERENCES tarantula.agent_identities (agent_instance_id)
        CHECK (octet_length(agent_instance_id) = 16),
    negotiated_minor integer NOT NULL CHECK (negotiated_minor BETWEEN 0 AND 1000),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE tarantula.agent_protocol_minor ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_protocol_minor FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_protocol_minor_owner ON tarantula.agent_protocol_minor
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_protocol_minor'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_protocol_minor'::regclass));
REVOKE ALL ON tarantula.agent_protocol_minor FROM PUBLIC, tarantula_runtime;

CREATE FUNCTION tarantula.record_agent_protocol_minor(p_agent bytea, p_epoch bigint, p_organization_id text, p_minor integer)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_minor IS NULL OR p_minor NOT BETWEEN 0 AND 1000 THEN
        RAISE EXCEPTION 'invalid protocol minor' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    INSERT INTO tarantula.agent_protocol_minor AS stored (agent_instance_id, negotiated_minor)
    VALUES (p_agent, p_minor)
    ON CONFLICT (agent_instance_id) DO UPDATE
    SET negotiated_minor = EXCLUDED.negotiated_minor, recorded_at = clock_timestamp()
    WHERE stored.negotiated_minor IS DISTINCT FROM EXCLUDED.negotiated_minor;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Configuracao e revisao da organizacao
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.topology_settings (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations (id),
    -- Obsolescencia (padrao 72 h; 1 h a 30 d, por organizacao).
    stale_after_seconds integer NOT NULL DEFAULT 259200 CHECK (stale_after_seconds BETWEEN 3600 AND 2592000),
    -- A revisao das CONFIGURACOES (If-Match de PUT topology-settings).
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    -- A revisao do GRAFO: monotona, sobe a cada mudanca (e o ETag do grafo).
    graph_revision bigint NOT NULL DEFAULT 0 CHECK (graph_revision >= 0),
    latest_observation_at timestamptz,
    updated_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- ---------------------------------------------------------------------------------------------
-- Nos
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.topology_nodes (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    kind text NOT NULL CHECK (kind IN ('asset', 'neighbor')),
    -- `asset`: o ativo gerenciado; a identidade do no.
    asset_id text,
    -- `neighbor`: o ativo a que o vizinho foi vinculado (so com o enlace reverso, ou por administrador).
    bound_asset_id text,
    bound_by text CHECK (bound_by IN ('evidence', 'manual')),
    -- Evidencia sem o reverso: so sugestao, sem efeito no grafo.
    suggested_asset_id text,
    chassis_id text CHECK (chassis_id IS NULL OR (char_length(chassis_id) BETWEEN 1 AND 64 AND chassis_id !~ '[[:cntrl:]]')),
    chassis_subtype text CHECK (chassis_subtype IS NULL OR chassis_subtype IN (
        'chassis_component', 'interface_alias', 'port_component', 'mac_address', 'network_address',
        'interface_name', 'local', 'device_id')),
    name text CHECK (name IS NULL OR (char_length(name) BETWEEN 1 AND 128 AND name !~ '[[:cntrl:]]')),
    name_key text CHECK (name_key IS NULL OR char_length(name_key) BETWEEN 1 AND 128),
    mgmt_address text CHECK (mgmt_address IS NULL OR mgmt_address ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'),
    first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    FOREIGN KEY (organization_id, bound_asset_id) REFERENCES tarantula.assets (organization_id, id),
    FOREIGN KEY (organization_id, suggested_asset_id) REFERENCES tarantula.assets (organization_id, id),
    CONSTRAINT topology_nodes_kind_shape CHECK (
        (kind = 'asset' AND asset_id IS NOT NULL AND bound_asset_id IS NULL AND suggested_asset_id IS NULL
            AND chassis_id IS NULL AND name_key IS NULL)
        OR (kind = 'neighbor' AND asset_id IS NULL AND (chassis_id IS NOT NULL OR name_key IS NOT NULL))),
    CONSTRAINT topology_nodes_chassis_with_subtype CHECK ((chassis_id IS NULL) = (chassis_subtype IS NULL)),
    CONSTRAINT topology_nodes_bound_by CHECK ((bound_asset_id IS NULL) = (bound_by IS NULL))
);
CREATE UNIQUE INDEX topology_nodes_one_per_asset ON tarantula.topology_nodes (organization_id, asset_id) WHERE kind = 'asset';
CREATE UNIQUE INDEX topology_nodes_one_per_chassis ON tarantula.topology_nodes (organization_id, chassis_id)
    WHERE kind = 'neighbor' AND chassis_id IS NOT NULL;
CREATE UNIQUE INDEX topology_nodes_one_per_name_without_chassis ON tarantula.topology_nodes (organization_id, name_key)
    WHERE kind = 'neighbor' AND chassis_id IS NULL;
CREATE INDEX topology_nodes_unbound ON tarantula.topology_nodes (organization_id, last_seen_at)
    WHERE kind = 'neighbor' AND bound_asset_id IS NULL;

-- ---------------------------------------------------------------------------------------------
-- Enlaces
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.topology_links (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    node_a text NOT NULL,
    port_a text NOT NULL DEFAULT '' CHECK (char_length(port_a) <= 64 AND port_a !~ '[[:cntrl:]]'),
    node_b text NOT NULL,
    port_b text NOT NULL DEFAULT '' CHECK (char_length(port_b) <= 64 AND port_b !~ '[[:cntrl:]]'),
    -- PROVENIENCIA: obrigatoria.
    source text NOT NULL CHECK (source IN ('lldp', 'cdp', 'snmp_lldp_mib', 'inferred', 'manual')),
    protocol text CHECK (protocol IN ('lldp', 'cdp')),
    confidence text NOT NULL CHECK (confidence IN ('high', 'medium', 'low', 'asserted')),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'conflict', 'rejected', 'removed', 'replaced')),
    -- Ultimo instante (central) em que AQUELA ponta relatou o enlace.
    observed_by_a timestamptz,
    observed_by_b timestamptz,
    first_observed_at timestamptz,
    last_observed_at timestamptz,
    note text CHECK (note IS NULL OR (char_length(note) BETWEEN 1 AND 500 AND note !~ '[[:cntrl:]]')),
    created_by text REFERENCES tarantula.users (id),
    decided_by text REFERENCES tarantula.users (id),
    decided_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, node_a) REFERENCES tarantula.topology_nodes (organization_id, id),
    FOREIGN KEY (organization_id, node_b) REFERENCES tarantula.topology_nodes (organization_id, id),
    -- A ordem canonica: o par A-B e o par B-A sao o mesmo registro.
    CONSTRAINT topology_links_canonical CHECK (
        (node_a COLLATE "C", port_a COLLATE "C") < (node_b COLLATE "C", port_b COLLATE "C")),
    CONSTRAINT topology_links_provenance CHECK (
        source = 'manual'
        OR (first_observed_at IS NOT NULL AND last_observed_at IS NOT NULL
            AND (observed_by_a IS NOT NULL OR observed_by_b IS NOT NULL))),
    CONSTRAINT topology_links_manual_has_an_author CHECK ((source = 'manual') = (created_by IS NOT NULL)),
    CONSTRAINT topology_links_confidence_by_source CHECK (
        (source = 'manual') = (confidence = 'asserted') AND (confidence <> 'low' OR source = 'inferred')),
    -- M6: `high` so com as DUAS pontas observadas (cada uma pela coleta do proprio ativo; o gatilho confere que
    -- as duas sao ativos gerenciados).
    CONSTRAINT topology_links_high_needs_both CHECK (
        confidence <> 'high' OR (observed_by_a IS NOT NULL AND observed_by_b IS NOT NULL)),
    CONSTRAINT topology_links_removed_is_manual CHECK (state <> 'removed' OR source = 'manual')
);
CREATE UNIQUE INDEX topology_links_one_per_key ON tarantula.topology_links (organization_id, node_a, port_a, node_b, port_b)
    WHERE state <> 'removed';
CREATE INDEX topology_links_by_node_a ON tarantula.topology_links (organization_id, node_a, state);
CREATE INDEX topology_links_by_node_b ON tarantula.topology_links (organization_id, node_b, state);

-- ---------------------------------------------------------------------------------------------
-- Observacoes (append-only)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.topology_observations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    link_id text NOT NULL,
    reporter_asset_id text NOT NULL,
    job_id text NOT NULL CHECK (char_length(job_id) BETWEEN 1 AND 64),
    source text NOT NULL CHECK (source IN ('snmp_lldp_mib', 'session_lldp', 'session_cdp')),
    complete boolean NOT NULL,
    local_port text NOT NULL CHECK (char_length(local_port) BETWEEN 1 AND 64),
    remote_chassis_id text CHECK (remote_chassis_id IS NULL OR char_length(remote_chassis_id) <= 64),
    remote_port_id text NOT NULL CHECK (char_length(remote_port_id) BETWEEN 1 AND 64),
    remote_sysname text CHECK (remote_sysname IS NULL OR char_length(remote_sysname) <= 128),
    remote_mgmt_address text CHECK (remote_mgmt_address IS NULL OR char_length(remote_mgmt_address) <= 15),
    -- O instante CENTRAL (nunca depois da chegada); o do AGENT e so evidencia.
    observed_at timestamptz NOT NULL,
    claimed_at timestamptz,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, link_id) REFERENCES tarantula.topology_links (organization_id, id),
    FOREIGN KEY (organization_id, reporter_asset_id) REFERENCES tarantula.assets (organization_id, id),
    -- "Entrada <= 2 KiB".
    CONSTRAINT topology_observations_entry_size CHECK (
        octet_length(local_port) + octet_length(remote_port_id) + COALESCE(octet_length(remote_chassis_id), 0)
        + COALESCE(octet_length(remote_sysname), 0) + COALESCE(octet_length(remote_mgmt_address), 0) <= 2048)
);
CREATE INDEX topology_observations_by_link ON tarantula.topology_observations (organization_id, link_id, observed_at DESC);
CREATE INDEX topology_observations_by_reporter ON tarantula.topology_observations (organization_id, reporter_asset_id, observed_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Guardas (duas camadas: o UPDATE do SERVER tem a condicao e o banco recusa o que a regra nao permite)
-- ---------------------------------------------------------------------------------------------

-- A purga (e so ela) apaga: ela levanta `tarantula.topology_purge`; o runtime nao tem DELETE em nenhuma tabela.
CREATE FUNCTION tarantula.topology_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('tarantula.topology_purge', true) IS NOT DISTINCT FROM 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'the topology history is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER topology_observations_immutable BEFORE UPDATE OR DELETE ON tarantula.topology_observations
    FOR EACH ROW EXECUTE FUNCTION tarantula.topology_history_guard();
CREATE TRIGGER topology_observations_no_truncate BEFORE TRUNCATE ON tarantula.topology_observations
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.topology_history_guard();
CREATE TRIGGER topology_links_no_delete BEFORE DELETE ON tarantula.topology_links
    FOR EACH ROW EXECUTE FUNCTION tarantula.topology_history_guard();
CREATE TRIGGER topology_links_no_truncate BEFORE TRUNCATE ON tarantula.topology_links
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.topology_history_guard();
CREATE TRIGGER topology_nodes_no_delete BEFORE DELETE ON tarantula.topology_nodes
    FOR EACH ROW EXECUTE FUNCTION tarantula.topology_history_guard();
CREATE TRIGGER topology_nodes_no_truncate BEFORE TRUNCATE ON tarantula.topology_nodes
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.topology_history_guard();

CREATE FUNCTION tarantula.topology_nodes_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    -- A identidade fisica nao muda: o id, o tipo, o ativo e o chassi sao para sempre; nome, endereco e vinculo mudam.
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.kind <> OLD.kind
        OR NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.chassis_id IS DISTINCT FROM OLD.chassis_id
        OR NEW.chassis_subtype IS DISTINCT FROM OLD.chassis_subtype OR NEW.first_seen_at <> OLD.first_seen_at THEN
        RAISE EXCEPTION 'the identity of a topology node is immutable' USING ERRCODE = '42501';
    END IF;
    -- Uma mudanca de vinculo manual exige pessoa (o vinculo por evidencia e do SERVER, sem sessao de usuario).
    IF NEW.bound_by = 'manual' AND NEW.bound_asset_id IS DISTINCT FROM OLD.bound_asset_id
        AND tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'a manual binding is the act of a person' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER topology_nodes_guard BEFORE UPDATE ON tarantula.topology_nodes
    FOR EACH ROW EXECUTE FUNCTION tarantula.topology_nodes_guard();

CREATE FUNCTION tarantula.topology_links_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    person boolean := tarantula.current_user_id() IS NOT NULL;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'active' THEN
            RAISE EXCEPTION 'a link is born active' USING ERRCODE = '42501';
        END IF;
        IF NEW.source = 'manual' AND NOT person THEN
            RAISE EXCEPTION 'a manual link is the act of a person' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.source <> OLD.source
            OR NEW.created_by IS DISTINCT FROM OLD.created_by
            OR (OLD.first_observed_at IS NOT NULL AND NEW.first_observed_at IS DISTINCT FROM OLD.first_observed_at)
            OR NEW.created_at <> OLD.created_at THEN
            RAISE EXCEPTION 'the provenance of a link is immutable' USING ERRCODE = '42501';
        END IF;
        -- As pontas mudam so quando um no vizinho e vinculado a um ativo (a rotina que une enlaces levanta a marca).
        IF (NEW.node_a <> OLD.node_a OR NEW.port_a <> OLD.port_a OR NEW.node_b <> OLD.node_b OR NEW.port_b <> OLD.port_b)
            AND current_setting('tarantula.topology_rebind', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION 'the endpoints of a link do not change' USING ERRCODE = '42501';
        END IF;
        -- Nunca recua: uma observacao mais velha chegando tarde nao rejuvenesce nem envelhece nada.
        -- (A rebind that swaps the two ends swaps the two sides' instants with them: the routine raises the mark.)
        IF NEW.last_observed_at < OLD.last_observed_at
            OR (current_setting('tarantula.topology_rebind', true) IS DISTINCT FROM 'on'
                AND (NEW.observed_by_a < OLD.observed_by_a OR NEW.observed_by_b < OLD.observed_by_b
                     OR (OLD.observed_by_a IS NOT NULL AND NEW.observed_by_a IS NULL)
                     OR (OLD.observed_by_b IS NOT NULL AND NEW.observed_by_b IS NULL))) THEN
            RAISE EXCEPTION 'the observation of a link never recedes' USING ERRCODE = '42501';
        END IF;
        IF OLD.state = 'removed' THEN
            RAISE EXCEPTION 'a removed link is history' USING ERRCODE = '42501';
        END IF;
        IF NEW.state <> OLD.state THEN
            -- Rejeitar, reabrir um rejeitado e remover sao atos de PESSOA: uma observacao nunca reabre um enlace
            -- rejeitado.
            IF (NEW.state IN ('rejected', 'removed') OR OLD.state = 'rejected') AND NOT person THEN
                RAISE EXCEPTION 'this transition is the act of a person' USING ERRCODE = '42501';
            END IF;
            IF NEW.state = 'replaced' AND NEW.source = 'manual' THEN
                RAISE EXCEPTION 'a manual link is never replaced by an observation' USING ERRCODE = '42501';
            END IF;
        END IF;
        NEW.revision := OLD.revision + 1;
        NEW.updated_at := clock_timestamp();
    END IF;
    -- M6: `high` so entre ativos gerenciados.
    IF NEW.confidence = 'high' AND EXISTS (
        SELECT 1 FROM tarantula.topology_nodes node
        WHERE node.organization_id = NEW.organization_id AND node.id IN (NEW.node_a, NEW.node_b) AND node.kind <> 'asset') THEN
        RAISE EXCEPTION 'high confidence needs two managed assets' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER topology_links_guard BEFORE INSERT OR UPDATE ON tarantula.topology_links
    FOR EACH ROW EXECUTE FUNCTION tarantula.topology_links_guard();

-- Proveniencia (S5-1): um enlace que nao e manual tem pelo menos uma observacao quando a transacao termina.
CREATE FUNCTION tarantula.topology_links_need_an_observation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tarantula.topology_observations observation
                   WHERE observation.organization_id = NEW.organization_id AND observation.link_id = NEW.id) THEN
        RAISE EXCEPTION 'an observed link needs an observation' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER topology_links_need_an_observation AFTER INSERT ON tarantula.topology_links
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.source <> 'manual')
    EXECUTE FUNCTION tarantula.topology_links_need_an_observation();

-- ---------------------------------------------------------------------------------------------
-- RLS e permissoes
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.topology_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.topology_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY topology_settings_scope ON tarantula.topology_settings
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
ALTER TABLE tarantula.topology_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.topology_nodes FORCE ROW LEVEL SECURITY;
CREATE POLICY topology_nodes_scope ON tarantula.topology_nodes
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
ALTER TABLE tarantula.topology_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.topology_links FORCE ROW LEVEL SECURITY;
CREATE POLICY topology_links_scope ON tarantula.topology_links
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
ALTER TABLE tarantula.topology_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.topology_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY topology_observations_scope ON tarantula.topology_observations
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());

REVOKE ALL ON tarantula.topology_settings, tarantula.topology_nodes, tarantula.topology_links, tarantula.topology_observations
    FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.topology_settings, tarantula.topology_nodes, tarantula.topology_links, tarantula.topology_observations
    TO tarantula_runtime;
GRANT INSERT (organization_id) ON tarantula.topology_settings TO tarantula_runtime;
GRANT UPDATE (stale_after_seconds, revision, graph_revision, latest_observation_at, updated_by, updated_at)
    ON tarantula.topology_settings TO tarantula_runtime;
GRANT INSERT (organization_id, kind, asset_id, bound_asset_id, bound_by, suggested_asset_id, chassis_id, chassis_subtype,
              name, name_key, mgmt_address)
    ON tarantula.topology_nodes TO tarantula_runtime;
GRANT UPDATE (bound_asset_id, bound_by, suggested_asset_id, name, name_key, mgmt_address, last_seen_at)
    ON tarantula.topology_nodes TO tarantula_runtime;
GRANT INSERT (organization_id, node_a, port_a, node_b, port_b, source, protocol, confidence, observed_by_a, observed_by_b,
              first_observed_at, last_observed_at, note, created_by)
    ON tarantula.topology_links TO tarantula_runtime;
GRANT UPDATE (node_a, port_a, node_b, port_b, confidence, state, observed_by_a, observed_by_b, first_observed_at,
              last_observed_at, note, decided_by, decided_at)
    ON tarantula.topology_links TO tarantula_runtime;
GRANT INSERT (organization_id, link_id, reporter_asset_id, job_id, source, complete, local_port, remote_chassis_id,
              remote_port_id, remote_sysname, remote_mgmt_address, observed_at, claimed_at)
    ON tarantula.topology_observations TO tarantula_runtime;

-- Eventos do SISTEMA durante a ingestao (sem pessoa): ids e contagens, nunca nome nem porta de vizinho (DEC-105).
CREATE POLICY audit_events_insert_topology ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND action IN ('topology.node_bound', 'topology.conflict_opened', 'topology.conflict_resolved', 'topology.ingest_failed')
        AND outcome IN ('completed', 'denied')
    );

-- ---------------------------------------------------------------------------------------------
-- Purga de um no vizinho nao vinculado, sem enlace vivo, ha mais que a retencao (item a item, LICOES 8)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.topology_purge_node(p_organization_id text, p_node_id text, p_retention_days integer)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_purge text := current_setting('tarantula.topology_purge', true);
    purged boolean := false;
BEGIN
    IF p_organization_id IS NULL OR p_node_id IS NULL OR p_retention_days IS NULL OR p_retention_days NOT BETWEEN 1 AND 3650 THEN
        RAISE EXCEPTION 'invalid purge request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM set_config('tarantula.topology_purge', 'on', true);
    PERFORM 1 FROM tarantula.topology_nodes node
    WHERE node.organization_id = p_organization_id AND node.id = p_node_id AND node.kind = 'neighbor'
        AND node.bound_asset_id IS NULL
        AND node.last_seen_at < clock_timestamp() - make_interval(days => p_retention_days)
        AND NOT EXISTS (
            SELECT 1 FROM tarantula.topology_links link
            WHERE link.organization_id = node.organization_id AND node.id IN (link.node_a, link.node_b)
                AND link.state IN ('active', 'conflict'))
    FOR UPDATE;
    IF FOUND THEN
        DELETE FROM tarantula.topology_observations observation
        WHERE observation.organization_id = p_organization_id AND observation.link_id IN (
            SELECT link.id FROM tarantula.topology_links link
            WHERE link.organization_id = p_organization_id AND p_node_id IN (link.node_a, link.node_b));
        DELETE FROM tarantula.topology_links link
        WHERE link.organization_id = p_organization_id AND p_node_id IN (link.node_a, link.node_b);
        DELETE FROM tarantula.topology_nodes node WHERE node.organization_id = p_organization_id AND node.id = p_node_id;
        purged := true;
    END IF;
    PERFORM set_config('tarantula.topology_purge', COALESCE(prior_purge, ''), true);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN purged;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- O que a ingestao le do INVENTARIO (a sessao do AGENT nao tem usuario: a politica de `assets` e `asset_facts` nao a
-- deixa ler; so estas tres rotinas leem, por organizacao, e devolvem so o que a regra de vinculo precisa)
-- ---------------------------------------------------------------------------------------------

-- O que um no vizinho tem em comum com cada ativo da organizacao: chassi igual ao fato `chassis_id` (inerte ate a 05-D1:
-- o fato nao existe na coleta de producao), endereco de gestao igual, nome igual ao hostname.
CREATE FUNCTION tarantula.topology_evidence(p_organization_id text, p_node_id text)
RETURNS TABLE (asset_id text, by_chassis boolean, by_address boolean, by_name boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_organization_id IS NULL OR p_node_id IS NULL THEN
        RAISE EXCEPTION 'invalid request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT asset.id,
           COALESCE(fact.value #>> '{}' = node.chassis_id, false),
           COALESCE(asset.management_ip = node.mgmt_address, false),
           COALESCE(lower(asset.hostname) = node.name_key, false)
    FROM tarantula.topology_nodes node
    JOIN tarantula.assets asset ON asset.organization_id = node.organization_id AND asset.deleted_at IS NULL
    LEFT JOIN tarantula.asset_facts fact ON fact.organization_id = asset.organization_id AND fact.asset_id = asset.id
        AND fact.name = 'chassis_id'
    WHERE node.organization_id = p_organization_id AND node.id = p_node_id
        AND (COALESCE(fact.value #>> '{}' = node.chassis_id, false)
             OR COALESCE(asset.management_ip = node.mgmt_address, false)
             OR COALESCE(lower(asset.hostname) = node.name_key, false))
    ORDER BY asset.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Os nos vizinhos nao vinculados cujo anuncio combina com o ativo (o ativo que acabou de relatar pode ser o vizinho que
-- os outros citaram).
CREATE FUNCTION tarantula.topology_nodes_like_asset(p_organization_id text, p_asset_id text)
RETURNS SETOF text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_organization_id IS NULL OR p_asset_id IS NULL THEN
        RAISE EXCEPTION 'invalid request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT node.id FROM tarantula.topology_nodes node
    JOIN tarantula.assets asset ON asset.organization_id = node.organization_id AND asset.id = p_asset_id
    LEFT JOIN tarantula.asset_facts fact ON fact.organization_id = asset.organization_id AND fact.asset_id = asset.id
        AND fact.name = 'chassis_id'
    WHERE node.organization_id = p_organization_id AND node.kind = 'neighbor' AND node.bound_asset_id IS NULL
        AND (COALESCE(fact.value #>> '{}' = node.chassis_id, false)
             OR COALESCE(asset.management_ip = node.mgmt_address, false)
             OR COALESCE(lower(asset.hostname) = node.name_key, false));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- O enlace REVERSO (M6): o ativo candidato `p_target_asset_id` tem um relatorio COMPLETO dele mesmo, dentro da janela,
-- que lista um ativo que citou o no (por chassi, nome ou endereco que o resolvem a ele), e esse ativo relatou o no ele
-- mesmo, tambem dentro da janela.
CREATE FUNCTION tarantula.topology_reverse_confirmed(
    p_organization_id text, p_node_id text, p_target_asset_id text, p_stale_seconds double precision)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    confirmed boolean;
BEGIN
    IF p_organization_id IS NULL OR p_node_id IS NULL OR p_target_asset_id IS NULL OR p_stale_seconds IS NULL THEN
        RAISE EXCEPTION 'invalid request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.topology_links link
        JOIN tarantula.topology_nodes peer ON peer.organization_id = link.organization_id AND peer.kind = 'asset'
            AND peer.id = CASE WHEN link.node_a = p_node_id THEN link.node_b ELSE link.node_a END
        JOIN tarantula.assets cited ON cited.organization_id = peer.organization_id AND cited.id = peer.asset_id
        LEFT JOIN tarantula.asset_facts cited_chassis ON cited_chassis.organization_id = cited.organization_id
            AND cited_chassis.asset_id = cited.id AND cited_chassis.name = 'chassis_id'
        WHERE link.organization_id = p_organization_id AND p_node_id IN (link.node_a, link.node_b)
            AND link.state IN ('active', 'conflict') AND peer.asset_id <> p_target_asset_id
            AND ((link.node_a = peer.id AND link.observed_by_a > clock_timestamp() - make_interval(secs => p_stale_seconds))
                 OR (link.node_b = peer.id AND link.observed_by_b > clock_timestamp() - make_interval(secs => p_stale_seconds)))
            AND EXISTS (
                SELECT 1 FROM tarantula.topology_observations observation
                WHERE observation.organization_id = p_organization_id AND observation.reporter_asset_id = p_target_asset_id
                    AND observation.complete
                    AND observation.observed_at > clock_timestamp() - make_interval(secs => p_stale_seconds)
                    AND (observation.remote_chassis_id = cited_chassis.value #>> '{}'
                         OR lower(observation.remote_sysname) = lower(cited.hostname)
                         OR observation.remote_mgmt_address = cited.management_ip))
    ) INTO confirmed;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN confirmed;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Despacho de `neighbors.collect` (H2): o minor negociado entra NA consulta
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.neighbors_dispatch_candidates(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer, p_negotiated_minor integer, p_min_minor integer)
RETURNS TABLE (job_id text, asset_id text, host text, attempt integer, payload jsonb, rest_sha256 bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 16 OR p_negotiated_minor IS NULL OR p_min_minor IS NULL THEN
        RAISE EXCEPTION 'invalid dispatch request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    -- An AGENT that did not negotiate the kind gets nothing, and what waits is not hidden behind a queue of it.
    IF p_negotiated_minor >= p_min_minor THEN
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT organization.status = 'active' INTO organization_active
        FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
        IF organization_active IS TRUE THEN
            RETURN QUERY
            SELECT job.id, job.asset_id, asset.management_ip, job.attempt, job.payload, NULL::bytea
            FROM tarantula.jobs job
            JOIN tarantula.assets asset ON asset.organization_id = job.organization_id AND asset.id = job.asset_id
            WHERE job.organization_id = p_organization_id AND job.asset_id IS NOT NULL
                AND job.kind = 'neighbors.collect'
                AND job.cancel_requested_at IS NULL
                AND job.authorized_until > clock_timestamp()
                AND (job.state = 'accepted' OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp()))
                AND asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
                AND EXISTS (
                    SELECT 1 FROM tarantula.agent_status_schedules schedule
                    WHERE schedule.agent_instance_id = p_agent AND schedule.organization_id = job.organization_id
                        AND schedule.asset_id = job.asset_id AND schedule.status = 'active'
                        AND schedule.expires_at > clock_timestamp())
            ORDER BY job.accepted_at, job.id
            LIMIT p_limit
            FOR UPDATE OF job SKIP LOCKED;
        END IF;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    END IF;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- `refresh`: que AGENT serve cada ativo, que minor negociou e se ja ha coleta aberta
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.neighbors_refresh_targets(p_organization_id text, p_asset_ids text[])
RETURNS TABLE (asset_id text, serving_agent bytea, negotiated_minor integer, open_job boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_organization_id IS NULL OR p_asset_ids IS NULL OR cardinality(p_asset_ids) > 200 THEN
        RAISE EXCEPTION 'invalid refresh request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT asset.id, serving.agent_instance_id, minor.negotiated_minor,
           EXISTS (SELECT 1 FROM tarantula.jobs job
                   WHERE job.organization_id = asset.organization_id AND job.asset_id = asset.id
                       AND job.kind <> 'change.apply' AND job.state IN ('accepted', 'dispatched', 'running'))
    FROM tarantula.assets asset
    LEFT JOIN LATERAL (
        SELECT schedule.agent_instance_id FROM tarantula.agent_status_schedules schedule
        WHERE schedule.organization_id = asset.organization_id AND schedule.asset_id = asset.id
            AND schedule.status = 'active' AND schedule.expires_at > clock_timestamp()
            AND tarantula.agent_serves_asset(schedule.agent_instance_id, asset.organization_id, asset.id)
        ORDER BY schedule.expires_at DESC, schedule.agent_instance_id
        LIMIT 1) serving ON true
    LEFT JOIN tarantula.agent_protocol_minor minor ON minor.agent_instance_id = serving.agent_instance_id
    WHERE asset.organization_id = p_organization_id AND asset.id = ANY (p_asset_ids) AND asset.deleted_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- dispatch_candidates (0251): o mesmo corpo, sem `neighbors.collect` (rotina propria acima)
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.dispatch_candidates(p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer)
RETURNS TABLE (job_id text, asset_id text, host text, attempt integer, payload jsonb, rest_sha256 bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 16 THEN
        RAISE EXCEPTION 'invalid dispatch request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    IF organization_active IS TRUE THEN
        RETURN QUERY
        SELECT job.id, job.asset_id, asset.management_ip, job.attempt, job.payload,
               CASE WHEN trust.state = 'approved' AND trust.bound_ip = asset.management_ip
                    THEN trust.certificate_sha256 END
        FROM tarantula.jobs job
        JOIN tarantula.assets asset ON asset.organization_id = job.organization_id AND asset.id = job.asset_id
        LEFT JOIN tarantula.asset_rest_trust trust
            ON trust.organization_id = job.organization_id AND trust.asset_id = job.asset_id
        WHERE job.organization_id = p_organization_id AND job.asset_id IS NOT NULL
            AND job.cancel_requested_at IS NULL
            AND job.kind <> 'neighbors.collect'
            AND job.authorized_until > clock_timestamp()
            AND ((job.kind <> 'change.apply'
                    AND (job.state = 'accepted' OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp())))
                -- The job of a change is handed out ONCE, only for a prepared change that has its signed authorization
                -- (issued, in the name of THIS AGENT; offline only while the organization keeps it on) and no cancellation.
                OR (job.kind = 'change.apply' AND job.state = 'accepted' AND EXISTS (
                    SELECT 1 FROM tarantula.changes change
                    JOIN tarantula.write_authorizations authorization_row
                        ON authorization_row.organization_id = change.organization_id AND authorization_row.change_id = change.id
                    WHERE change.organization_id = job.organization_id AND change.apply_job_id = job.id
                        AND change.state = 'prepared' AND change.write_authorization IS NOT NULL
                        AND change.cancel_requested_at IS NULL
                        AND authorization_row.state = 'issued' AND authorization_row.agent_instance_id = p_agent
                        AND (NOT authorization_row.offline_ok OR COALESCE((
                            SELECT policy.offline_write_enabled FROM tarantula.write_policy policy
                            WHERE policy.organization_id = change.organization_id), false)))))
            AND asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
            -- The AGENT serves the asset in its current package (an ACTIVE status schedule, D1).
            AND EXISTS (
                SELECT 1 FROM tarantula.agent_status_schedules schedule
                WHERE schedule.agent_instance_id = p_agent AND schedule.organization_id = job.organization_id
                    AND schedule.asset_id = job.asset_id AND schedule.status = 'active'
                    AND schedule.expires_at > clock_timestamp())
        ORDER BY job.accepted_at, job.id
        LIMIT p_limit
        FOR UPDATE OF job SKIP LOCKED;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

REVOKE ALL ON FUNCTION
    tarantula.record_agent_protocol_minor(bytea, bigint, text, integer),
    tarantula.topology_purge_node(text, text, integer),
    tarantula.topology_evidence(text, text),
    tarantula.topology_nodes_like_asset(text, text),
    tarantula.topology_reverse_confirmed(text, text, text, double precision),
    tarantula.neighbors_dispatch_candidates(bytea, bigint, text, integer, integer, integer),
    tarantula.neighbors_refresh_targets(text, text[])
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    tarantula.record_agent_protocol_minor(bytea, bigint, text, integer),
    tarantula.topology_purge_node(text, text, integer),
    tarantula.topology_evidence(text, text),
    tarantula.topology_nodes_like_asset(text, text),
    tarantula.topology_reverse_confirmed(text, text, text, double precision),
    tarantula.neighbors_dispatch_candidates(bytea, bigint, text, integer, integer, integer),
    tarantula.neighbors_refresh_targets(text, text[])
TO tarantula_runtime;
