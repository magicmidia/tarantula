-- 05-T5, correcoes da revisao do Senior (a 0420 e imutavel):
--
--   * A1: o enlace REVERSO confere as PORTAS e TODO relator vivo do no. O ativo candidato B so confirma o no N se, para
--     CADA enlace observado vivo em N (relator R, porta pr em R, porta pn anunciada para N), B tem um relatorio COMPLETO
--     proprio, dentro da janela, com `local_port = pn` E `remote_port_id = pr` que identifica R pelo chassi (igual ao
--     fato `chassis_id` de R) ou pelo par endereco + nome (dois atributos independentes). Nome sozinho NAO confirma: e
--     anuncio unilateral, forjavel (M6). Um relator que nao e confirmado (um forjador) impede o vinculo automatico: o no
--     fica so com a sugestao.
--   * A2: a recusa PERSISTENTE do par no -> ativo (desvincular por pessoa); o enlace religado lembra de qual no veio
--     (`bound_from_node`) para voltar a ele.

-- ---------------------------------------------------------------------------------------------
-- A2: recusa persistente de vinculo (par no -> ativo)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.topology_binding_refusals (
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    node_id text NOT NULL,
    asset_id text NOT NULL,
    refused_by text NOT NULL REFERENCES tarantula.users (id),
    refused_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, node_id, asset_id),
    FOREIGN KEY (organization_id, node_id) REFERENCES tarantula.topology_nodes (organization_id, id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id)
);
ALTER TABLE tarantula.topology_binding_refusals ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.topology_binding_refusals FORCE ROW LEVEL SECURITY;
CREATE POLICY topology_binding_refusals_scope ON tarantula.topology_binding_refusals
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.topology_binding_refusals FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.topology_binding_refusals TO tarantula_runtime;
GRANT INSERT (organization_id, node_id, asset_id, refused_by) ON tarantula.topology_binding_refusals TO tarantula_runtime;

-- De qual no vizinho o enlace foi religado ao no do ativo (so a rotina de vinculo/desvinculo, sob a marca de religacao).
ALTER TABLE tarantula.topology_links ADD COLUMN bound_from_node text;
ALTER TABLE tarantula.topology_links ADD CONSTRAINT topology_links_bound_from_node_fk
    FOREIGN KEY (organization_id, bound_from_node) REFERENCES tarantula.topology_nodes (organization_id, id);
GRANT UPDATE (bound_from_node) ON tarantula.topology_links TO tarantula_runtime;

-- O guarda dos enlaces (0420) mais uma regra: `bound_from_node` so muda sob a marca de religacao.
CREATE OR REPLACE FUNCTION tarantula.topology_links_guard() RETURNS trigger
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
        IF NEW.bound_from_node IS NOT NULL THEN
            RAISE EXCEPTION 'a link is born where it was observed' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.source <> OLD.source
            OR NEW.created_by IS DISTINCT FROM OLD.created_by
            OR (OLD.first_observed_at IS NOT NULL AND NEW.first_observed_at IS DISTINCT FROM OLD.first_observed_at)
            OR NEW.created_at <> OLD.created_at THEN
            RAISE EXCEPTION 'the provenance of a link is immutable' USING ERRCODE = '42501';
        END IF;
        IF NEW.bound_from_node IS DISTINCT FROM OLD.bound_from_node
            AND current_setting('tarantula.topology_rebind', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION 'where a link came from changes only with its endpoints' USING ERRCODE = '42501';
        END IF;
        IF (NEW.node_a <> OLD.node_a OR NEW.port_a <> OLD.port_a OR NEW.node_b <> OLD.node_b OR NEW.port_b <> OLD.port_b)
            AND current_setting('tarantula.topology_rebind', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION 'the endpoints of a link do not change' USING ERRCODE = '42501';
        END IF;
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
    IF NEW.confidence = 'high' AND EXISTS (
        SELECT 1 FROM tarantula.topology_nodes node
        WHERE node.organization_id = NEW.organization_id AND node.id IN (NEW.node_a, NEW.node_b) AND node.kind <> 'asset') THEN
        RAISE EXCEPTION 'high confidence needs two managed assets' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- A1: o enlace reverso confere as portas e todo relator vivo
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.topology_reverse_confirmed(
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
    -- Cada enlace observado vivo no no e uma AFIRMACAO de um relator; o no so e o ativo se TODAS forem confirmadas e ha
    -- pelo menos uma (sem afirmacao nenhuma, `bool_and` e nulo: falha fechada).
    SELECT COALESCE(bool_and(claim.confirmed), false) INTO confirmed
    FROM (
        SELECT peer.asset_id IS NOT NULL AND peer.asset_id <> p_target_asset_id
               AND COALESCE(CASE WHEN link.node_a = p_node_id THEN link.observed_by_b ELSE link.observed_by_a END
                            > clock_timestamp() - make_interval(secs => p_stale_seconds), false)
               AND EXISTS (
                   SELECT 1
                   FROM tarantula.assets cited
                   LEFT JOIN tarantula.asset_facts cited_chassis ON cited_chassis.organization_id = cited.organization_id
                       AND cited_chassis.asset_id = cited.id AND cited_chassis.name = 'chassis_id'
                   JOIN tarantula.topology_observations observation
                       ON observation.organization_id = cited.organization_id
                       AND observation.reporter_asset_id = p_target_asset_id AND observation.complete
                       AND observation.observed_at > clock_timestamp() - make_interval(secs => p_stale_seconds)
                       -- As portas: o alvo ve o relator NA porta que o relator anunciou para o no, e a porta do relator
                       -- e a que o relator disse ser a sua.
                       AND observation.local_port = CASE WHEN link.node_a = p_node_id THEN link.port_a ELSE link.port_b END
                       AND observation.remote_port_id = CASE WHEN link.node_a = p_node_id THEN link.port_b ELSE link.port_a END
                   WHERE cited.organization_id = p_organization_id AND cited.id = peer.asset_id
                       AND ((observation.remote_chassis_id IS NOT NULL
                                AND observation.remote_chassis_id = cited_chassis.value #>> '{}')
                            OR (observation.remote_mgmt_address IS NOT NULL
                                AND observation.remote_mgmt_address = cited.management_ip
                                AND lower(observation.remote_sysname) = lower(cited.hostname)))
               ) AS confirmed
        FROM tarantula.topology_links link
        LEFT JOIN tarantula.topology_nodes peer ON peer.organization_id = link.organization_id AND peer.kind = 'asset'
            AND peer.id = CASE WHEN link.node_a = p_node_id THEN link.node_b ELSE link.node_a END
        WHERE link.organization_id = p_organization_id AND p_node_id IN (link.node_a, link.node_b)
            AND link.state IN ('active', 'conflict') AND link.source <> 'manual'
    ) claim;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN confirmed;
END
$$;
