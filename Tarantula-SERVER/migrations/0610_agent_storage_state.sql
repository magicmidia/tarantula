-- FIM-B (REQ-019, DEC-025, DEC-138): o estado de armazenamento do volume do AGENT, visivel no SERVER.
--
-- Com o volume cheio o AGENT recusa descoberta, `port_check`, `change.apply` e coleta com `storage_full` (03-T5b/T5c),
-- mas o operador so descobria pela recusa. O AGENT agora conta o estado do volume (nivel ok/low/full, livre em MiB
-- arredondado para baixo e se as novas coletas estao pausadas) no campo aditivo `LogBatch.storage` e o SERVER o guarda
-- aqui, uma linha por (organizacao, AGENT): o ULTIMO estado, nao um historico (a linha e substituida a cada relato).
--
--   * Dado do AGENT, nunca confiavel: o nivel e do vocabulario fechado e `free_mib` tem teto de 1 PiB (1073741824
--     MiB); fora disso a rotina recusa (22023) e nada e gravado. Em Rust o mesmo vocabulario e conferido antes
--     (`tarantula_contracts::agent_log::check_storage`).
--   * Escrita = `agent_storage_report`, SECURITY DEFINER com search_path fixo: exige o contexto de organizacao do quadro
--     (PTA20), a sessao CORRENTE do AGENT e o vinculo ATIVO (PTA01), pelo mesmo portao do log (`agent_log_gate`, 0290).
--     Organizacao suspensa nao grava (DEC-067). O runtime nao tem privilegio na tabela.
--   * Leitura = `agent_storage_states`, SECURITY DEFINER: so quem pode ler os AGENTs da organizacao
--     (`agent_admin_access`, 0061: membro ativo de organizacao ativa ou administrador global), so de vinculo ATIVO (uma
--     organizacao que saiu nao aprende o que o AGENT faz para as outras, 0061 M3) e so dos AGENTs pedidos. Um AGENT
--     compartilhado conta o mesmo volume a cada organizacao pelo quadro dela: cada uma le so o que veio pelo seu vinculo.
--   * Tempo: `reported_at` e o instante CENTRAL do recebimento (`clock_timestamp()`), nunca o do AGENT (DEC-036).

CREATE TABLE tarantula.agent_storage_state (
    organization_id text NOT NULL,
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    level text NOT NULL CHECK (level IN ('ok', 'low', 'full')),
    free_mib bigint NOT NULL CHECK (free_mib BETWEEN 0 AND 1073741824),
    collection_paused boolean NOT NULL,
    reported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, agent_instance_id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id)
);

ALTER TABLE tarantula.agent_storage_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_storage_state FORCE ROW LEVEL SECURITY;
-- Sem politica de leitura: o runtime nao le a tabela, so as rotinas (que rodam como o dono).
CREATE POLICY agent_storage_state_owner_role ON tarantula.agent_storage_state
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_storage_state'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.agent_storage_state'::regclass));
REVOKE ALL ON tarantula.agent_storage_state FROM PUBLIC, tarantula_runtime;

-- Um relato do AGENT. Responde `ok` ou `suspended` (organizacao suspensa: nada e gravado).
CREATE FUNCTION tarantula.agent_storage_report(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_level text, p_free_mib bigint, p_collection_paused boolean
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM tarantula.agent_log_gate(p_agent, p_epoch, p_organization_id);
    IF p_level IS NULL OR p_level NOT IN ('ok', 'low', 'full')
        OR p_free_mib IS NULL OR p_free_mib NOT BETWEEN 0 AND 1073741824
        OR p_collection_paused IS NULL THEN
        RAISE EXCEPTION 'invalid storage report' USING ERRCODE = '22023';
    END IF;
    IF NOT tarantula.agent_log_organization_active(p_organization_id) THEN
        RETURN 'suspended';
    END IF;
    INSERT INTO tarantula.agent_storage_state
        (organization_id, agent_instance_id, level, free_mib, collection_paused, reported_at)
    VALUES (p_organization_id, p_agent, p_level, p_free_mib, p_collection_paused, clock_timestamp())
    ON CONFLICT (organization_id, agent_instance_id) DO UPDATE SET
        level = EXCLUDED.level,
        free_mib = EXCLUDED.free_mib,
        collection_paused = EXCLUDED.collection_paused,
        reported_at = EXCLUDED.reported_at;
    RETURN 'ok';
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_storage_report(bytea, bigint, text, text, bigint, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_storage_report(bytea, bigint, text, text, bigint, boolean) TO tarantula_runtime;

-- O ultimo estado dos AGENTs pedidos (so os que ja relataram e tem vinculo ativo com a organizacao).
CREATE FUNCTION tarantula.agent_storage_states(target_organization_id text, target_agent_ids bytea[])
RETURNS TABLE(
    agent_instance_id bytea,
    level text,
    free_mib bigint,
    collection_paused boolean,
    reported_at_unix_seconds bigint
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT state.agent_instance_id,
           state.level,
           state.free_mib,
           state.collection_paused,
           floor(extract(epoch FROM state.reported_at))::bigint
    FROM tarantula.agent_storage_state state
    JOIN tarantula.agent_organization_bindings binding
      ON binding.organization_id = state.organization_id
     AND binding.agent_instance_id = state.agent_instance_id
    WHERE state.organization_id = target_organization_id
      AND binding.status = 'active'
      AND state.agent_instance_id = ANY (target_agent_ids)
      AND tarantula.agent_admin_access(target_organization_id, false)
$$;
REVOKE ALL ON FUNCTION tarantula.agent_storage_states(text, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_storage_states(text, bytea[]) TO tarantula_runtime;
