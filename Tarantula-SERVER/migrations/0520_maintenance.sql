-- 07-T6: modo de manutenção e versão mínima de AGENT. Uma linha só (como `instance_settings`, 0026): leitura por qualquer
-- sessão viva, mudança só do Administrador global, sempre pelas rotinas abaixo (o runtime não tem privilégio de tabela).
-- O SERVER carrega a linha ao subir (`load_maintenance_state`, sem sessão: o processo ainda não tem contexto) e a guarda em
-- memória; a escrita do banco é a verdade que sobrevive a um reinício no meio de um upgrade.
CREATE TABLE tarantula.maintenance_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    -- O que o `Retry-After` do 503 diz (segundos).
    retry_after_seconds integer NOT NULL DEFAULT 300 CHECK (retry_after_seconds BETWEEN 5 AND 86400),
    -- A menor versão MENOR do protocolo gRPC que uma sessão de AGENT precisa ter NEGOCIADO (0 = sem piso). O teto (o que este
    -- SERVER fala) é conferido pela API, que conhece o binário.
    min_agent_protocol_minor integer NOT NULL DEFAULT 0 CHECK (min_agent_protocol_minor BETWEEN 0 AND 255),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by text REFERENCES tarantula.users(id)
);

INSERT INTO tarantula.maintenance_state (singleton) VALUES (true);

ALTER TABLE tarantula.maintenance_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.maintenance_state FROM PUBLIC, tarantula_runtime;

-- As rotinas rodam como o dono da tabela, então a RLS forçada vale para elas: as políticas reconferem a sessão viva do
-- contexto da transação.
CREATE POLICY maintenance_state_read ON tarantula.maintenance_state
    FOR SELECT
    USING (tarantula.runtime_session_context_matches());
CREATE POLICY maintenance_state_write ON tarantula.maintenance_state
    FOR UPDATE
    USING (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator())
    WITH CHECK (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator());
-- Leitura da subida (antes de qualquer sessão): só a rotina do dono a abre, com um marcador de transação que só ela escreve.
CREATE POLICY maintenance_state_load ON tarantula.maintenance_state
    FOR SELECT
    USING (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.maintenance_state'::regclass)
        AND current_setting('tarantula.maintenance_load', true) IS NOT DISTINCT FROM 'on'
    );
ALTER TABLE tarantula.maintenance_state FORCE ROW LEVEL SECURITY;

CREATE FUNCTION tarantula.read_maintenance_state()
RETURNS TABLE(enabled boolean, retry_after_seconds integer, min_agent_protocol_minor integer,
    revision bigint, updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.runtime_session_context_matches() OR NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'maintenance state denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT s.enabled, s.retry_after_seconds, s.min_agent_protocol_minor, s.revision,
        floor(extract(epoch FROM s.updated_at))::bigint, s.updated_by
    FROM tarantula.maintenance_state s WHERE s.singleton;
END
$$;

-- NULL em um argumento deixa o campo como está. `updated` é falso numa revisão velha.
CREATE FUNCTION tarantula.update_maintenance_state(
    expected_revision bigint,
    new_enabled boolean,
    new_retry_after_seconds integer,
    new_min_agent_protocol_minor integer
)
RETURNS TABLE(updated boolean, enabled boolean, retry_after_seconds integer, min_agent_protocol_minor integer,
    revision bigint, updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    did_update boolean;
BEGIN
    IF NOT tarantula.runtime_session_context_matches() OR NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'maintenance state denied' USING ERRCODE = '42501';
    END IF;
    IF expected_revision IS NULL OR expected_revision < 1 THEN
        RAISE EXCEPTION 'invalid maintenance request' USING ERRCODE = '22023';
    END IF;

    UPDATE tarantula.maintenance_state AS s
    SET enabled = COALESCE(new_enabled, s.enabled),
        retry_after_seconds = COALESCE(new_retry_after_seconds, s.retry_after_seconds),
        min_agent_protocol_minor = COALESCE(new_min_agent_protocol_minor, s.min_agent_protocol_minor),
        revision = s.revision + 1,
        updated_at = clock_timestamp(),
        updated_by = tarantula.current_user_id()
    WHERE s.singleton AND s.revision = expected_revision;
    did_update := FOUND;

    RETURN QUERY SELECT did_update, s.enabled, s.retry_after_seconds, s.min_agent_protocol_minor, s.revision,
        floor(extract(epoch FROM s.updated_at))::bigint, s.updated_by
    FROM tarantula.maintenance_state s WHERE s.singleton;
END
$$;

-- A subida do SERVER: o estado vigente, sem sessão. Só números e um booleano; nada que identifique alguém.
CREATE FUNCTION tarantula.load_maintenance_state()
RETURNS TABLE(enabled boolean, retry_after_seconds integer, min_agent_protocol_minor integer, revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('tarantula.maintenance_load', 'on', true);
    RETURN QUERY SELECT s.enabled, s.retry_after_seconds, s.min_agent_protocol_minor, s.revision
    FROM tarantula.maintenance_state s WHERE s.singleton;
    PERFORM set_config('tarantula.maintenance_load', '', true);
END
$$;

REVOKE ALL ON FUNCTION tarantula.read_maintenance_state() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.update_maintenance_state(bigint, boolean, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.load_maintenance_state() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.read_maintenance_state() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.update_maintenance_state(bigint, boolean, integer, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.load_maintenance_state() TO tarantula_runtime;
