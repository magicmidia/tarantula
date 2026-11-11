-- 04-T11, correções da revisão do Sênior sobre 0290 (a 0290 é imutável: checksum).
--
--   * TRUNCATE. Os gatilhos de 0290 recusam UPDATE e DELETE solto, mas um TRUNCATE não dispara gatilho de
--     linha: o dono apagaria as três tabelas sem rastro e sem a bandeira de manutenção. Os três ganham o
--     gatilho BEFORE TRUNCATE por instrução (o mesmo padrão de 0260_alerts.sql). A retenção e o teto
--     continuam saindo só por DELETE com a bandeira.
--   * `agent_log_purge_targets` descobre os pares (organização, AGENT) só pelos LOTES velhos
--     (`agent_log_batches_by_age`): toda entrada tem o lote que a recebeu, no mesmo instante central, então
--     uma entrada velha implica um lote velho, e a descoberta não varre mais `agent_log_entries` (a maior
--     tabela, que não tem índice por idade).
--   * `agent_log_purge_one` devolve as DUAS contagens (entradas e lotes removidos). O laço do SERVER
--     repete enquanto qualquer uma bater no limite: antes só as entradas decidiam, e lotes órfãos (um lote
--     sem entrada, só com `dropped`, ou cujas entradas já caíram pelo teto) acima do limite de uma chamada
--     ficavam para sempre.

CREATE FUNCTION tarantula.agent_log_truncate_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the log of the AGENT, its batches and its counters are never truncated' USING ERRCODE = '42501';
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_truncate_guard() FROM PUBLIC;
CREATE TRIGGER agent_log_entries_no_truncate BEFORE TRUNCATE ON tarantula.agent_log_entries
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.agent_log_truncate_guard();
CREATE TRIGGER agent_log_batches_no_truncate BEFORE TRUNCATE ON tarantula.agent_log_batches
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.agent_log_truncate_guard();
CREATE TRIGGER agent_log_state_no_truncate BEFORE TRUNCATE ON tarantula.agent_log_state
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.agent_log_truncate_guard();

CREATE OR REPLACE FUNCTION tarantula.agent_log_purge_targets() RETURNS TABLE (r_organization_id text, r_agent_instance_id bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    cutoff timestamptz := clock_timestamp() - interval '30 days';
    prior_global text := COALESCE(current_setting('tarantula.global_administrator', true), 'false');
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT DISTINCT old.organization_id, old.agent_instance_id
    FROM tarantula.agent_log_batches old
    WHERE old.received_at < cutoff
        AND EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = old.organization_id AND o.status = 'active')
    LIMIT 1000;
    PERFORM set_config('tarantula.global_administrator', prior_global, true);
END
$$;

DROP FUNCTION tarantula.agent_log_purge_one(text, bytea, integer);
CREATE FUNCTION tarantula.agent_log_purge_one(p_organization_id text, p_agent bytea, p_limit integer)
RETURNS TABLE (r_entries integer, r_batches integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    cutoff timestamptz := clock_timestamp() - interval '30 days';
    removed integer := 0;
    removed_batches integer := 0;
    prior_global text := COALESCE(current_setting('tarantula.global_administrator', true), 'false');
BEGIN
    IF p_organization_id IS NULL OR p_agent IS NULL OR octet_length(p_agent) <> 16
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid purge request' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF NOT EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = p_organization_id AND o.status = 'active') THEN
        PERFORM set_config('tarantula.global_administrator', prior_global, true);
        RETURN QUERY SELECT 0, 0;
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:agent-log:' || p_organization_id || ':' || encode(p_agent, 'hex'), 0));
    PERFORM set_config('tarantula.agent_log_maintenance', 'on', true);
    WITH doomed AS (
        SELECT e.id FROM tarantula.agent_log_entries e
        WHERE e.organization_id = p_organization_id AND e.agent_instance_id = p_agent AND e.received_at < cutoff
        ORDER BY e.id LIMIT p_limit FOR UPDATE SKIP LOCKED)
    DELETE FROM tarantula.agent_log_entries e USING doomed WHERE e.id = doomed.id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    DELETE FROM tarantula.agent_log_batches b
    WHERE b.ctid IN (
        SELECT old.ctid FROM tarantula.agent_log_batches old
        WHERE old.organization_id = p_organization_id AND old.agent_instance_id = p_agent
            AND old.received_at < cutoff
            AND NOT EXISTS (SELECT 1 FROM tarantula.agent_log_entries e
                WHERE e.organization_id = old.organization_id AND e.agent_instance_id = old.agent_instance_id
                    AND e.batch_id = old.batch_id)
        LIMIT p_limit);
    GET DIAGNOSTICS removed_batches = ROW_COUNT;
    PERFORM set_config('tarantula.agent_log_maintenance', 'off', true);
    UPDATE tarantula.agent_log_state s SET stored = GREATEST(s.stored - removed, 0)
    WHERE s.organization_id = p_organization_id AND s.agent_instance_id = p_agent;
    PERFORM set_config('tarantula.global_administrator', prior_global, true);
    RETURN QUERY SELECT removed, removed_batches;
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_log_purge_one(text, bytea, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_log_purge_one(text, bytea, integer) TO tarantula_runtime;
