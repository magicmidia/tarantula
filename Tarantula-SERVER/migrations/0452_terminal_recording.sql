-- 05-T7 (M12; Perguntas 14/17): a gravacao OPCIONAL (desligada por padrao) da SAIDA do terminal, cifrada por pedacos.
--
--   * So a saida (o que o equipamento imprimiu, inclusive o eco do que a pessoa digitou); NUNCA os bytes de entrada.
--   * Em PostgreSQL, e nao em artefatos locais (DEC-044), porque (a) o isolamento por organizacao com RLS `FORCE` e FK
--     composta ja e a regra do produto, (b) a purga por retencao e atomica com os metadados e o gatilho de imutabilidade e do
--     banco e (c) backup e restauracao ficam consistentes com a sessao que descrevem. Custo declarado: ate 64 MiB por
--     sessao gravada ocupam o banco e o WAL (dimensionamento NAO medido). Se a medicao reprovar, a alternativa e artefato
--     local cifrado com a mesma subchave e AAD, mantendo no banco so o indice (nada muda no formato).
--   * O SERVER cifra (AES-256-GCM, subchave HKDF por organizacao e sessao, nonce = o indice do pedaco); o banco so guarda o
--     texto cifrado, o indice e a marca de "final", e impoe que o indice e ESTRITAMENTE crescente e sem lacuna (o nonce
--     nunca repete numa sessao, mesmo que um escritor falhe e retome) e o teto de 64 MiB.
--   * O runtime so LE; a escrita e a rotina SECURITY DEFINER. Nada e atualizado ou apagado fora da purga.

CREATE TABLE tarantula.terminal_recording_chunks (
    organization_id text NOT NULL,
    session_id bytea NOT NULL,
    idx bigint NOT NULL CHECK (idx >= 0),
    final boolean NOT NULL DEFAULT false,
    -- 32 KiB de texto claro por pedaco + o selo de 16 bytes do GCM.
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 32768 + 16),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, session_id, idx),
    FOREIGN KEY (organization_id, session_id) REFERENCES tarantula.terminal_sessions (organization_id, id)
);

CREATE FUNCTION tarantula.terminal_recording_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('tarantula.terminal_purge', true) IS NOT DISTINCT FROM 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'a terminal recording is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER terminal_recording_chunks_immutable BEFORE UPDATE OR DELETE ON tarantula.terminal_recording_chunks
    FOR EACH ROW EXECUTE FUNCTION tarantula.terminal_recording_guard();
CREATE TRIGGER terminal_recording_chunks_no_truncate BEFORE TRUNCATE ON tarantula.terminal_recording_chunks
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.terminal_recording_guard();

ALTER TABLE tarantula.terminal_recording_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.terminal_recording_chunks FORCE ROW LEVEL SECURITY;
CREATE POLICY terminal_recording_chunks_scope ON tarantula.terminal_recording_chunks
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.terminal_recording_chunks FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.terminal_recording_chunks TO tarantula_runtime;

-- Acrescenta UM pedaco: a sessao e desta organizacao, esta aberta e foi marcada para gravar na abertura; o indice e o
-- seguinte (0 para o primeiro), nada depois do final, e o total guardado nunca passa de 64 MiB.
CREATE FUNCTION tarantula.terminal_recording_append(p_org text, p_session bytea, p_idx bigint, p_final boolean, p_ciphertext bytea)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_session tarantula.terminal_sessions%ROWTYPE;
    v_next bigint;
    v_final boolean;
    v_total bigint;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_session IS NULL OR octet_length(p_session) <> 16 OR p_idx IS NULL OR p_final IS NULL OR p_ciphertext IS NULL THEN
        RAISE EXCEPTION 'invalid recording chunk' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO v_session FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.id = p_session FOR UPDATE;
    IF NOT FOUND OR NOT v_session.recording OR v_session.state <> 'active' THEN
        RAISE EXCEPTION 'terminal: recording_state' USING ERRCODE = 'PTT01';
    END IF;
    SELECT COALESCE(max(chunk.idx) + 1, 0), COALESCE(bool_or(chunk.final), false),
           COALESCE(sum(octet_length(chunk.ciphertext)), 0)
    INTO v_next, v_final, v_total
    FROM tarantula.terminal_recording_chunks chunk
    WHERE chunk.organization_id = p_org AND chunk.session_id = p_session;
    IF p_idx <> v_next OR v_final THEN
        RAISE EXCEPTION 'terminal: recording_index' USING ERRCODE = 'PTT01';
    END IF;
    IF v_total + octet_length(p_ciphertext) > 67108864 THEN
        RAISE EXCEPTION 'terminal: recording_limit' USING ERRCODE = 'PTT01';
    END IF;
    INSERT INTO tarantula.terminal_recording_chunks (organization_id, session_id, idx, final, ciphertext)
    VALUES (p_org, p_session, p_idx, p_final, p_ciphertext);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Retencao de 30 dias (Pergunta 17), sessao a sessao (um item ruim nao para o lote: LICOES 8).
CREATE FUNCTION tarantula.terminal_recording_purge() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_purge text := current_setting('tarantula.terminal_purge', true);
    v_row record;
    v_purged integer := 0;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM set_config('tarantula.terminal_purge', 'on', true);
    FOR v_row IN SELECT DISTINCT chunk.organization_id, chunk.session_id
                 FROM tarantula.terminal_recording_chunks chunk
                 JOIN tarantula.terminal_sessions session
                     ON session.organization_id = chunk.organization_id AND session.id = chunk.session_id
                 WHERE session.state IN ('closed', 'refused', 'expired')
                     AND session.ended_at < clock_timestamp() - interval '30 days' LOOP
        BEGIN
            DELETE FROM tarantula.terminal_recording_chunks
            WHERE organization_id = v_row.organization_id AND session_id = v_row.session_id;
            v_purged := v_purged + 1;
        EXCEPTION WHEN OTHERS THEN
            CONTINUE;
        END;
    END LOOP;
    PERFORM set_config('tarantula.terminal_purge', COALESCE(prior_purge, ''), true);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_purged;
END
$$;

REVOKE ALL ON FUNCTION tarantula.terminal_recording_guard(),
    tarantula.terminal_recording_append(text, bytea, bigint, boolean, bytea), tarantula.terminal_recording_purge()
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.terminal_recording_append(text, bytea, bigint, boolean, bytea),
    tarantula.terminal_recording_purge() TO tarantula_runtime;
