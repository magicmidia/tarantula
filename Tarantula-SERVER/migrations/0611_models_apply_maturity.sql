-- `tarantula-server models apply-maturity` (07-T15a, DEC-113/016/017): aplica ao registro o estado `validated_simulator` de UMA
-- entrada do manifesto `models/maturity.json`. Sem esta rotina o console precisaria ler o estado atual para ser idempotente, e o
-- login de recuperação não tem privilégio de tabela (0070): só enxerga o que uma rotina lhe devolve.
--
-- Regras (as do 07-T15a, aqui no banco para a decisão e a escrita serem UMA transação por entrada):
--   * entrada que o modelo não declara (ou modelo não publicado com esse hash): `not_declared`, nada é escrito;
--   * já `validated_simulator`: `unchanged` (não toca a linha, não anexa evidência, não audita);
--   * outro estado que não `required`/`in_development` (`known_failure`, `not_applicable`, `validated_device`): `kept_<estado>`,
--     NUNCA rebaixa nem sobrescreve decisão do operador, e nunca promove além do que o arquivo pede;
--   * `required`/`in_development`: reaproveita a evidência idêntica (simulador, aprovada, mesma persona, imagem e resultado) se
--     uma execução interrompida já a anexou, senão anexa; depois muda o estado. As duas rotinas chamadas já auditam
--     (`model.evidence_attached`, `model.maturity_changed`, ator `console`) e o gatilho de 0070 continua exigindo a evidência.
-- Só a manutenção a executa (login de recuperação); o runtime da API nunca.

CREATE FUNCTION tarantula.apply_device_model_maturity_console(
    p_model_sha256 bytea, p_entry text, p_persona text, p_image_digest bytea, p_result_sha256 bytea)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_state text;
    v_evidence bigint;
BEGIN
    SELECT m.state INTO v_state FROM tarantula.device_model_maturity m
    WHERE m.model_sha256 = p_model_sha256 AND m.entry = p_entry FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_declared';
    END IF;
    IF v_state = 'validated_simulator' THEN
        RETURN 'unchanged';
    END IF;
    IF v_state NOT IN ('required', 'in_development') THEN
        RETURN 'kept_' || v_state;
    END IF;
    SELECT e.id INTO v_evidence FROM tarantula.device_model_evidence e
    WHERE e.model_sha256 = p_model_sha256 AND e.entry = p_entry AND e.kind = 'simulator' AND e.outcome = 'passed'
      AND e.persona = p_persona AND e.image_digest IS NOT DISTINCT FROM p_image_digest AND e.result_sha256 = p_result_sha256
    ORDER BY e.id DESC LIMIT 1;
    IF v_evidence IS NULL THEN
        v_evidence := tarantula.attach_device_model_evidence_console(
            p_model_sha256, p_entry, 'simulator', p_persona, p_image_digest, p_result_sha256, 'passed');
    END IF;
    PERFORM tarantula.set_device_model_maturity_console(p_model_sha256, p_entry, 'validated_simulator', v_evidence);
    RETURN 'promoted';
END
$$;

REVOKE ALL ON FUNCTION tarantula.apply_device_model_maturity_console(bytea, text, text, bytea, bytea) FROM PUBLIC, tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.apply_device_model_maturity_console(bytea, text, text, bytea, bytea) TO tarantula_recovery;
