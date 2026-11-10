-- 03-T14, correcao da revisao do Senior (M1): o SERVER recusou a adocao de uma ocorrencia (`stale`: a
-- agenda foi substituida, pausada ou removida depois do slot, ou o autorizador deixou de poder coletar).
-- O resultado JA COLETADO offline nao e descartado (DEC-025: nunca se descarta pendencia nao
-- sincronizada): a linha continua `collected`, nao adotada, com os artefatos locais intactos, e a recusa
-- fica registrada aqui para o diagnostico e para o AGENT nao perguntar de novo a cada sessao. Nao conta
-- na capacidade (nao ha mais o que executar nem o que enviar).
ALTER TABLE agent_jobs ADD COLUMN refusal TEXT
    CHECK (refusal IS NULL OR length(refusal) BETWEEN 1 AND 48);
