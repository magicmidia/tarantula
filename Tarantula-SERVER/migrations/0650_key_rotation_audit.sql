-- OND-07 B6: `tarantula-server keys rotate` (docs/operacao/runbooks.md) recifra os segredos de uma chave da aplicacao com a
-- credencial de manutencao (a do `migrate`) e deixa UMA linha de auditoria, sem usuario (nao ha sessao) e sem valor
-- algum: a chave rotacionada e quantas linhas mudaram. O molde e o da saida de emergencia da manutencao (0521): politica de
-- INSERT so para o dono, so para esta acao.
CREATE POLICY audit_events_key_rotation_console ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND organization_id IS NULL
        AND action = 'keys.rotated'
        AND outcome = 'completed'
        AND details ->> 'actor' = 'console'
    );
