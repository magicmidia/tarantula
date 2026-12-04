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

-- Valor de verificacao da `TARANTULA_TOTP_KEY` (molde de `credential_key_check`, 0080): o primeiro comando que cifra ou abre TOTP
-- (`serve`, `bootstrap`, `recover-account`, `recover-with-material`, `rotate-recovery-material`, `backup reconcile`) registra
-- HMAC(chave, rotulo) aqui; os seguintes comparam e RECUSAM rodar com uma chave que nao casa. Sem isso, um reinicio com a chave
-- ANTIGA depois de `keys rotate --key totp` subiria e cifraria TOTP novo que a chave nova nao abre. Uma linha, sem acesso direto das
-- funcoes de aplicacao: so a rotina abaixo, que insere se a linha nao existe e devolve o valor; quem troca o valor e o
-- `keys rotate --key totp`, com a credencial do dono e na transacao da rotacao. Instalacao ja existente: a primeira subida depois
-- da migracao registra a chave em uso (a conferencia so vale a partir dali).
CREATE TABLE tarantula.totp_key_check (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    scheme smallint NOT NULL DEFAULT 1 CHECK (scheme = 1),
    check_value bytea NOT NULL CHECK (octet_length(check_value) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE tarantula.totp_key_check ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.totp_key_check FORCE ROW LEVEL SECURITY;
CREATE POLICY totp_key_check_owner_role ON tarantula.totp_key_check
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.totp_key_check'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.totp_key_check'::regclass));
REVOKE ALL ON tarantula.totp_key_check FROM PUBLIC, tarantula_runtime, tarantula_recovery;

CREATE FUNCTION tarantula.register_totp_key_check(candidate bytea)
RETURNS TABLE(stored_scheme smallint, stored_value bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF candidate IS NULL OR octet_length(candidate) <> 32 THEN
        RAISE EXCEPTION 'invalid TOTP key check value' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tarantula.totp_key_check (check_value) VALUES (candidate)
        ON CONFLICT (singleton) DO NOTHING;
    RETURN QUERY SELECT check_row.scheme, check_row.check_value
        FROM tarantula.totp_key_check check_row;
END
$$;
REVOKE ALL ON FUNCTION tarantula.register_totp_key_check(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.register_totp_key_check(bytea) TO tarantula_runtime, tarantula_recovery;

-- O PRIMEIRO registro (ainda sem valor) so vale se a chave em uso abrir um segredo TOTP que ja existe: esta rotina devolve o valor
-- registrado (se houver) e UM segredo cifrado de conta (se houver conta), so o par cifrado, inutil sem a chave da aplicacao (o
-- mesmo que o login ja entrega a quem informa a conta). Quem decide e a aplicacao, que e a unica a ter a chave. Instalacao sem
-- conta registra normalmente.
CREATE FUNCTION tarantula.totp_key_check_state()
RETURNS TABLE(registered_value bytea, probe_secret bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT
        (SELECT check_row.check_value FROM tarantula.totp_key_check check_row),
        (SELECT account.encrypted_totp_secret FROM tarantula.users account ORDER BY account.created_at, account.id LIMIT 1);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.totp_key_check_state() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.totp_key_check_state() TO tarantula_runtime, tarantula_recovery;
