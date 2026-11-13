-- 05-FIA4 (revisao do Senior sobre a FIA3, achado B): trocar so o USUARIO de um perfil passa a mover tambem a revisao do
-- SEGREDO (`secret_revision`), porque o usuario faz parte do material que o AGENT recebe: o cofre do AGENT so busca de novo
-- quando a copia que tem e mais velha que a revisao referenciada pelo pacote, e a troca do usuario nao a movia (o AGENT
-- seguia entrando com o usuario antigo ate `valid_until`).
--
-- O texto cifrado do segredo esta preso a `secret_revision` (AAD, 0080): mover a revisao sem selar de novo deixaria a
-- entrega sem poder abrir o segredo. Quem sela de novo e a aplicacao (a chave nunca esta no banco), e para isso precisa
-- LER o texto cifrado atual, o que o runtime nao pode por coluna (0080: so INSERT/UPDATE/DELETE em `nonce` e `ciphertext`).
-- Esta rotina e o unico caminho novo, no molde de `git_export_credential` (0190) que ja devolve o mesmo par ao runtime:
--  - contexto de organizacao (PTA20) e administrador da organizacao (42501), antes de qualquer leitura;
--  - so de perfil vivo da propria organizacao; nada em claro (so o par cifrado, inutil sem a chave da aplicacao).
-- Nenhuma tabela, coluna, gatilho ou privilegio de tabela muda: `credential_profiles_guard` (0080) ja admite avancar a
-- revisao do segredo em um.

CREATE FUNCTION tarantula.credential_secret_sealed(p_organization_id text, p_credential_id text)
RETURNS TABLE (r_nonce bytea, r_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL OR NOT tarantula.is_organization_administrator(p_organization_id) THEN
        RAISE EXCEPTION 'only an administrator of the organization seals its secrets again' USING ERRCODE = '42501';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT s.nonce, s.ciphertext
    FROM tarantula.credential_profiles p
    JOIN tarantula.credential_secrets s ON s.organization_id = p.organization_id AND s.credential_id = p.id
    WHERE p.organization_id = p_organization_id AND p.id = p_credential_id AND p.deleted_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.credential_secret_sealed(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.credential_secret_sealed(text, text) TO tarantula_runtime;
