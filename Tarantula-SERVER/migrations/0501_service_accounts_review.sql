-- 06-T2, correções da revisão do Sênior (a migração 0500 integrada é imutável: tudo aqui é nova).
--
--   1. Um token emitido por uma conta COMPROMETIDA nunca volta a valer (decisão do Gerente). Os tokens ativos das contas
--      de um usuário são revogados, na mesma transação, quando o usuário é suspenso (`owner_suspended`), quando a conta é
--      recuperada (`owner_recovered`: a recuperação por material grava `account.recovered_with_material`, a do console
--      `user.recovered`) e quando o vínculo à organização é revogado (`membership_revoked`, só as contas daquela
--      organização). São gatilhos: valem também para o dono do schema. Reativar o usuário ou o vínculo NÃO devolve o
--      token: emite-se outro. O "dormente reversível" fica só para o REBAIXAMENTO de papel do dono (se voltar a ser
--      Administrador, o token volta a valer).
--   2. Trocar o dono de uma conta com token ativo é recusado pelo gatilho (só `adopt` revoga antes de trocar).
--   3. A leitura por token (modelos, AGENTs) NÃO vira escrita: `agent_admin_access(…, require_administrator)` volta a exigir
--      sessão humana viva quando é para administrar, e as rotinas de conta de serviço (`service_actor`) exigem sessão viva
--      (um contexto de token é `42501`).
--   4. A auditoria de rejeição não tem ator (o token é do dono, não o dono agindo): o dono vai em `details.user_id`.

ALTER TABLE tarantula.service_account_tokens DROP CONSTRAINT service_account_tokens_revoked_cause_check;
ALTER TABLE tarantula.service_account_tokens ADD CONSTRAINT service_account_tokens_revoked_cause_check
    CHECK (revoked_cause IN ('administrator', 'account_revoked', 'adopted', 'owner_recovered', 'owner_suspended', 'membership_revoked'));

-- ---------------------------------------------------------------------------------------------
-- 1. Conta comprometida: os tokens do usuário morrem para sempre
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.service_tokens_revoke_of_owner(p_user text, p_org text, p_cause text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    UPDATE tarantula.service_account_tokens token SET
        status = 'revoked', revoked_at = clock_timestamp(), revoked_cause = p_cause
    FROM tarantula.service_accounts account
    WHERE account.owner_user_id = p_user
        AND (p_org IS NULL OR account.organization_id = p_org)
        AND token.organization_id = account.organization_id AND token.service_account_id = account.id
        AND token.status = 'active';
END
$$;
REVOKE ALL ON FUNCTION tarantula.service_tokens_revoke_of_owner(text, text, text) FROM PUBLIC;

CREATE FUNCTION tarantula.service_tokens_on_user_suspended() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM tarantula.service_tokens_revoke_of_owner(NEW.id, NULL, 'owner_suspended');
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.service_tokens_on_user_suspended() FROM PUBLIC;
CREATE TRIGGER users_revoke_service_tokens AFTER UPDATE OF status ON tarantula.users
    FOR EACH ROW WHEN (OLD.status = 'active' AND NEW.status <> 'active')
    EXECUTE FUNCTION tarantula.service_tokens_on_user_suspended();

CREATE FUNCTION tarantula.service_tokens_on_membership_revoked() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM tarantula.service_tokens_revoke_of_owner(NEW.user_id, NEW.organization_id, 'membership_revoked');
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.service_tokens_on_membership_revoked() FROM PUBLIC;
CREATE TRIGGER memberships_revoke_service_tokens AFTER UPDATE OF status ON tarantula.memberships
    FOR EACH ROW WHEN (OLD.status = 'active' AND NEW.status <> 'active')
    EXECUTE FUNCTION tarantula.service_tokens_on_membership_revoked();

-- A recuperação de conta (credenciais trocadas porque se suspeita delas) grava o evento na mesma transação.
CREATE FUNCTION tarantula.service_tokens_on_recovery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.details ? 'user_id' THEN
        PERFORM tarantula.service_tokens_revoke_of_owner(NEW.details ->> 'user_id', NULL, 'owner_recovered');
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.service_tokens_on_recovery() FROM PUBLIC;
CREATE TRIGGER audit_events_revoke_service_tokens AFTER INSERT ON tarantula.audit_events
    FOR EACH ROW WHEN (NEW.action IN ('account.recovered_with_material', 'user.recovered'))
    EXECUTE FUNCTION tarantula.service_tokens_on_recovery();

-- ---------------------------------------------------------------------------------------------
-- 2. O dono de uma conta com token ativo não se troca (só `adopt`, que revoga os tokens antes)
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.service_accounts_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.role <> OLD.role
        OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the identity, organization and role of a service account never change' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'revoked' THEN
        RAISE EXCEPTION 'a revoked service account is final' USING ERRCODE = '42501';
    END IF;
    IF NOT (NEW.scopes <@ OLD.scopes) THEN
        RAISE EXCEPTION 'the scopes of a service account only shrink' USING ERRCODE = '42501';
    END IF;
    -- A token acts as the owner: a new owner must not inherit tokens made for another person.
    IF NEW.owner_user_id <> OLD.owner_user_id AND EXISTS (
        SELECT 1 FROM tarantula.service_account_tokens token
        WHERE token.organization_id = OLD.organization_id AND token.service_account_id = OLD.id AND token.status = 'active'
    ) THEN
        RAISE EXCEPTION 'the owner of a service account with active tokens does not change' USING ERRCODE = '42501';
    END IF;
    NEW.revision := OLD.revision + 1;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- 3. Ler com token, administrar só com sessão humana
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.agent_admin_access(target_organization_id text, require_administrator boolean)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT target_organization_id IS NOT NULL
       AND CASE WHEN require_administrator THEN tarantula.runtime_session_context_matches()
                ELSE tarantula.runtime_live_context_matches() END
       AND EXISTS (
            SELECT 1
            FROM tarantula.organizations organization
            WHERE organization.id = target_organization_id
              AND (
                  tarantula.is_global_administrator()
                  OR (
                      organization.status = 'active'
                      AND target_organization_id = tarantula.current_organization_id()
                      AND EXISTS (
                          SELECT 1
                          FROM tarantula.memberships membership
                          WHERE membership.organization_id = target_organization_id
                            AND membership.user_id = tarantula.current_user_id()
                            AND membership.status = 'active'
                            AND (NOT require_administrator OR membership.role = 'organization_administrator')
                      )
                  )
              )
       )
$$;

CREATE OR REPLACE FUNCTION tarantula.service_actor(p_org text, p_member boolean) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_actor text := tarantula.current_user_id();
    v_global boolean;
    v_member boolean;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    -- Administering is human: the context of a service token is not a live session.
    IF NOT tarantula.runtime_session_context_matches() THEN
        RAISE EXCEPTION 'a live session of a person is required' USING ERRCODE = '42501';
    END IF;
    SELECT account.is_global_administrator INTO v_global FROM tarantula.users account
    WHERE account.id = v_actor AND account.status = 'active';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no active account in the context' USING ERRCODE = '42501';
    END IF;
    SELECT EXISTS (
        SELECT 1 FROM tarantula.memberships membership
        JOIN tarantula.organizations organization ON organization.id = membership.organization_id
        WHERE membership.organization_id = p_org AND membership.user_id = v_actor
            AND membership.status = 'active' AND membership.role = 'organization_administrator'
            AND organization.status = 'active'
    ) INTO v_member;
    IF NOT v_member AND (p_member OR NOT v_global) THEN
        RAISE EXCEPTION 'not an administrator of the organization' USING ERRCODE = '42501';
    END IF;
    RETURN v_actor;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- 4. Rejeição agregada: sem ator, o dono em `details.user_id`
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.service_token_rejection_audit(p_token text, p_count integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_prior text := current_setting('tarantula.global_administrator', true);
    v_account tarantula.service_accounts%ROWTYPE;
BEGIN
    IF p_count IS NULL OR p_count < 1 THEN
        RAISE EXCEPTION 'a rejection count is at least one' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF p_token IS NOT NULL THEN
        SELECT account.* INTO v_account FROM tarantula.service_account_tokens token
        JOIN tarantula.service_accounts account
            ON account.organization_id = token.organization_id AND account.id = token.service_account_id
        WHERE token.id = p_token;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'no such service token' USING ERRCODE = 'PTA70';
        END IF;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, v_account.organization_id, 'service_token.rejected', 'denied', gen_random_uuid()::text,
        CASE WHEN p_token IS NULL THEN jsonb_build_object('rejected_count', least(p_count, 1000000))
             ELSE jsonb_build_object('rejected_count', least(p_count, 1000000),
                 'service_account_id', v_account.id, 'token_id', p_token, 'user_id', v_account.owner_user_id) END);
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
    RAISE;
END
$$;
