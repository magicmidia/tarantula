-- 07-T21 (dívida da DEC-139): política POR ORGANIZAÇÃO "segundo fator obrigatório" (padrão DESLIGADA = o comportamento da 0571).
-- Ligada, ela (a) proíbe desligar o fator (`disable_own_mfa` pela API e `set_user_mfa_console --off`) para quem tem vínculo
-- ATIVO naquela organização, e (b) bloqueia as operações dessa organização para quem tem o fator desligado (a leitura
-- `second_factor_blocked` é feita por `authorization::require` e `ensure_can_manage_members`, 403
-- `organization_second_factor_required`) até religar o fator. Escolha: bloquear NA ORGANIZAÇÃO (não derrubar a sessão
-- inteira): outras organizações do mesmo usuário seguem; a saída é `POST /auth/mfa/enable`, que não depende de organização.
--
-- Mesmo molde da consulta remota de senhas (0033): tabela por organização que o runtime NÃO toca (só rotinas `SECURITY
-- DEFINER`), revisão otimista (sem linha = revisão 1, a primeira escrita grava a 2), autoridade = administrador global
-- ou da organização ativa (`can_manage_organization_password_check`, a mesma regra de "gerir membros"). A autenticação
-- reforçada (TOTP ou senha, DEC-139) e a auditoria são do SERVER (Rust), como nas demais configurações sensíveis.
--
-- Rotinas refeitas partem da ÚLTIMA definição (LICOES-REVISAO 12a): `disable_own_mfa` e `set_user_mfa_console` (só a 0571 as
-- define; conferido em todas as migrações). A única mudança de cada uma é a recusa PTM01 antes de desligar o fator.

CREATE TABLE tarantula.organization_second_factor_policy (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations(id),
    required boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by text REFERENCES tarantula.users(id)
);

ALTER TABLE tarantula.organization_second_factor_policy ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.organization_second_factor_policy FROM PUBLIC, tarantula_runtime;

CREATE POLICY organization_second_factor_policy_read ON tarantula.organization_second_factor_policy
    FOR SELECT
    USING (tarantula.can_access_organization(organization_id));
CREATE POLICY organization_second_factor_policy_insert ON tarantula.organization_second_factor_policy
    FOR INSERT
    WITH CHECK (tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id());
CREATE POLICY organization_second_factor_policy_update ON tarantula.organization_second_factor_policy
    FOR UPDATE
    USING (tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id())
    WITH CHECK (tarantula.is_global_administrator()
        OR organization_id = tarantula.current_organization_id());
ALTER TABLE tarantula.organization_second_factor_policy FORCE ROW LEVEL SECURITY;

-- Quantos vínculos ativos da organização estão com o fator desligado (os que ficam bloqueados se a política estiver ligada).
-- Interna: só as rotinas abaixo a chamam, depois de provar a autoridade; as leituras de `users` pedem o contexto global.
CREATE FUNCTION tarantula.second_factor_members_without(target_organization_id text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result bigint;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT count(*) INTO result
    FROM tarantula.memberships m
    JOIN tarantula.users account ON account.id = m.user_id
    WHERE m.organization_id = target_organization_id AND m.status = 'active'
        AND account.status = 'active' AND NOT account.mfa_enabled;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN result;
END
$$;

CREATE FUNCTION tarantula.read_organization_second_factor(target_organization_id text)
RETURNS TABLE(organization_id text, required boolean, revision bigint,
    updated_at_unix_seconds bigint, updated_by text, members_without_factor bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.can_manage_organization_password_check(target_organization_id) THEN
        RAISE EXCEPTION 'organization second factor policy denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT o.id, COALESCE(c.required, false), COALESCE(c.revision, 1),
        floor(extract(epoch FROM COALESCE(c.updated_at, o.created_at)))::bigint, c.updated_by,
        tarantula.second_factor_members_without(o.id)
    FROM tarantula.organizations o
    LEFT JOIN tarantula.organization_second_factor_policy c ON c.organization_id = o.id
    WHERE o.id = target_organization_id;
END
$$;

-- `updated` é false com revisão velha. Sem linha = revisão 1: a primeira mudança insere a revisão 2.
CREATE FUNCTION tarantula.set_organization_second_factor(
    target_organization_id text,
    expected_revision bigint,
    new_required boolean
)
RETURNS TABLE(updated boolean, organization_id text, required boolean, revision bigint,
    updated_at_unix_seconds bigint, updated_by text, members_without_factor bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    did_update boolean;
BEGIN
    IF NOT tarantula.can_manage_organization_password_check(target_organization_id) THEN
        RAISE EXCEPTION 'organization second factor policy denied' USING ERRCODE = '42501';
    END IF;
    IF expected_revision IS NULL OR expected_revision < 1 OR new_required IS NULL THEN
        RAISE EXCEPTION 'invalid organization second factor policy request' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:organization-second-factor:' || target_organization_id));

    IF expected_revision = 1 AND NOT EXISTS (
        SELECT 1 FROM tarantula.organization_second_factor_policy c
        WHERE c.organization_id = target_organization_id
    ) THEN
        INSERT INTO tarantula.organization_second_factor_policy AS c (organization_id, required, revision, updated_by)
        VALUES (target_organization_id, new_required, 2, tarantula.current_user_id());
        did_update := true;
    ELSE
        UPDATE tarantula.organization_second_factor_policy AS c
        SET required = new_required,
            revision = c.revision + 1,
            updated_at = clock_timestamp(),
            updated_by = tarantula.current_user_id()
        WHERE c.organization_id = target_organization_id AND c.revision = expected_revision;
        did_update := FOUND;
    END IF;

    RETURN QUERY
    SELECT did_update, o.id, COALESCE(c.required, false), COALESCE(c.revision, 1),
        floor(extract(epoch FROM COALESCE(c.updated_at, o.created_at)))::bigint, c.updated_by,
        tarantula.second_factor_members_without(o.id)
    FROM tarantula.organizations o
    LEFT JOIN tarantula.organization_second_factor_policy c ON c.organization_id = o.id
    WHERE o.id = target_organization_id;
END
$$;

-- O usuário do contexto tem vínculo ativo em alguma organização que exige o fator? (a proibição de desligar). Interna.
CREATE FUNCTION tarantula.second_factor_required_for(target_user_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.memberships m
        JOIN tarantula.organization_second_factor_policy p ON p.organization_id = m.organization_id AND p.required
        WHERE m.user_id = target_user_id AND m.status = 'active'
    ) INTO result;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN result;
END
$$;

-- O bloqueio das operações da organização (`authorization::require`): o usuário do CONTEXTO tem vínculo ativo em
-- `target_organization_id`, que exige o fator, e o dele está desligado. Só responde sobre o próprio usuário do contexto
-- (nada de sondar a conta de outra pessoa). Sem vínculo (inclusive o administrador global que age sem vínculo): falso.
CREATE FUNCTION tarantula.second_factor_blocked(target_organization_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT policy.required AND NOT account.mfa_enabled INTO result
    FROM tarantula.organization_second_factor_policy policy
    JOIN tarantula.memberships m ON m.organization_id = policy.organization_id
        AND m.user_id = tarantula.current_user_id() AND m.status = 'active'
    JOIN tarantula.users account ON account.id = m.user_id
    WHERE policy.organization_id = target_organization_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN COALESCE(result, false);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- 0571 + a recusa: quem tem vínculo ativo numa organização que exige o fator não o desliga (PTM01, nada muda).
-- ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tarantula.disable_own_mfa(
    target_user_id text,
    expected_last_step bigint,
    target_totp_step bigint,
    target_session_token_hash bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_last_step bigint;
    current_mfa boolean;
    is_global boolean;
BEGIN
    IF target_user_id IS DISTINCT FROM tarantula.current_user_id()
        OR target_session_token_hash IS DISTINCT FROM
            decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
        OR NOT EXISTS (
            SELECT 1 FROM tarantula.sessions session
            WHERE session.token_hash = target_session_token_hash
                AND session.user_id = target_user_id
                AND session.revoked_at IS NULL
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
            FOR UPDATE
        ) THEN
        RETURN false;
    END IF;

    SELECT last_totp_step, mfa_enabled, is_global_administrator INTO current_last_step, current_mfa, is_global
    FROM tarantula.users
    WHERE id = target_user_id AND status = 'active'
    FOR UPDATE;
    IF NOT FOUND OR NOT current_mfa OR current_last_step IS DISTINCT FROM expected_last_step
        OR target_totp_step IS NULL OR target_totp_step <= expected_last_step THEN
        RETURN false;
    END IF;

    IF tarantula.second_factor_required_for(target_user_id) THEN
        RAISE EXCEPTION 'an organization of the account requires the second factor' USING ERRCODE = 'PTM01';
    END IF;

    UPDATE tarantula.users
    SET mfa_enabled = false,
        last_totp_step = target_totp_step,
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_user_id;

    -- As outras sessões nasceram com o fator ligado: caem; a atual (que acabou de provar senha e código) fica.
    UPDATE tarantula.sessions
    SET revoked_at = clock_timestamp()
    WHERE user_id = target_user_id AND revoked_at IS NULL AND token_hash <> target_session_token_hash;

    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (target_user_id, 'mfa.disabled', 'completed', gen_random_uuid()::text,
        jsonb_build_object('via', 'api', 'actor_is_global_administrator', is_global));
    RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.set_user_mfa_console(actor_user_id text, target_login text, enabled boolean)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_user text := current_setting('tarantula.user_id', true);
    target_row tarantula.users%ROWTYPE;
    -- Held in a variable like 0031: COLLATE "C" in the WHERE clause would defeat the unique index on username.
    normalized text := lower(btrim(target_login) COLLATE "C");
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF actor_user_id IS NULL OR enabled IS NULL OR NOT EXISTS (
        SELECT 1 FROM tarantula.users account
        WHERE account.id = actor_user_id AND account.is_global_administrator AND account.status = 'active'
    ) THEN
        RAISE EXCEPTION 'mfa console denied' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.user_id', actor_user_id, true);
    SELECT * INTO target_row FROM tarantula.users WHERE username = normalized FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
        RETURN 'target_not_found';
    END IF;
    IF target_row.mfa_enabled = enabled THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
        RETURN 'unchanged';
    END IF;
    IF NOT enabled AND tarantula.second_factor_required_for(target_row.id) THEN
        RAISE EXCEPTION 'an organization of the account requires the second factor' USING ERRCODE = 'PTM01';
    END IF;
    UPDATE tarantula.users
    SET mfa_enabled = enabled, revision = revision + 1, updated_at = clock_timestamp()
    WHERE id = target_row.id;
    UPDATE tarantula.sessions SET revoked_at = clock_timestamp()
    WHERE user_id = target_row.id AND revoked_at IS NULL;
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (actor_user_id, CASE WHEN enabled THEN 'mfa.enabled' ELSE 'mfa.disabled' END, 'completed',
        gen_random_uuid()::text,
        jsonb_build_object('via', 'console', 'user_id', target_row.id, 'actor_is_global_administrator', true));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
    RETURN 'changed';
END
$$;

-- Grants: leitura/escrita da política, bloqueio e as auxiliares. As internas não vão ao runtime (as rotinas
-- `SECURITY DEFINER` as chamam com os direitos do dono). `CREATE OR REPLACE` preservou os grants de `disable_own_mfa` e
-- `set_user_mfa_console` da 0571.
REVOKE ALL ON FUNCTION tarantula.second_factor_members_without(text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.second_factor_required_for(text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.read_organization_second_factor(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.set_organization_second_factor(text, bigint, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.second_factor_blocked(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.read_organization_second_factor(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.set_organization_second_factor(text, bigint, boolean) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.second_factor_blocked(text) TO tarantula_runtime;
