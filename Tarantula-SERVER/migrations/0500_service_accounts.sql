-- 06-T2 (DEC-041/131, ARQUITETURA "automação tem identidade de serviço com escopo, validade e revogação próprios"):
-- contas de serviço e seus tokens de API.
--
-- Modelo delegado ao dono: a conta pertence a UMA organização e a um Administrador da organização (o dono),
-- que atua como esse administrador, RESTRITO ao papel da conta (`reader`/`operator`, imutável) e aos escopos
-- (nomes de capacidade; só encolhem). O poder efetivo de cada pedido é papel da conta ∩ escopos ∩ o que o dono
-- pode agora; este banco guarda os fatos e as regras que não dependem do pedido:
--
--   * `service_accounts` / `service_account_tokens`: RLS FORCE; o papel runtime só LÊ (SELECT) e só para
--     administradores da organização e o global; toda escrita passa pelas rotinas SECURITY DEFINER abaixo
--     (search_path fixo, REVOKE FROM PUBLIC, contexto de organização PTA20). Nenhum UPDATE/DELETE/TRUNCATE
--     direto: gatilhos recusam também o dono do schema (revogada é final; o token só muda de estado e de
--     `last_used_at`; os escopos só encolhem; nada é apagado: a linha é âncora de auditoria).
--   * O valor do token NUNCA entra aqui: só `token_hash` (SHA-256 dos 32 bytes aleatórios) e `hint` (os 4 últimos
--     hexadecimais). `resolve_service_token` é a única porta de leitura por hash e não devolve o hash.
--   * Validade obrigatória, de 1 h a 90 d, julgada por `clock_timestamp()`; até 2 tokens ativos por conta
--     (rotação) e 50 contas ativas por organização, contados sob trava consultiva; 10 emissões por hora por
--     organização (PROVISÓRIOS, Pergunta 10 do índice).
--   * Gatilho em `audit_events`: quando a transação é de um token de serviço (o `session_token_hash` do contexto é
--     o hash de um token), copia `service_account_id` e `token_id` para `details`, num ponto só.
--
-- Códigos das rotinas (SQLSTATE): PTA20 contexto de organização; PTA70 conta/token inexistente na organização;
-- PTA71 revisão desatualizada; PTA72 conta revogada; PTA73 limite de contas; PTA74 escopo que não encolhe;
-- PTA75 escopo acima do que o dono pode; PTA76 só o dono emite; PTA77 limite de tokens; PTA78 limite de emissões
-- por hora; PTA79 o ator já é o dono (adotar); 42501 quem chama não administra a organização.

-- ---------------------------------------------------------------------------------------------
-- Vocabulário dos escopos (a lista elegível é `Capability::service_eligible()`; um teste compara as duas)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.service_scopes_valid(p_role text, p_scopes text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT p_role IN ('reader', 'operator')
        AND p_scopes IS NOT NULL
        AND cardinality(p_scopes) BETWEEN 1 AND 40
        AND cardinality(p_scopes) = (SELECT count(DISTINCT scope) FROM unnest(p_scopes) AS scope)
        AND p_scopes <@ CASE p_role
            WHEN 'reader' THEN ARRAY[
                'asset.read', 'site.read', 'agent.read', 'transport_policy.read', 'artifact.read',
                'retention.read', 'collection.read', 'schedule.read', 'policy.read', 'alert.read', 'change.read'
            ]::text[]
            ELSE ARRAY[
                'asset.read', 'site.read', 'agent.read', 'transport_policy.read', 'artifact.read',
                'retention.read', 'collection.read', 'schedule.read', 'policy.read', 'alert.read', 'change.read',
                'asset.create', 'asset.update', 'alert.acknowledge', 'agent_log.read', 'collection.run',
                'change.apply'
            ]::text[]
        END
$$;

-- ---------------------------------------------------------------------------------------------
-- Tabelas
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.service_accounts (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120 AND name = btrim(name)),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
    role text NOT NULL CHECK (role IN ('reader', 'operator')),
    scopes text[] NOT NULL,
    owner_user_id text NOT NULL,
    created_by text NOT NULL REFERENCES tarantula.users (id),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    UNIQUE (organization_id, id),
    CONSTRAINT service_accounts_scopes CHECK (tarantula.service_scopes_valid(role, scopes)),
    CONSTRAINT service_accounts_revoked_shape CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
    -- O dono tem vínculo na MESMA organização (o papel de administrador é julgado a cada pedido, não gravado).
    FOREIGN KEY (organization_id, owner_user_id) REFERENCES tarantula.memberships (organization_id, user_id)
);
CREATE UNIQUE INDEX service_accounts_name_active
    ON tarantula.service_accounts (organization_id, lower(name)) WHERE status = 'active';
CREATE INDEX service_accounts_by_organization
    ON tarantula.service_accounts (organization_id, lower(name), id);

CREATE TABLE tarantula.service_account_tokens (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    service_account_id text NOT NULL,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    hint text NOT NULL CHECK (hint ~ '^[0-9a-f]{4}$'),
    label text NOT NULL DEFAULT '' CHECK (char_length(label) <= 80),
    created_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Validade obrigatória, de 1 hora a 90 dias (o teto repete o dos grants, DEC-118).
    expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revoked_at timestamptz,
    revoked_by text REFERENCES tarantula.users (id),
    revoked_cause text CHECK (revoked_cause IN ('administrator', 'account_revoked', 'adopted')),
    last_used_at timestamptz,
    CONSTRAINT service_account_tokens_window CHECK (
        expires_at >= created_at + interval '3600 seconds' AND expires_at <= created_at + interval '7776000 seconds'),
    CONSTRAINT service_account_tokens_revoked_shape CHECK (
        (status = 'revoked') = (revoked_at IS NOT NULL) AND (status = 'revoked') = (revoked_cause IS NOT NULL)),
    FOREIGN KEY (organization_id, service_account_id)
        REFERENCES tarantula.service_accounts (organization_id, id)
);
CREATE INDEX service_account_tokens_by_account
    ON tarantula.service_account_tokens (service_account_id, created_at DESC, id);
CREATE INDEX service_account_tokens_by_organization_time
    ON tarantula.service_account_tokens (organization_id, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Gatilhos: o que nunca muda, vale para o runtime e para o dono do schema
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.service_accounts_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.role <> OLD.role
        OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the identity, organization and role of a service account never change' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'revoked' THEN
        RAISE EXCEPTION 'a revoked service account is final' USING ERRCODE = '42501';
    END IF;
    -- Os escopos só encolhem: ampliar o poder de um token já distribuído exige uma conta nova.
    IF NOT (NEW.scopes <@ OLD.scopes) THEN
        RAISE EXCEPTION 'the scopes of a service account only shrink' USING ERRCODE = '42501';
    END IF;
    NEW.revision := OLD.revision + 1;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER service_accounts_guard BEFORE UPDATE ON tarantula.service_accounts
    FOR EACH ROW EXECUTE FUNCTION tarantula.service_accounts_guard();

CREATE FUNCTION tarantula.service_account_tokens_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id
        OR NEW.service_account_id <> OLD.service_account_id OR NEW.token_hash <> OLD.token_hash
        OR NEW.hint <> OLD.hint OR NEW.label <> OLD.label OR NEW.created_by <> OLD.created_by
        OR NEW.created_at <> OLD.created_at OR NEW.expires_at <> OLD.expires_at THEN
        RAISE EXCEPTION 'only the state and the last use of a service token change' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'revoked' THEN
        RAISE EXCEPTION 'a revoked service token is final' USING ERRCODE = '42501';
    END IF;
    IF NEW.last_used_at IS NOT NULL AND OLD.last_used_at IS NOT NULL AND NEW.last_used_at < OLD.last_used_at THEN
        RAISE EXCEPTION 'the last use of a service token only moves forward' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER service_account_tokens_guard BEFORE UPDATE ON tarantula.service_account_tokens
    FOR EACH ROW EXECUTE FUNCTION tarantula.service_account_tokens_guard();

CREATE FUNCTION tarantula.service_forbid_removal() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'service accounts and their tokens are never deleted (anchor of the audit trail)' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER service_accounts_no_delete BEFORE DELETE ON tarantula.service_accounts
    FOR EACH ROW EXECUTE FUNCTION tarantula.service_forbid_removal();
CREATE TRIGGER service_accounts_no_truncate BEFORE TRUNCATE ON tarantula.service_accounts
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.service_forbid_removal();
CREATE TRIGGER service_account_tokens_no_delete BEFORE DELETE ON tarantula.service_account_tokens
    FOR EACH ROW EXECUTE FUNCTION tarantula.service_forbid_removal();
CREATE TRIGGER service_account_tokens_no_truncate BEFORE TRUNCATE ON tarantula.service_account_tokens
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.service_forbid_removal();

-- ---------------------------------------------------------------------------------------------
-- RLS: leitura por administrador ativo da organização (e pelo global); escrita só pelo dono do schema
-- (as rotinas SECURITY DEFINER abaixo)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.service_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.service_account_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.service_account_tokens FORCE ROW LEVEL SECURITY;

CREATE POLICY service_accounts_read ON tarantula.service_accounts FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = service_accounts.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);
CREATE POLICY service_accounts_owner_read ON tarantula.service_accounts FOR SELECT USING (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_accounts'::regclass)
);
CREATE POLICY service_accounts_owner_insert ON tarantula.service_accounts FOR INSERT WITH CHECK (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_accounts'::regclass)
);
CREATE POLICY service_accounts_owner_update ON tarantula.service_accounts FOR UPDATE USING (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_accounts'::regclass)
) WITH CHECK (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_accounts'::regclass)
);

CREATE POLICY service_account_tokens_read ON tarantula.service_account_tokens FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = service_account_tokens.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        )
    )
);
CREATE POLICY service_account_tokens_owner_read ON tarantula.service_account_tokens FOR SELECT USING (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_account_tokens'::regclass)
);
CREATE POLICY service_account_tokens_owner_insert ON tarantula.service_account_tokens FOR INSERT WITH CHECK (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_account_tokens'::regclass)
);
CREATE POLICY service_account_tokens_owner_update ON tarantula.service_account_tokens FOR UPDATE USING (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_account_tokens'::regclass)
) WITH CHECK (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.service_account_tokens'::regclass)
);

REVOKE ALL ON tarantula.service_accounts, tarantula.service_account_tokens FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.service_accounts, tarantula.service_account_tokens TO tarantula_runtime;

-- A rejeição agregada de um token (`service_token.rejected`) é escrita só pela rotina abaixo, que não tem ator humano
-- quando o token é desconhecido: a política só admite o dono do schema (as rotinas SECURITY DEFINER), nunca o runtime.
CREATE POLICY audit_events_service_rejected ON tarantula.audit_events FOR INSERT WITH CHECK (
    current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    AND action = 'service_token.rejected'
    AND outcome = 'denied'
);

-- ---------------------------------------------------------------------------------------------
-- Auditoria: quem agiu por um token carrega a conta e o token em `details` (um ponto, sem editar os pontos de auditoria)
-- ---------------------------------------------------------------------------------------------

-- O token do contexto, se o `session_token_hash` do contexto (o que `auth::set_context` grava) é o hash de um token.
CREATE FUNCTION tarantula.service_token_context(p_hash bytea) RETURNS TABLE (account_id text, token_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT token.service_account_id, token.id FROM tarantula.service_account_tokens token
    WHERE token.token_hash = p_hash
$$;

CREATE FUNCTION tarantula.audit_events_service_context() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_hash text := NULLIF(current_setting('tarantula.session_token_hash', true), '');
    v_account text;
    v_token text;
BEGIN
    IF v_hash IS NOT NULL AND v_hash ~ '^[0-9a-f]{64}$' THEN
        SELECT context.account_id, context.token_id INTO v_account, v_token
        FROM tarantula.service_token_context(decode(v_hash, 'hex')) context;
        IF v_token IS NOT NULL THEN
            NEW.details := NEW.details || jsonb_build_object('service_account_id', v_account, 'token_id', v_token);
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER audit_events_service_context BEFORE INSERT ON tarantula.audit_events
    FOR EACH ROW EXECUTE FUNCTION tarantula.audit_events_service_context();

-- ---------------------------------------------------------------------------------------------
-- Rotinas
-- ---------------------------------------------------------------------------------------------

-- Quem chama e em que condição (PTA20: o contexto de organização é o da organização pedida). `p_member` exige vínculo
-- de administrador ativo numa organização ativa (criar, emitir, adotar); sem ele, o administrador global também passa
-- (revogar, reduzir, listar). Devolve o ator.
CREATE FUNCTION tarantula.service_actor(p_org text, p_member boolean) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_actor text := tarantula.current_user_id();
    v_global boolean;
    v_member boolean;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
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

-- O dono é Administrador ATIVO da organização agora (o estado "dormente" é calculado, não gravado).
CREATE FUNCTION tarantula.service_owner_active(p_org text, p_user text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_prior text := current_setting('tarantula.global_administrator', true);
    v_active boolean;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() AND NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (
        SELECT 1 FROM tarantula.users account
        JOIN tarantula.memberships membership ON membership.user_id = account.id
        WHERE account.id = p_user AND account.status = 'active'
            AND membership.organization_id = p_org AND membership.status = 'active'
            AND membership.role = 'organization_administrator'
    ) INTO v_active;
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
    RETURN v_active;
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
    RAISE;
END
$$;

-- Os escopos que dependem de grant (`collection.run`, `change.apply`) só valem se o dono tem AGORA um grant ativo do
-- tipo (qualquer escopo de ativo): o token nunca nasce com mais poder do que quem o cria. Em uso, o grant do dono
-- decide por ativo, escopo e validade (`authorization::require`).
CREATE FUNCTION tarantula.service_scopes_within_owner(p_org text, p_user text, p_scopes text[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM unnest(p_scopes) AS scope
        WHERE scope IN ('collection.run', 'change.apply')
            AND NOT EXISTS (
                SELECT 1 FROM tarantula.operator_grants grant_row
                WHERE grant_row.organization_id = p_org AND grant_row.user_id = p_user
                    AND grant_row.capability = scope AND grant_row.status = 'active'
                    AND grant_row.valid_from <= clock_timestamp() AND grant_row.valid_until > clock_timestamp()
            )
    )
$$;

CREATE FUNCTION tarantula.service_account_create(
    p_org text, p_name text, p_description text, p_role text, p_scopes text[]
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_actor text := tarantula.service_actor(p_org, true);
    v_id text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:service-accounts:' || p_org));
    IF (SELECT count(*) FROM tarantula.service_accounts account
        WHERE account.organization_id = p_org AND account.status = 'active') >= 50 THEN
        RAISE EXCEPTION 'the organization already has 50 active service accounts' USING ERRCODE = 'PTA73';
    END IF;
    IF NOT tarantula.service_scopes_within_owner(p_org, v_actor, p_scopes) THEN
        RAISE EXCEPTION 'a scope exceeds what its owner can do' USING ERRCODE = 'PTA75';
    END IF;
    INSERT INTO tarantula.service_accounts (organization_id, name, description, role, scopes, owner_user_id, created_by)
    VALUES (p_org, p_name, COALESCE(p_description, ''), p_role, p_scopes, v_actor, v_actor)
    RETURNING id INTO v_id;
    RETURN v_id;
END
$$;

-- Renomear, descrever e REDUZIR os escopos (`p_scopes` NULL = não muda). Ampliar é recusado (PTA74) aqui e pelo gatilho.
CREATE FUNCTION tarantula.service_account_narrow(
    p_org text, p_id text, p_revision bigint, p_name text, p_description text, p_scopes text[]
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_account tarantula.service_accounts%ROWTYPE;
BEGIN
    PERFORM tarantula.service_actor(p_org, false);
    SELECT * INTO v_account FROM tarantula.service_accounts account
    WHERE account.organization_id = p_org AND account.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such service account in the organization' USING ERRCODE = 'PTA70';
    END IF;
    IF v_account.status <> 'active' THEN
        RAISE EXCEPTION 'the service account is revoked' USING ERRCODE = 'PTA72';
    END IF;
    IF v_account.revision <> p_revision THEN
        RAISE EXCEPTION 'the service account changed since the revision was read' USING ERRCODE = 'PTA71';
    END IF;
    IF p_scopes IS NOT NULL AND NOT (p_scopes <@ v_account.scopes) THEN
        RAISE EXCEPTION 'the scopes only shrink' USING ERRCODE = 'PTA74';
    END IF;
    UPDATE tarantula.service_accounts SET
        name = COALESCE(p_name, name),
        description = COALESCE(p_description, description),
        scopes = COALESCE(p_scopes, scopes)
    WHERE organization_id = p_org AND id = p_id;
END
$$;

-- Revoga a conta E todos os seus tokens na mesma transação. Repetir é idempotente (devolve false, sem efeito).
CREATE FUNCTION tarantula.service_account_revoke(p_org text, p_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_actor text := tarantula.service_actor(p_org, false);
    v_status text;
BEGIN
    SELECT account.status INTO v_status FROM tarantula.service_accounts account
    WHERE account.organization_id = p_org AND account.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such service account in the organization' USING ERRCODE = 'PTA70';
    END IF;
    IF v_status = 'revoked' THEN
        RETURN false;
    END IF;
    UPDATE tarantula.service_account_tokens SET
        status = 'revoked', revoked_at = clock_timestamp(), revoked_by = v_actor, revoked_cause = 'account_revoked'
    WHERE organization_id = p_org AND service_account_id = p_id AND status = 'active';
    UPDATE tarantula.service_accounts SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE organization_id = p_org AND id = p_id;
    RETURN true;
END
$$;

-- O ator (administrador com vínculo) passa a ser o dono; revoga TODOS os tokens existentes (os novos ficam por conta de
-- quem os emitir); reavalia os escopos contra os grants do novo dono.
CREATE FUNCTION tarantula.service_account_adopt(p_org text, p_id text, p_revision bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_actor text := tarantula.service_actor(p_org, true);
    v_account tarantula.service_accounts%ROWTYPE;
BEGIN
    SELECT * INTO v_account FROM tarantula.service_accounts account
    WHERE account.organization_id = p_org AND account.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such service account in the organization' USING ERRCODE = 'PTA70';
    END IF;
    IF v_account.status <> 'active' THEN
        RAISE EXCEPTION 'the service account is revoked' USING ERRCODE = 'PTA72';
    END IF;
    IF v_account.revision <> p_revision THEN
        RAISE EXCEPTION 'the service account changed since the revision was read' USING ERRCODE = 'PTA71';
    END IF;
    IF v_account.owner_user_id = v_actor THEN
        RAISE EXCEPTION 'the actor already owns the service account' USING ERRCODE = 'PTA79';
    END IF;
    IF NOT tarantula.service_scopes_within_owner(p_org, v_actor, v_account.scopes) THEN
        RAISE EXCEPTION 'a scope exceeds what its new owner can do' USING ERRCODE = 'PTA75';
    END IF;
    UPDATE tarantula.service_account_tokens SET
        status = 'revoked', revoked_at = clock_timestamp(), revoked_by = v_actor, revoked_cause = 'adopted'
    WHERE organization_id = p_org AND service_account_id = p_id AND status = 'active';
    UPDATE tarantula.service_accounts SET owner_user_id = v_actor WHERE organization_id = p_org AND id = p_id;
END
$$;

-- Só o DONO emite (um token atua como o dono: outro administrador o emitiria com os grants que não tem; quem quer a
-- conta de outro a ADOTA). A conta, sob `FOR UPDATE`, e a organização, sob trava consultiva, decidem os limites: no
-- máximo 2 tokens ativos (não vencidos) por conta e 10 emissões por hora por organização.
CREATE FUNCTION tarantula.service_token_issue(
    p_org text, p_account text, p_hash bytea, p_hint text, p_label text, p_seconds integer
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_actor text := tarantula.service_actor(p_org, true);
    v_account tarantula.service_accounts%ROWTYPE;
    v_id text;
    v_now timestamptz := clock_timestamp();
BEGIN
    IF p_seconds IS NULL OR p_seconds < 3600 OR p_seconds > 7776000 THEN
        RAISE EXCEPTION 'the validity of a service token is from 3600 to 7776000 seconds' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_account FROM tarantula.service_accounts account
    WHERE account.organization_id = p_org AND account.id = p_account FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such service account in the organization' USING ERRCODE = 'PTA70';
    END IF;
    IF v_account.status <> 'active' THEN
        RAISE EXCEPTION 'the service account is revoked' USING ERRCODE = 'PTA72';
    END IF;
    IF v_account.owner_user_id <> v_actor THEN
        RAISE EXCEPTION 'only the owner issues tokens of a service account' USING ERRCODE = 'PTA76';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:service-token-issue:' || p_org));
    IF (SELECT count(*) FROM tarantula.service_account_tokens token
        WHERE token.service_account_id = p_account AND token.status = 'active'
            AND token.expires_at > clock_timestamp()) >= 2 THEN
        RAISE EXCEPTION 'the service account already has 2 active tokens' USING ERRCODE = 'PTA77';
    END IF;
    IF (SELECT count(*) FROM tarantula.service_account_tokens token
        WHERE token.organization_id = p_org AND token.created_at > clock_timestamp() - interval '1 hour') >= 10 THEN
        RAISE EXCEPTION 'the organization issued 10 service tokens in the last hour' USING ERRCODE = 'PTA78';
    END IF;
    INSERT INTO tarantula.service_account_tokens
        (organization_id, service_account_id, token_hash, hint, label, created_by, created_at, expires_at)
    VALUES (p_org, p_account, p_hash, p_hint, COALESCE(p_label, ''), v_actor, v_now,
        v_now + make_interval(secs => p_seconds))
    RETURNING id INTO v_id;
    RETURN v_id;
END
$$;

-- Idempotente (false quando já revogado); token de outra conta ou organização: PTA70.
CREATE FUNCTION tarantula.service_token_revoke(p_org text, p_account text, p_token text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_actor text := tarantula.service_actor(p_org, false);
    v_status text;
BEGIN
    SELECT token.status INTO v_status FROM tarantula.service_account_tokens token
    WHERE token.organization_id = p_org AND token.service_account_id = p_account AND token.id = p_token FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such service token in the account' USING ERRCODE = 'PTA70';
    END IF;
    IF v_status = 'revoked' THEN
        RETURN false;
    END IF;
    UPDATE tarantula.service_account_tokens SET
        status = 'revoked', revoked_at = clock_timestamp(), revoked_by = v_actor, revoked_cause = 'administrator'
    WHERE organization_id = p_org AND service_account_id = p_account AND id = p_token;
    RETURN true;
END
$$;

-- A ÚNICA porta de leitura por hash: o token, a conta, a organização, o dono e se ele ainda administra. Não devolve o
-- hash. Chamada sem contexto (como `resolve_session`): lê como administrador global dentro da rotina e restaura. O uso
-- (`last_used_at`) só é gravado quando o token é válido e no máximo uma vez por minuto.
CREATE FUNCTION tarantula.resolve_service_token(p_hash bytea) RETURNS TABLE (
    token_id text, token_status text, token_expired boolean, account_id text, account_status text,
    org_id text, org_status text, account_role text, account_scopes text[], owner_id text, owner_active boolean,
    account_name text, token_hint text, expires_unix bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_prior text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT token.id, token.status, token.expires_at <= clock_timestamp(), account.id, account.status,
        organization.id, organization.status, account.role, account.scopes, account.owner_user_id,
        EXISTS (
            SELECT 1 FROM tarantula.users owner_user
            JOIN tarantula.memberships membership ON membership.user_id = owner_user.id
            WHERE owner_user.id = account.owner_user_id AND owner_user.status = 'active'
                AND membership.organization_id = account.organization_id AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
        ),
        account.name, token.hint, floor(extract(epoch FROM token.expires_at))::bigint
    FROM tarantula.service_account_tokens token
    JOIN tarantula.service_accounts account
        ON account.organization_id = token.organization_id AND account.id = token.service_account_id
    JOIN tarantula.organizations organization ON organization.id = account.organization_id
    WHERE token.token_hash = p_hash;
    UPDATE tarantula.service_account_tokens token SET last_used_at = clock_timestamp()
    WHERE token.token_hash = p_hash AND token.status = 'active' AND token.expires_at > clock_timestamp()
        AND (token.last_used_at IS NULL OR token.last_used_at < clock_timestamp() - interval '1 minute')
        AND EXISTS (SELECT 1 FROM tarantula.service_accounts account
            WHERE account.organization_id = token.organization_id AND account.id = token.service_account_id
                AND account.status = 'active');
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
    RAISE;
END
$$;

-- Rejeições agregadas (nunca uma linha por tentativa: o atacante não infla a trilha). `p_token` NULL = apresentações de
-- tokens desconhecidos (sem organização nem ator); com token conhecido leva a conta, o dono como ator e a organização.
CREATE FUNCTION tarantula.service_token_rejection_audit(p_token text, p_count integer) RETURNS void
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
    VALUES (v_account.owner_user_id, v_account.organization_id, 'service_token.rejected', 'denied',
        gen_random_uuid()::text,
        CASE WHEN p_token IS NULL THEN jsonb_build_object('rejected_count', least(p_count, 1000000))
             ELSE jsonb_build_object('rejected_count', least(p_count, 1000000),
                 'service_account_id', v_account.id, 'token_id', p_token) END);
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior, ''), true);
    RAISE;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- What a token reads that a session read before: the catalog of device models and the AGENTs of the organization
-- ---------------------------------------------------------------------------------------------

-- `runtime_session_context_matches()` (0023) is the second lock behind `authorization::require`: the context of the
-- transaction must be a LIVE SESSION of that person. A service token is not a session, so the two reads a token
-- legitimately makes through it (the installation-wide catalog of device models, which a collection names, and the
-- AGENTs of the organization) answered "not found" to it. Those two, and only those two, accept the context of a VALID
-- token too: the hash of the context is that of an active, unexpired token of an active account whose OWNER is the
-- person of the context, still an active administrator of the organization, never a global one. Everything else that
-- asks `runtime_session_context_matches()` (sessions, profile, password, instance, recovery, notifications of the
-- installation) is untouched, so a token still reaches none of it even if a handler forgot to close the route.
CREATE FUNCTION tarantula.service_token_context_matches() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT NOT tarantula.is_global_administrator()
        AND EXISTS (
            SELECT 1 FROM tarantula.service_account_tokens token
            JOIN tarantula.service_accounts account
                ON account.organization_id = token.organization_id AND account.id = token.service_account_id
            WHERE token.token_hash = decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
                AND token.status = 'active' AND token.expires_at > clock_timestamp()
                AND account.status = 'active'
                AND account.owner_user_id = tarantula.current_user_id()
                AND (tarantula.current_organization_id() IS NULL
                    OR tarantula.current_organization_id() = account.organization_id)
                AND EXISTS (
                    SELECT 1 FROM tarantula.users owner_user
                    JOIN tarantula.memberships membership ON membership.user_id = owner_user.id
                    WHERE owner_user.id = account.owner_user_id AND owner_user.status = 'active'
                        AND membership.organization_id = account.organization_id AND membership.status = 'active'
                        AND membership.role = 'organization_administrator'
                )
        )
$$;

CREATE FUNCTION tarantula.runtime_live_context_matches() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT tarantula.runtime_session_context_matches() OR tarantula.service_token_context_matches()
$$;

DROP POLICY device_models_read ON tarantula.device_models;
CREATE POLICY device_models_read ON tarantula.device_models FOR SELECT TO tarantula_runtime
    USING (tarantula.runtime_live_context_matches());
DROP POLICY device_model_maturity_read ON tarantula.device_model_maturity;
CREATE POLICY device_model_maturity_read ON tarantula.device_model_maturity FOR SELECT TO tarantula_runtime
    USING (tarantula.runtime_live_context_matches());
DROP POLICY device_model_evidence_read ON tarantula.device_model_evidence;
CREATE POLICY device_model_evidence_read ON tarantula.device_model_evidence FOR SELECT TO tarantula_runtime
    USING (tarantula.runtime_live_context_matches());

-- Same body as 0061, one call changed (nobody else replaced it).
CREATE OR REPLACE FUNCTION tarantula.agent_admin_access(target_organization_id text, require_administrator boolean)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT target_organization_id IS NOT NULL
       AND tarantula.runtime_live_context_matches()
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

REVOKE ALL ON FUNCTION
    tarantula.service_scopes_valid(text, text[]),
    tarantula.service_token_context(bytea),
    tarantula.service_token_context_matches(),
    tarantula.runtime_live_context_matches(),
    tarantula.service_actor(text, boolean),
    tarantula.service_owner_active(text, text),
    tarantula.service_scopes_within_owner(text, text, text[]),
    tarantula.service_account_create(text, text, text, text, text[]),
    tarantula.service_account_narrow(text, text, bigint, text, text, text[]),
    tarantula.service_account_revoke(text, text),
    tarantula.service_account_adopt(text, text, bigint),
    tarantula.service_token_issue(text, text, bytea, text, text, integer),
    tarantula.service_token_revoke(text, text, text),
    tarantula.resolve_service_token(bytea),
    tarantula.service_token_rejection_audit(text, integer)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    tarantula.service_token_context(bytea),
    tarantula.service_token_context_matches(),
    tarantula.runtime_live_context_matches(),
    tarantula.service_actor(text, boolean),
    tarantula.service_owner_active(text, text),
    tarantula.service_account_create(text, text, text, text, text[]),
    tarantula.service_account_narrow(text, text, bigint, text, text, text[]),
    tarantula.service_account_revoke(text, text),
    tarantula.service_account_adopt(text, text, bigint),
    tarantula.service_token_issue(text, text, bytea, text, text, integer),
    tarantula.service_token_revoke(text, text, text),
    tarantula.resolve_service_token(bytea),
    tarantula.service_token_rejection_audit(text, integer)
TO tarantula_runtime;
