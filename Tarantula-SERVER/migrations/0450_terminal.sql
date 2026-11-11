-- 05-T7 (CONTRATO-OND-05; DEC-020/021/022/026/038/071/074/105/118/126 #4/131): o terminal remoto no SERVER, v1
-- SOMENTE LEITURA.
--
--   * `terminal_settings`: por organizacao (sem linha = padroes): Telnet do terminal e gravacao DESLIGADOS, inatividade
--     ate 10 min, duracao ate 4 h (reduzir e permitido; ampliar nao: o teto e do codigo e da tabela).
--   * `terminal_read_credentials` (H1): ate 2 credenciais SOMENTE-LEITURA por ativo, com a DECLARACAO do administrador
--     (autor e instante). O SERVER nao consegue verificar o privilegio no equipamento: a barreira e a declaracao
--     auditada, a DISJUNCAO de `asset_credentials` (gatilho nas DUAS tabelas, para o runtime e para o dono) e a recusa
--     do AGENT. Declaracao nunca muda no lugar: trocar e apagar e declarar de novo.
--   * `terminal_sessions` (maquina de estados em duas camadas: a condicao do UPDATE e `terminal_sessions_guard`),
--     `terminal_tickets` (so o SHA-256; 60 s; uso unico), `terminal_session_events` (append-only) e
--     `terminal_authorizations` (a linha IMUTAVEL que a rotina de emissao grava e que o assinador assina: H5 tambem na
--     leitura). O runtime so le; toda escrita passa por rotina SECURITY DEFINER com `search_path` fixo, `REVOKE ... FROM
--     PUBLIC` e contexto de organizacao (`PTA20`).
--   * `terminal_session_check`: a rotina UNICA de revalidacao (usuario, vinculo, organizacao, sessao web, grant, ativo,
--     AGENT, chaves do Telnet, credencial de leitura, chave de host, inatividade e duracao). O rele a chama a cada <= 10 s.
--   * O gatilho em `assets` (Pergunta 15a): mudar `management_ip` desliga `asset_transport_policy.telnet_enabled` do
--     ativo (a credencial iria a um IP novo; Telnet nao tem ancora de chave de host). Vale tambem para a coleta Telnet.
--
-- Estados: `pending -> connecting -> active -> closed`; `pending -> expired`; `connecting -> refused | closed`. Finais:
-- `closed`, `refused`, `expired` (nada muda depois). `mode` tem `CHECK (mode = 'read')`: a escrita e o T7-W, fora da v1.

-- ---------------------------------------------------------------------------------------------
-- Configuracao da organizacao
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.terminal_settings (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations (id),
    telnet_enabled boolean NOT NULL DEFAULT false,
    recording_enabled boolean NOT NULL DEFAULT false,
    idle_seconds integer NOT NULL DEFAULT 600 CHECK (idle_seconds BETWEEN 60 AND 600),
    max_seconds integer NOT NULL DEFAULT 14400 CHECK (max_seconds BETWEEN 300 AND 14400),
    -- Sem linha = revisao 1; a linha gravada comeca em 2 (como a politica de transporte): o If-Match da primeira escrita e "1".
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION tarantula.terminal_settings_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.organization_id <> OLD.organization_id OR NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'the terminal settings revision only advances by one' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER terminal_settings_guard BEFORE UPDATE ON tarantula.terminal_settings
    FOR EACH ROW EXECUTE FUNCTION tarantula.terminal_settings_guard();

-- ---------------------------------------------------------------------------------------------
-- Credenciais de leitura (H1)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.terminal_read_credentials (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    credential_id text NOT NULL,
    priority smallint NOT NULL CHECK (priority BETWEEN 1 AND 2),
    -- A DECLARACAO: "este usuario do equipamento so tem privilegio de leitura". Autor e instante; nunca editada.
    declared_by text NOT NULL REFERENCES tarantula.users (id),
    declared_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, asset_id, credential_id),
    UNIQUE (organization_id, asset_id, priority),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, credential_id) REFERENCES tarantula.credential_profiles (organization_id, id)
);
CREATE INDEX terminal_read_credentials_by_credential ON tarantula.terminal_read_credentials (organization_id, credential_id);

-- Finalidade `asset`, tipo de terminal, perfil vivo e DISJUNCAO de `asset_credentials` do mesmo ativo. SECURITY DEFINER com
-- o contexto global: a decisao nao depende do que o chamador enxerga (RLS escondendo a outra tabela abriria a recusa).
CREATE FUNCTION tarantula.terminal_read_credentials_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_ok boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT profile.purpose = 'asset' AND profile.kind IN ('ssh_password', 'ssh_key', 'telnet_password')
    INTO v_ok
    FROM tarantula.credential_profiles profile
    WHERE profile.organization_id = NEW.organization_id AND profile.id = NEW.credential_id
        AND profile.deleted_at IS NULL
    FOR SHARE;
    IF v_ok IS NOT TRUE THEN
        RAISE EXCEPTION 'terminal_read_credentials: not_a_terminal_credential' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM tarantula.asset_credentials link
               WHERE link.organization_id = NEW.organization_id AND link.asset_id = NEW.asset_id
                   AND link.credential_id = NEW.credential_id) THEN
        RAISE EXCEPTION 'terminal_read_credentials: credential_not_disjoint' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;
CREATE TRIGGER terminal_read_credentials_guard BEFORE INSERT OR UPDATE ON tarantula.terminal_read_credentials
    FOR EACH ROW EXECUTE FUNCTION tarantula.terminal_read_credentials_guard();

-- O simetrico em `asset_credentials` (as da coleta e das mudancas da OND-04): o perfil que o ativo ja usa como credencial
-- de leitura do terminal nao entra tambem nas da coleta/escrita.
CREATE FUNCTION tarantula.asset_credentials_terminal_disjoint() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_clash boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (SELECT 1 FROM tarantula.terminal_read_credentials terminal
                   WHERE terminal.organization_id = NEW.organization_id AND terminal.asset_id = NEW.asset_id
                       AND terminal.credential_id = NEW.credential_id)
    INTO v_clash;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF v_clash THEN
        RAISE EXCEPTION 'terminal_read_credentials: credential_not_disjoint' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_credentials_terminal_disjoint BEFORE INSERT OR UPDATE OF organization_id, asset_id, credential_id
    ON tarantula.asset_credentials
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_credentials_terminal_disjoint();

-- ---------------------------------------------------------------------------------------------
-- Sessoes, tickets, eventos e autorizacoes
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.terminal_sessions (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    asset_id text NOT NULL,
    user_id text NOT NULL REFERENCES tarantula.users (id),
    -- A sessao web a que o ticket esta preso (SHA-256 do portador, o mesmo de `sessions.token_hash`).
    web_session_hash bytea NOT NULL CHECK (octet_length(web_session_hash) = 32),
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities (agent_instance_id),
    grant_id text NOT NULL REFERENCES tarantula.operator_grants (id),
    -- v1: SO LEITURA (o T7-W relaxa por migracao propria, com a revisao do Senior).
    mode text NOT NULL DEFAULT 'read' CHECK (mode = 'read'),
    transport text NOT NULL CHECK (transport IN ('ssh', 'telnet')),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 500 AND reason !~ '[[:cntrl:]]'),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'connecting', 'active', 'closed', 'refused', 'expired')),
    close_reason text CHECK (close_reason IN (
        'user_closed', 'idle_timeout', 'max_duration', 'grant_revoked', 'membership_revoked', 'user_suspended',
        'organization_suspended', 'session_revoked', 'asset_unavailable', 'admin_terminated', 'agent_lost',
        'server_restart', 'server_shutdown', 'device_closed', 'device_unreachable', 'authentication_failed',
        'host_key_unapproved', 'credential_unavailable', 'login_flow_missing', 'agent_busy', 'time_unproven',
        'refused_scope', 'output_limit', 'input_limit', 'slow_consumer', 'recording_failed', 'recording_limit',
        'protocol_error')),
    credential_id text NOT NULL,
    idle_seconds integer NOT NULL CHECK (idle_seconds BETWEEN 60 AND 600),
    max_seconds integer NOT NULL CHECK (max_seconds BETWEEN 1 AND 14400),
    cols integer NOT NULL CHECK (cols BETWEEN 20 AND 500),
    rows integer NOT NULL CHECK (rows BETWEEN 5 AND 200),
    bytes_in bigint NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out bigint NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    -- Decidida na ABERTURA (a mudanca da politica nao altera sessao em curso).
    recording boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    connected_at timestamptz,
    opened_at timestamptz,
    last_input_at timestamptz,
    ended_at timestamptz,
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    CONSTRAINT terminal_sessions_final_shape CHECK (
        (state IN ('closed', 'refused', 'expired')) = (ended_at IS NOT NULL)
        AND (state IN ('closed', 'refused')) = (close_reason IS NOT NULL)),
    CONSTRAINT terminal_sessions_opened_shape CHECK ((state IN ('active')) <= (opened_at IS NOT NULL))
);
CREATE INDEX terminal_sessions_by_user ON tarantula.terminal_sessions (organization_id, user_id, created_at DESC);
CREATE INDEX terminal_sessions_by_asset ON tarantula.terminal_sessions (organization_id, asset_id, created_at DESC);
CREATE INDEX terminal_sessions_live ON tarantula.terminal_sessions (organization_id, state)
    WHERE state IN ('pending', 'connecting', 'active');
CREATE INDEX terminal_sessions_live_by_agent ON tarantula.terminal_sessions (agent_instance_id)
    WHERE state IN ('connecting', 'active');

CREATE TABLE tarantula.terminal_tickets (
    token_sha256 bytea PRIMARY KEY CHECK (octet_length(token_sha256) = 32),
    organization_id text NOT NULL,
    session_id bytea NOT NULL UNIQUE,
    user_id text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    FOREIGN KEY (organization_id, session_id) REFERENCES tarantula.terminal_sessions (organization_id, id),
    CONSTRAINT terminal_tickets_window CHECK (expires_at > created_at AND expires_at <= created_at + interval '60 seconds')
);

CREATE TABLE tarantula.terminal_session_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL,
    session_id bytea NOT NULL,
    event text NOT NULL CHECK (event IN ('created', 'connecting', 'active', 'closed', 'refused', 'expired')),
    code text,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, session_id) REFERENCES tarantula.terminal_sessions (organization_id, id)
);
CREATE INDEX terminal_session_events_by_session ON tarantula.terminal_session_events (organization_id, session_id, id);

-- H5 tambem na leitura: o que o SERVER assina e a LINHA que a rotina de emissao grava (recalculada, imutavel); o assinador
-- nunca monta o corpo a partir de entrada do chamador.
CREATE TABLE tarantula.terminal_authorizations (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    organization_id text NOT NULL,
    session_id bytea NOT NULL UNIQUE,
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities (agent_instance_id),
    asset_id text NOT NULL,
    user_id text NOT NULL REFERENCES tarantula.users (id),
    mode text NOT NULL CHECK (mode = 'read'),
    transport text NOT NULL CHECK (transport IN ('ssh', 'telnet')),
    host text NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253),
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    credential_id text NOT NULL,
    idle_seconds integer NOT NULL,
    max_seconds integer NOT NULL CHECK (max_seconds > 0),
    issued_at timestamptz NOT NULL,
    not_before timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    FOREIGN KEY (organization_id, session_id) REFERENCES tarantula.terminal_sessions (organization_id, id),
    -- A janela de INICIO (MAX_TERMINAL_START_SECONDS = 120).
    CONSTRAINT terminal_authorizations_window CHECK (
        not_before >= issued_at AND valid_until > not_before AND valid_until <= issued_at + interval '120 seconds')
);

-- ---------------------------------------------------------------------------------------------
-- Guardas
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.terminal_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    -- So a purga (que levanta a marca) apaga; nada do historico e reescrito.
    IF TG_OP = 'DELETE' AND current_setting('tarantula.terminal_purge', true) IS NOT DISTINCT FROM 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'the terminal history is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER terminal_session_events_immutable BEFORE UPDATE OR DELETE ON tarantula.terminal_session_events
    FOR EACH ROW EXECUTE FUNCTION tarantula.terminal_history_guard();
CREATE TRIGGER terminal_session_events_no_truncate BEFORE TRUNCATE ON tarantula.terminal_session_events
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.terminal_history_guard();
CREATE TRIGGER terminal_authorizations_immutable BEFORE UPDATE OR DELETE ON tarantula.terminal_authorizations
    FOR EACH ROW EXECUTE FUNCTION tarantula.terminal_history_guard();
CREATE TRIGGER terminal_authorizations_no_truncate BEFORE TRUNCATE ON tarantula.terminal_authorizations
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.terminal_history_guard();
CREATE TRIGGER terminal_tickets_no_truncate BEFORE TRUNCATE ON tarantula.terminal_tickets
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.terminal_history_guard();
CREATE TRIGGER terminal_sessions_no_truncate BEFORE TRUNCATE ON tarantula.terminal_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.terminal_history_guard();

-- Um ticket so muda ao ser usado (uma vez); nunca e apagado a nao ser pela purga.
CREATE FUNCTION tarantula.terminal_tickets_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_setting('tarantula.terminal_purge', true) IS NOT DISTINCT FROM 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'a terminal ticket is never deleted' USING ERRCODE = '42501';
    END IF;
    IF NEW.token_sha256 <> OLD.token_sha256 OR NEW.organization_id <> OLD.organization_id
        OR NEW.session_id <> OLD.session_id OR NEW.user_id <> OLD.user_id
        OR NEW.created_at <> OLD.created_at OR NEW.expires_at <> OLD.expires_at THEN
        RAISE EXCEPTION 'a terminal ticket is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.used_at IS NOT NULL OR NEW.used_at IS NULL THEN
        RAISE EXCEPTION 'a terminal ticket is used exactly once' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER terminal_tickets_guard BEFORE UPDATE OR DELETE ON tarantula.terminal_tickets
    FOR EACH ROW EXECUTE FUNCTION tarantula.terminal_tickets_guard();

-- A maquina de estados (segunda camada: a primeira e a condicao do UPDATE das rotinas).
CREATE FUNCTION tarantula.terminal_sessions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NEW.bytes_in <> 0 OR NEW.bytes_out <> 0 OR NEW.close_reason IS NOT NULL
            OR NEW.ended_at IS NOT NULL OR NEW.opened_at IS NOT NULL OR NEW.connected_at IS NOT NULL THEN
            RAISE EXCEPTION 'a terminal session is born pending' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF current_setting('tarantula.terminal_purge', true) IS NOT DISTINCT FROM 'on'
            AND OLD.state IN ('closed', 'refused', 'expired') THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'a terminal session is never deleted' USING ERRCODE = '42501';
    END IF;
    -- Final: nada muda depois (instante, motivo, contagens e modo incluidos).
    IF OLD.state IN ('closed', 'refused', 'expired') THEN
        RAISE EXCEPTION 'a final terminal session never changes' USING ERRCODE = '42501';
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.asset_id <> OLD.asset_id
        OR NEW.user_id <> OLD.user_id OR NEW.web_session_hash <> OLD.web_session_hash
        OR NEW.agent_instance_id <> OLD.agent_instance_id OR NEW.grant_id <> OLD.grant_id OR NEW.mode <> OLD.mode
        OR NEW.transport <> OLD.transport OR NEW.reason <> OLD.reason OR NEW.credential_id <> OLD.credential_id
        OR NEW.idle_seconds <> OLD.idle_seconds OR NEW.max_seconds <> OLD.max_seconds OR NEW.cols <> OLD.cols
        OR NEW.rows <> OLD.rows OR NEW.recording <> OLD.recording OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the scope of a terminal session never changes' USING ERRCODE = '42501';
    END IF;
    IF NEW.state <> OLD.state AND NOT ((OLD.state, NEW.state) IN (
        ('pending', 'connecting'), ('pending', 'expired'), ('connecting', 'active'), ('connecting', 'refused'),
        ('connecting', 'closed'), ('active', 'closed'))) THEN
        RAISE EXCEPTION 'this terminal session transition is not allowed' USING ERRCODE = '42501';
    END IF;
    IF NEW.bytes_in < OLD.bytes_in OR NEW.bytes_out < OLD.bytes_out THEN
        RAISE EXCEPTION 'the byte counts of a terminal session never recede' USING ERRCODE = '42501';
    END IF;
    NEW.revision := OLD.revision + 1;
    RETURN NEW;
END
$$;
CREATE TRIGGER terminal_sessions_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.terminal_sessions
    FOR EACH ROW EXECUTE FUNCTION tarantula.terminal_sessions_guard();

-- ---------------------------------------------------------------------------------------------
-- RLS e permissoes (o runtime so LE as sessoes; toda escrita e de rotina)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.terminal_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.terminal_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY terminal_settings_read ON tarantula.terminal_settings FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY terminal_settings_insert ON tarantula.terminal_settings FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY terminal_settings_update ON tarantula.terminal_settings FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));

ALTER TABLE tarantula.terminal_read_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.terminal_read_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY terminal_read_credentials_read ON tarantula.terminal_read_credentials FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY terminal_read_credentials_insert ON tarantula.terminal_read_credentials FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id) AND declared_by = tarantula.current_user_id());
CREATE POLICY terminal_read_credentials_delete ON tarantula.terminal_read_credentials FOR DELETE
    USING (tarantula.is_organization_administrator(organization_id));

ALTER TABLE tarantula.terminal_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.terminal_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY terminal_sessions_scope ON tarantula.terminal_sessions
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
ALTER TABLE tarantula.terminal_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.terminal_tickets FORCE ROW LEVEL SECURITY;
CREATE POLICY terminal_tickets_scope ON tarantula.terminal_tickets
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
ALTER TABLE tarantula.terminal_session_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.terminal_session_events FORCE ROW LEVEL SECURITY;
CREATE POLICY terminal_session_events_scope ON tarantula.terminal_session_events
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
ALTER TABLE tarantula.terminal_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.terminal_authorizations FORCE ROW LEVEL SECURITY;
CREATE POLICY terminal_authorizations_scope ON tarantula.terminal_authorizations
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());

REVOKE ALL ON tarantula.terminal_settings, tarantula.terminal_read_credentials, tarantula.terminal_sessions,
    tarantula.terminal_tickets, tarantula.terminal_session_events, tarantula.terminal_authorizations
    FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.terminal_settings, tarantula.terminal_read_credentials, tarantula.terminal_sessions,
    tarantula.terminal_session_events TO tarantula_runtime;
GRANT INSERT (organization_id, telnet_enabled, recording_enabled, idle_seconds, max_seconds, updated_by)
    ON tarantula.terminal_settings TO tarantula_runtime;
GRANT UPDATE (telnet_enabled, recording_enabled, idle_seconds, max_seconds, revision, updated_by, updated_at)
    ON tarantula.terminal_settings TO tarantula_runtime;
GRANT INSERT (organization_id, asset_id, credential_id, priority, declared_by) ON tarantula.terminal_read_credentials
    TO tarantula_runtime;
GRANT DELETE ON tarantula.terminal_read_credentials TO tarantula_runtime;

-- O que o SISTEMA registra (ninguem agiu: o rele fechou, o AGENT recusou, o supervisor subiu): ids, codigos e contagens,
-- NUNCA teclas, saida, comando ou credencial (DEC-105).
CREATE POLICY audit_events_terminal_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND action IN ('terminal.session_opened', 'terminal.session_closed', 'terminal.session_refused',
                       'terminal.ticket_rejected')
        AND outcome IN ('accepted', 'completed', 'denied')
    );

-- A URL publica para o `Origin` do WebSocket (antes de qualquer autenticacao): so as rotinas do dono a leem (a politica de
-- leitura de `instance_settings` exige sessao viva; esta e de papel).
CREATE POLICY instance_settings_terminal_origin ON tarantula.instance_settings FOR SELECT
    USING (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.instance_settings'::regclass)
        AND current_setting('tarantula.terminal_origin', true) IS NOT DISTINCT FROM 'on'
    );

CREATE FUNCTION tarantula.terminal_public_url() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_url text;
BEGIN
    PERFORM set_config('tarantula.terminal_origin', 'on', true);
    SELECT settings.public_url INTO v_url FROM tarantula.instance_settings settings WHERE settings.singleton;
    PERFORM set_config('tarantula.terminal_origin', '', true);
    RETURN v_url;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Rotinas
-- ---------------------------------------------------------------------------------------------

-- Os fatos que o terminal precisa de um ativo, UMA conta para o pedido, a disponibilidade e a emissao: o AGENT que o serve
-- (um so), a credencial de leitura vigente do tipo do transporte, a chave de host aprovada (SSH) e as chaves do Telnet.
CREATE FUNCTION tarantula.terminal_facts(p_org text, p_asset text, p_transport text)
RETURNS TABLE (r_found boolean, r_eligible boolean, r_host text, r_agents integer, r_agent bytea,
               r_credential text, r_host_key boolean, r_telnet_org boolean, r_telnet_asset boolean,
               r_telnet_terminal boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_asset tarantula.assets%ROWTYPE;
    v_agents bytea[];
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_transport NOT IN ('ssh', 'telnet') THEN
        RAISE EXCEPTION 'invalid terminal request' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO v_asset FROM tarantula.assets asset
    WHERE asset.organization_id = p_org AND asset.id = p_asset AND asset.deleted_at IS NULL;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN QUERY SELECT false, false, NULL::text, 0, NULL::bytea, NULL::text, false, false, false, false;
        RETURN;
    END IF;
    SELECT array_agg(DISTINCT schedule.agent_instance_id) INTO v_agents
    FROM tarantula.agent_status_schedules schedule
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = schedule.agent_instance_id
    JOIN tarantula.agent_organization_bindings binding
        ON binding.agent_instance_id = schedule.agent_instance_id AND binding.organization_id = schedule.organization_id
    WHERE schedule.organization_id = p_org AND schedule.asset_id = p_asset AND schedule.status = 'active'
        AND schedule.expires_at > clock_timestamp() AND identity.status = 'active' AND binding.status = 'active';
    RETURN QUERY SELECT
        true,
        v_asset.status IN ('active', 'maintenance') AND v_asset.management_ip IS NOT NULL,
        v_asset.management_ip,
        COALESCE(cardinality(v_agents), 0),
        CASE WHEN cardinality(v_agents) = 1 THEN v_agents[1] END,
        (SELECT link.credential_id
         FROM tarantula.terminal_read_credentials link
         JOIN tarantula.credential_profiles profile
             ON profile.organization_id = link.organization_id AND profile.id = link.credential_id
         WHERE link.organization_id = p_org AND link.asset_id = p_asset
             AND profile.deleted_at IS NULL AND profile.purpose = 'asset'
             AND (profile.expires_at IS NULL OR profile.expires_at > clock_timestamp())
             AND profile.kind = ANY (CASE p_transport WHEN 'ssh' THEN ARRAY['ssh_password', 'ssh_key']
                                                      ELSE ARRAY['telnet_password'] END)
         ORDER BY link.priority LIMIT 1),
        EXISTS (SELECT 1 FROM tarantula.asset_host_keys key
                WHERE key.organization_id = p_org AND key.asset_id = p_asset AND key.state = 'approved'),
        COALESCE((SELECT policy.telnet_enabled FROM tarantula.organization_transport_policy policy
                  WHERE policy.organization_id = p_org), false),
        COALESCE((SELECT policy.telnet_enabled FROM tarantula.asset_transport_policy policy
                  WHERE policy.organization_id = p_org AND policy.asset_id = p_asset), false),
        COALESCE((SELECT settings.telnet_enabled FROM tarantula.terminal_settings settings
                  WHERE settings.organization_id = p_org), false);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Cria a sessao `pending` e o ticket (so o SHA-256), SOB TRAVA da organizacao: os limites (por usuario, ativo, AGENT,
-- organizacao, `pending` e pedidos por minuto) sao contados aqui, de modo que a corrida do N+1-esimo pedido nao passa.
-- O grant, o vinculo, a sessao web e os fatos sao conferidos DE NOVO (o chamador e so um chamador).
CREATE FUNCTION tarantula.terminal_session_create(
    p_org text, p_asset text, p_id bytea, p_ticket_hash bytea, p_agent bytea, p_transport text, p_reason text,
    p_grant text, p_cols integer, p_rows integer, p_recording_available boolean)
RETURNS TABLE (r_credential text, r_idle integer, r_max integer, r_recording boolean, r_expires_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_user text := tarantula.current_user_id();
    v_now timestamptz := clock_timestamp();
    v_web bytea;
    v_role text;
    v_status text;
    v_grant tarantula.operator_grants%ROWTYPE;
    v_asset tarantula.assets%ROWTYPE;
    v_settings tarantula.terminal_settings%ROWTYPE;
    v_facts record;
    v_idle integer;
    v_max integer;
    v_recording boolean;
    v_count integer;
    v_expires timestamptz := v_now + interval '60 seconds';
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_id IS NULL OR octet_length(p_id) <> 16 OR p_ticket_hash IS NULL OR octet_length(p_ticket_hash) <> 32
        OR p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_transport NOT IN ('ssh', 'telnet')
        OR p_cols NOT BETWEEN 20 AND 500 OR p_rows NOT BETWEEN 5 AND 200 THEN
        RAISE EXCEPTION 'invalid terminal request' USING ERRCODE = '22023';
    END IF;
    IF v_user IS NULL OR NOT tarantula.runtime_session_context_matches() THEN
        RAISE EXCEPTION 'terminal: session' USING ERRCODE = 'PTT01';
    END IF;
    v_web := decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex');
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    -- Serializa os pedidos da organizacao: a contagem e a insercao sao um so passo.
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:terminal:' || p_org, 0));
    SELECT organization.status, membership.role INTO v_status, v_role
    FROM tarantula.organizations organization
    LEFT JOIN tarantula.memberships membership ON membership.organization_id = organization.id
        AND membership.user_id = v_user AND membership.status = 'active'
    WHERE organization.id = p_org;
    IF v_status IS DISTINCT FROM 'active' OR v_role IS NULL OR v_role NOT IN ('operator', 'organization_administrator') THEN
        RAISE EXCEPTION 'terminal: membership' USING ERRCODE = 'PTT01';
    END IF;
    SELECT * INTO v_asset FROM tarantula.assets asset
    WHERE asset.organization_id = p_org AND asset.id = p_asset AND asset.deleted_at IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'terminal: asset' USING ERRCODE = 'PTT01';
    END IF;
    IF v_asset.status NOT IN ('active', 'maintenance') OR v_asset.management_ip IS NULL THEN
        RAISE EXCEPTION 'terminal: not_eligible' USING ERRCODE = 'PTT01';
    END IF;
    -- O grant `terminal.open` do usuario, vigente e cobrindo o ativo, TRAVADO ate o fim (a revogacao espera).
    SELECT * INTO v_grant FROM tarantula.operator_grants grant_row
    WHERE grant_row.id = p_grant AND grant_row.organization_id = p_org AND grant_row.user_id = v_user
        AND grant_row.capability = 'terminal.open' AND grant_row.status = 'active'
        AND grant_row.valid_from <= v_now AND grant_row.valid_until > v_now
        AND (grant_row.scope_kind = 'organization'
             OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id = v_asset.site_id)
             OR (grant_row.scope_kind = 'tag' AND v_asset.tags ? grant_row.scope_tag)
             OR (grant_row.scope_kind = 'asset' AND grant_row.scope_asset_id = v_asset.id))
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'terminal: grant' USING ERRCODE = 'PTT01';
    END IF;
    SELECT * INTO v_facts FROM tarantula.terminal_facts(p_org, p_asset, p_transport);
    IF v_facts.r_agents = 0 THEN
        RAISE EXCEPTION 'terminal: asset_not_served' USING ERRCODE = 'PTT01';
    ELSIF v_facts.r_agents > 1 THEN
        RAISE EXCEPTION 'terminal: asset_agent_ambiguous' USING ERRCODE = 'PTT01';
    ELSIF v_facts.r_agent <> p_agent THEN
        RAISE EXCEPTION 'terminal: agent_changed' USING ERRCODE = 'PTT01';
    END IF;
    IF p_transport = 'telnet' AND NOT (v_facts.r_telnet_org AND v_facts.r_telnet_asset AND v_facts.r_telnet_terminal) THEN
        RAISE EXCEPTION 'terminal: telnet_not_allowed' USING ERRCODE = 'PTT01';
    END IF;
    IF v_facts.r_credential IS NULL THEN
        RAISE EXCEPTION 'terminal: no_read_credential' USING ERRCODE = 'PTT01';
    END IF;
    IF p_transport = 'ssh' AND NOT v_facts.r_host_key THEN
        RAISE EXCEPTION 'terminal: host_key_unapproved' USING ERRCODE = 'PTT01';
    END IF;
    SELECT * INTO v_settings FROM tarantula.terminal_settings settings WHERE settings.organization_id = p_org;
    v_idle := COALESCE(v_settings.idle_seconds, 600);
    -- NUNCA passa da validade restante do grant (L7).
    v_max := LEAST(COALESCE(v_settings.max_seconds, 14400), 14400, floor(extract(epoch FROM v_grant.valid_until - v_now))::integer);
    IF v_max < 1 THEN
        RAISE EXCEPTION 'terminal: grant' USING ERRCODE = 'PTT01';
    END IF;
    v_recording := COALESCE(v_settings.recording_enabled, false);
    IF v_recording AND NOT p_recording_available THEN
        RAISE EXCEPTION 'terminal: recording_unavailable' USING ERRCODE = 'PTT01';
    END IF;

    -- Um ticket nao usado e vencido deixa de contar (o varredor e este).
    WITH gone AS (
        UPDATE tarantula.terminal_sessions session
        SET state = 'expired', ended_at = v_now
        WHERE session.organization_id = p_org AND session.state = 'pending'
            AND EXISTS (SELECT 1 FROM tarantula.terminal_tickets ticket
                        WHERE ticket.session_id = session.id AND ticket.used_at IS NULL AND ticket.expires_at <= v_now)
        RETURNING session.id)
    INSERT INTO tarantula.terminal_session_events (organization_id, session_id, event)
    SELECT p_org, gone.id, 'expired' FROM gone;

    SELECT count(*) INTO v_count FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.user_id = v_user AND session.created_at > v_now - interval '1 minute';
    IF v_count >= 10 THEN
        RAISE EXCEPTION 'terminal: limit tickets' USING ERRCODE = 'PTT01';
    END IF;
    SELECT count(*) INTO v_count FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.user_id = v_user AND session.state = 'pending';
    IF v_count >= 5 THEN
        RAISE EXCEPTION 'terminal: limit pending' USING ERRCODE = 'PTT01';
    END IF;
    SELECT count(*) INTO v_count FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.user_id = v_user AND session.state IN ('connecting', 'active');
    IF v_count >= 3 THEN
        RAISE EXCEPTION 'terminal: limit user' USING ERRCODE = 'PTT01';
    END IF;
    SELECT count(*) INTO v_count FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.asset_id = p_asset AND session.state IN ('connecting', 'active');
    IF v_count >= 2 THEN
        RAISE EXCEPTION 'terminal: limit asset' USING ERRCODE = 'PTT01';
    END IF;
    SELECT count(*) INTO v_count FROM tarantula.terminal_sessions session
    WHERE session.agent_instance_id = p_agent AND session.state IN ('connecting', 'active');
    IF v_count >= 32 THEN
        RAISE EXCEPTION 'terminal: limit agent' USING ERRCODE = 'PTT01';
    END IF;
    SELECT count(*) INTO v_count FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.state IN ('connecting', 'active');
    IF v_count >= 20 THEN
        RAISE EXCEPTION 'terminal: limit organization' USING ERRCODE = 'PTT01';
    END IF;

    INSERT INTO tarantula.terminal_sessions (id, organization_id, asset_id, user_id, web_session_hash, agent_instance_id,
        grant_id, transport, reason, credential_id, idle_seconds, max_seconds, cols, rows, recording, created_at)
    VALUES (p_id, p_org, p_asset, v_user, v_web, p_agent, p_grant, p_transport, p_reason,
        v_facts.r_credential, v_idle, v_max, p_cols, p_rows, v_recording, v_now);
    INSERT INTO tarantula.terminal_tickets (token_sha256, organization_id, session_id, user_id, created_at, expires_at)
    VALUES (p_ticket_hash, p_org, p_id, v_user, v_now, v_expires);
    INSERT INTO tarantula.terminal_session_events (organization_id, session_id, event) VALUES (p_org, p_id, 'created');
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN QUERY SELECT v_facts.r_credential, v_idle, v_max, v_recording, floor(extract(epoch FROM v_expires))::bigint;
END
$$;

-- O ticket: o resgate e ATOMICO (a linha e travada, o segundo resgate espera e ve `used`). Fica consumido mesmo que a
-- abertura falhe depois. Sem contexto de organizacao (a conexao ainda nao e de ninguem): o ticket e a capacidade, e o
-- resultado leva a organizacao que o contexto das proximas rotinas usa. Um ticket vencido ou ja usado deixa UMA linha de
-- auditoria por organizacao, motivo e minuto (o ataque de repeticao nao inunda a trilha).
CREATE FUNCTION tarantula.terminal_ticket_consume(p_hash bytea)
RETURNS TABLE (r_outcome text, r_session bytea, r_org text, r_user text, r_asset text, r_agent bytea, r_transport text,
               r_idle integer, r_max integer, r_recording boolean, r_cols integer, r_rows integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_now timestamptz := clock_timestamp();
    v_ticket tarantula.terminal_tickets%ROWTYPE;
    v_session tarantula.terminal_sessions%ROWTYPE;
    v_outcome text;
    v_busy boolean;
BEGIN
    IF p_hash IS NULL OR octet_length(p_hash) <> 32 THEN
        RAISE EXCEPTION 'invalid ticket' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO v_ticket FROM tarantula.terminal_tickets ticket WHERE ticket.token_sha256 = p_hash FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN QUERY SELECT 'unknown'::text, NULL::bytea, NULL::text, NULL::text, NULL::text, NULL::bytea, NULL::text,
                            NULL::integer, NULL::integer, NULL::boolean, NULL::integer, NULL::integer;
        RETURN;
    END IF;
    IF v_ticket.used_at IS NOT NULL THEN
        v_outcome := 'used';
    ELSIF v_ticket.expires_at <= v_now THEN
        v_outcome := 'expired';
    ELSE
        UPDATE tarantula.terminal_tickets SET used_at = v_now WHERE token_sha256 = p_hash;
        -- The limits of LIVE sessions are the ones that matter when a session BECOMES live: counted here too, under the
        -- lock of the organization (a person may hold several `pending` tickets, and redeeming them is what opens).
        PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:terminal:' || v_ticket.organization_id, 0));
        UPDATE tarantula.terminal_sessions SET state = 'connecting', connected_at = v_now
        WHERE id = v_ticket.session_id AND organization_id = v_ticket.organization_id AND state = 'pending'
        RETURNING * INTO v_session;
        IF FOUND THEN
            INSERT INTO tarantula.terminal_session_events (organization_id, session_id, event)
            VALUES (v_session.organization_id, v_session.id, 'connecting');
            SELECT (SELECT count(*) FROM tarantula.terminal_sessions other
                    WHERE other.organization_id = v_session.organization_id AND other.user_id = v_session.user_id
                        AND other.id <> v_session.id AND other.state IN ('connecting', 'active')) >= 3
                OR (SELECT count(*) FROM tarantula.terminal_sessions other
                    WHERE other.organization_id = v_session.organization_id AND other.asset_id = v_session.asset_id
                        AND other.id <> v_session.id AND other.state IN ('connecting', 'active')) >= 2
                OR (SELECT count(*) FROM tarantula.terminal_sessions other
                    WHERE other.agent_instance_id = v_session.agent_instance_id
                        AND other.id <> v_session.id AND other.state IN ('connecting', 'active')) >= 32
                OR (SELECT count(*) FROM tarantula.terminal_sessions other
                    WHERE other.organization_id = v_session.organization_id
                        AND other.id <> v_session.id AND other.state IN ('connecting', 'active')) >= 20
            INTO v_busy;
            IF v_busy THEN
                UPDATE tarantula.terminal_sessions SET state = 'refused', close_reason = 'agent_busy', ended_at = v_now
                WHERE id = v_session.id AND organization_id = v_session.organization_id;
                INSERT INTO tarantula.terminal_session_events (organization_id, session_id, event, code)
                VALUES (v_session.organization_id, v_session.id, 'refused', 'agent_busy');
                INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
                VALUES (NULL, v_session.organization_id, 'terminal.session_refused', 'denied', gen_random_uuid()::text,
                        jsonb_build_object('terminal_session_id', encode(v_session.id, 'hex'), 'asset_id', v_session.asset_id,
                                           'user_id', v_session.user_id, 'close_reason', 'agent_busy', 'limit_scope', 'live'));
                v_outcome := 'busy';
            ELSE
                v_outcome := 'ok';
            END IF;
        ELSE
            -- O ticket e valido mas a sessao ja nao e `pending` (encerrada antes de ser aberta): consumido, recusado.
            v_outcome := 'expired';
        END IF;
    END IF;
    IF v_outcome NOT IN ('ok', 'busy') AND NOT EXISTS (
        SELECT 1 FROM tarantula.audit_events event
        WHERE event.action = 'terminal.ticket_rejected' AND event.organization_id = v_ticket.organization_id
            AND event.details ->> 'reason' = v_outcome AND event.occurred_at > v_now - interval '1 minute') THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, v_ticket.organization_id, 'terminal.ticket_rejected', 'denied', gen_random_uuid()::text,
                jsonb_build_object('reason', v_outcome, 'terminal_session_id', encode(v_ticket.session_id, 'hex')));
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF v_outcome = 'ok' THEN
        RETURN QUERY SELECT v_outcome, v_session.id, v_session.organization_id, v_session.user_id, v_session.asset_id,
                            v_session.agent_instance_id, v_session.transport, v_session.idle_seconds,
                            v_session.max_seconds, v_session.recording, v_session.cols, v_session.rows;
    ELSE
        RETURN QUERY SELECT v_outcome, NULL::bytea, NULL::text, NULL::text, NULL::text, NULL::bytea, NULL::text,
                            NULL::integer, NULL::integer, NULL::boolean, NULL::integer, NULL::integer;
    END IF;
END
$$;

-- A rotina UNICA de revalidacao: `NULL` (segue) ou o `close_reason`. Ordem fixa: usuario, vinculo, organizacao, sessao web,
-- grant, ativo, AGENT, chaves do Telnet, credencial de leitura, chave de host, inatividade, duracao.
CREATE FUNCTION tarantula.terminal_session_check(p_org text, p_session bytea) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_now timestamptz := clock_timestamp();
    v_session tarantula.terminal_sessions%ROWTYPE;
    v_user_status text;
    v_org_status text;
    v_role text;
    v_asset tarantula.assets%ROWTYPE;
    v_facts record;
    v_reason text;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO v_session FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.id = p_session;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RAISE EXCEPTION 'terminal: unknown_session' USING ERRCODE = 'PTT01';
    END IF;
    v_reason := CASE
        WHEN v_session.state IN ('closed', 'refused') THEN v_session.close_reason
        WHEN v_session.state = 'expired' THEN 'user_closed' END;
    IF v_reason IS NULL AND v_session.state IN ('pending', 'connecting', 'active') THEN
        SELECT account.status INTO v_user_status FROM tarantula.users account WHERE account.id = v_session.user_id;
        SELECT organization.status, membership.role INTO v_org_status, v_role
        FROM tarantula.organizations organization
        LEFT JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            AND membership.user_id = v_session.user_id AND membership.status = 'active'
        WHERE organization.id = p_org;
        SELECT * INTO v_asset FROM tarantula.assets asset
        WHERE asset.organization_id = p_org AND asset.id = v_session.asset_id;
        SELECT * INTO v_facts FROM tarantula.terminal_facts(p_org, v_session.asset_id, v_session.transport);
        v_reason := CASE
            WHEN v_user_status IS DISTINCT FROM 'active' THEN 'user_suspended'
            WHEN v_role IS NULL OR v_role NOT IN ('operator', 'organization_administrator') THEN 'membership_revoked'
            WHEN v_org_status IS DISTINCT FROM 'active' THEN 'organization_suspended'
            WHEN NOT EXISTS (SELECT 1 FROM tarantula.sessions web
                             WHERE web.token_hash = v_session.web_session_hash AND web.revoked_at IS NULL
                                 AND web.expires_at > v_now AND web.last_activity_at > v_now - interval '15 minutes')
                THEN 'session_revoked'
            WHEN NOT EXISTS (SELECT 1 FROM tarantula.operator_grants grant_row
                             WHERE grant_row.id = v_session.grant_id AND grant_row.organization_id = p_org
                                 AND grant_row.user_id = v_session.user_id AND grant_row.capability = 'terminal.open'
                                 AND grant_row.status = 'active' AND grant_row.valid_from <= v_now
                                 AND grant_row.valid_until > v_now
                                 AND (grant_row.scope_kind = 'organization'
                                      OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id = v_asset.site_id)
                                      OR (grant_row.scope_kind = 'tag' AND v_asset.tags ? grant_row.scope_tag)
                                      OR (grant_row.scope_kind = 'asset' AND grant_row.scope_asset_id = v_asset.id)))
                THEN 'grant_revoked'
            WHEN v_asset.id IS NULL OR v_asset.deleted_at IS NOT NULL OR v_asset.status NOT IN ('active', 'maintenance')
                OR v_asset.management_ip IS NULL OR v_facts.r_agents <> 1
                OR v_facts.r_agent IS DISTINCT FROM v_session.agent_instance_id THEN 'asset_unavailable'
            WHEN v_session.transport = 'telnet'
                AND NOT (v_facts.r_telnet_org AND v_facts.r_telnet_asset AND v_facts.r_telnet_terminal) THEN 'refused_scope'
            WHEN NOT EXISTS (SELECT 1 FROM tarantula.terminal_read_credentials link
                             JOIN tarantula.credential_profiles profile
                                 ON profile.organization_id = link.organization_id AND profile.id = link.credential_id
                             WHERE link.organization_id = p_org AND link.asset_id = v_session.asset_id
                                 AND link.credential_id = v_session.credential_id AND profile.deleted_at IS NULL
                                 AND profile.purpose = 'asset'
                                 AND (profile.expires_at IS NULL OR profile.expires_at > v_now))
                THEN 'credential_unavailable'
            WHEN v_session.transport = 'ssh' AND NOT v_facts.r_host_key THEN 'host_key_unapproved'
            WHEN v_session.state = 'active'
                AND v_now - COALESCE(v_session.last_input_at, v_session.opened_at) > make_interval(secs => v_session.idle_seconds)
                THEN 'idle_timeout'
            WHEN v_session.state = 'active'
                AND v_now - v_session.opened_at > make_interval(secs => v_session.max_seconds) THEN 'max_duration'
            END;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_reason;
END
$$;

-- Emite a autorizacao: recalcula (a mesma rotina de revalidacao), grava a LINHA imutavel e a devolve; o SERVER assina o que
-- esta nela e nada mais (H5). A janela e a de INICIO (120 s); a duracao assinada nunca passa da validade restante do grant.
CREATE FUNCTION tarantula.terminal_authorization_prepare(p_org text, p_session bytea)
RETURNS TABLE (r_refusal text, r_id bytea, r_agent bytea, r_asset text, r_user text, r_transport text, r_host text,
               r_port integer, r_credential text, r_idle integer, r_max integer, r_issued bigint, r_not_before bigint,
               r_valid_until bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_now timestamptz := clock_timestamp();
    v_session tarantula.terminal_sessions%ROWTYPE;
    v_asset tarantula.assets%ROWTYPE;
    v_refusal text;
    v_remaining integer;
    v_max integer;
    v_id bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    v_until timestamptz := v_now + interval '120 seconds';
    v_port integer;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO v_session FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.id = p_session FOR UPDATE;
    IF NOT FOUND OR v_session.state <> 'connecting' THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RAISE EXCEPTION 'terminal: state' USING ERRCODE = 'PTT01';
    END IF;
    -- The grant is held for the transaction: a revocation that is in progress (it holds the row) makes the emission WAIT for
    -- it and then see it, so the revocation wins over the opening and the signed authorization is never for a revoked grant.
    PERFORM 1 FROM tarantula.operator_grants grant_row WHERE grant_row.id = v_session.grant_id FOR SHARE;
    v_refusal := tarantula.terminal_session_check(p_org, p_session);
    IF v_refusal IS NOT NULL THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN QUERY SELECT v_refusal, NULL::bytea, NULL::bytea, NULL::text, NULL::text, NULL::text, NULL::text,
                            NULL::integer, NULL::text, NULL::integer, NULL::integer, NULL::bigint, NULL::bigint, NULL::bigint;
        RETURN;
    END IF;
    SELECT * INTO v_asset FROM tarantula.assets asset WHERE asset.organization_id = p_org AND asset.id = v_session.asset_id;
    SELECT floor(extract(epoch FROM grant_row.valid_until - v_now))::integer INTO v_remaining
    FROM tarantula.operator_grants grant_row WHERE grant_row.id = v_session.grant_id;
    v_max := LEAST(v_session.max_seconds, COALESCE(v_remaining, 0));
    IF v_max < 1 THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN QUERY SELECT 'grant_revoked'::text, NULL::bytea, NULL::bytea, NULL::text, NULL::text, NULL::text,
                            NULL::text, NULL::integer, NULL::text, NULL::integer, NULL::integer, NULL::bigint,
                            NULL::bigint, NULL::bigint;
        RETURN;
    END IF;
    -- A porta e a do transporte (nunca do usuario).
    v_port := CASE v_session.transport WHEN 'ssh' THEN 22 ELSE 23 END;
    INSERT INTO tarantula.terminal_authorizations (id, organization_id, session_id, agent_instance_id, asset_id, user_id,
        mode, transport, host, port, credential_id, idle_seconds, max_seconds, issued_at, not_before, valid_until)
    VALUES (v_id, p_org, p_session, v_session.agent_instance_id, v_session.asset_id, v_session.user_id, 'read',
        v_session.transport, v_asset.management_ip, v_port, v_session.credential_id, v_session.idle_seconds, v_max,
        v_now, v_now, v_until);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN QUERY SELECT NULL::text, v_id, v_session.agent_instance_id, v_session.asset_id, v_session.user_id,
                        v_session.transport, v_asset.management_ip, v_port, v_session.credential_id,
                        v_session.idle_seconds, v_max, floor(extract(epoch FROM v_now))::bigint,
                        floor(extract(epoch FROM v_now))::bigint, floor(extract(epoch FROM v_until))::bigint;
END
$$;

-- A transicao (primeira camada; a segunda e o gatilho). Idempotente em estado final: devolve o estado em que a sessao ja
-- estava. A abertura e o encerramento sao AUDITADOS aqui (a abertura ANTES de fluir dado: o rele so envia `ready` depois).
CREATE FUNCTION tarantula.terminal_session_transition(
    p_org text, p_session bytea, p_to text, p_reason text, p_bytes_in bigint, p_bytes_out bigint)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_now timestamptz := clock_timestamp();
    v_session tarantula.terminal_sessions%ROWTYPE;
    v_new tarantula.terminal_sessions%ROWTYPE;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_to NOT IN ('active', 'closed', 'refused', 'expired') OR p_bytes_in < 0 OR p_bytes_out < 0
        OR (p_to IN ('closed', 'refused') AND p_reason IS NULL) OR (p_to IN ('active', 'expired') AND p_reason IS NOT NULL) THEN
        RAISE EXCEPTION 'invalid terminal transition' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO v_session FROM tarantula.terminal_sessions session
    WHERE session.organization_id = p_org AND session.id = p_session FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RAISE EXCEPTION 'terminal: unknown_session' USING ERRCODE = 'PTT01';
    END IF;
    IF v_session.state IN ('closed', 'refused', 'expired') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN v_session.state;
    END IF;
    -- Pedido de fechar uma sessao que ainda nao abriu: `connecting` fecha como `closed`; `pending` so expira.
    UPDATE tarantula.terminal_sessions SET
        state = p_to,
        close_reason = CASE WHEN p_to IN ('closed', 'refused') THEN p_reason END,
        opened_at = CASE WHEN p_to = 'active' THEN v_now ELSE opened_at END,
        ended_at = CASE WHEN p_to IN ('closed', 'refused', 'expired') THEN v_now END,
        bytes_in = GREATEST(bytes_in, p_bytes_in),
        bytes_out = GREATEST(bytes_out, p_bytes_out)
    WHERE organization_id = p_org AND id = p_session
    RETURNING * INTO v_new;
    INSERT INTO tarantula.terminal_session_events (organization_id, session_id, event, code)
    VALUES (p_org, p_session, p_to, p_reason);
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    SELECT CASE WHEN p_to = 'active' THEN v_new.user_id END, p_org,
           CASE p_to WHEN 'active' THEN 'terminal.session_opened' WHEN 'closed' THEN 'terminal.session_closed'
                     ELSE 'terminal.session_refused' END,
           CASE p_to WHEN 'active' THEN 'accepted' WHEN 'closed' THEN 'completed' ELSE 'denied' END,
           gen_random_uuid()::text,
           jsonb_strip_nulls(jsonb_build_object(
               'terminal_session_id', encode(p_session, 'hex'), 'asset_id', v_new.asset_id, 'user_id', v_new.user_id,
               'mode', v_new.mode, 'transport', v_new.transport, 'recording', v_new.recording,
               'close_reason', p_reason,
               'duration_seconds', CASE WHEN p_to = 'closed' AND v_new.opened_at IS NOT NULL
                                        THEN floor(extract(epoch FROM v_new.ended_at - v_new.opened_at))::bigint END,
               'bytes_in', CASE WHEN p_to = 'closed' THEN v_new.bytes_in END,
               'bytes_out', CASE WHEN p_to = 'closed' THEN v_new.bytes_out END))
    WHERE p_to <> 'expired';
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_new.state;
END
$$;

-- A entrada do usuario renova a atividade (a sessao do terminal e a sessao web, esta no maximo 1 vez por minuto:
-- Pergunta 16). A SAIDA nunca renova.
CREATE FUNCTION tarantula.terminal_session_activity(p_org text, p_session bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_session tarantula.terminal_sessions%ROWTYPE;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.terminal_sessions SET last_input_at = clock_timestamp()
    WHERE organization_id = p_org AND id = p_session AND state = 'active'
    RETURNING * INTO v_session;
    IF FOUND THEN
        UPDATE tarantula.sessions SET last_activity_at = clock_timestamp()
        WHERE token_hash = v_session.web_session_hash AND revoked_at IS NULL
            AND last_activity_at < clock_timestamp() - interval '1 minute';
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Ao subir: toda sessao `connecting`/`active` ficou sem rele (o processo morreu) e fecha com `server_restart`, item a item
-- (um item ruim nao para o lote: LICOES 8). Sem contexto de organizacao: o supervisor e do SERVER.
CREATE FUNCTION tarantula.terminal_close_orphans() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_org text := current_setting('tarantula.organization_id', true);
    v_row record;
    v_closed integer := 0;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR v_row IN SELECT session.organization_id, session.id FROM tarantula.terminal_sessions session
                 WHERE session.state IN ('connecting', 'active') ORDER BY session.created_at LOOP
        BEGIN
            PERFORM set_config('tarantula.organization_id', v_row.organization_id, true);
            PERFORM tarantula.terminal_session_transition(v_row.organization_id, v_row.id, 'closed', 'server_restart', 0, 0);
            v_closed := v_closed + 1;
        EXCEPTION WHEN OTHERS THEN
            CONTINUE;
        END;
    END LOOP;
    PERFORM set_config('tarantula.organization_id', COALESCE(prior_org, ''), true);
    -- O ticket nao usado e vencido: a sessao `pending` expira.
    UPDATE tarantula.terminal_sessions session SET state = 'expired', ended_at = clock_timestamp()
    WHERE session.state = 'pending' AND EXISTS (
        SELECT 1 FROM tarantula.terminal_tickets ticket
        WHERE ticket.session_id = session.id AND ticket.used_at IS NULL AND ticket.expires_at <= clock_timestamp());
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_closed;
END
$$;

-- Retencao: ticket 24 h, metadados da sessao 365 d (Pergunta 17), item a item.
CREATE FUNCTION tarantula.terminal_purge() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_purge text := current_setting('tarantula.terminal_purge', true);
    v_row record;
    v_purged integer := 0;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM set_config('tarantula.terminal_purge', 'on', true);
    FOR v_row IN SELECT session.organization_id, session.id FROM tarantula.terminal_sessions session
                 WHERE session.state IN ('closed', 'refused', 'expired') AND session.ended_at < clock_timestamp() - interval '365 days'
                 ORDER BY session.ended_at LIMIT 500 LOOP
        BEGIN
            DELETE FROM tarantula.terminal_tickets WHERE organization_id = v_row.organization_id AND session_id = v_row.id;
            DELETE FROM tarantula.terminal_authorizations WHERE organization_id = v_row.organization_id AND session_id = v_row.id;
            DELETE FROM tarantula.terminal_session_events WHERE organization_id = v_row.organization_id AND session_id = v_row.id;
            DELETE FROM tarantula.terminal_sessions WHERE organization_id = v_row.organization_id AND id = v_row.id;
            v_purged := v_purged + 1;
        EXCEPTION WHEN OTHERS THEN
            CONTINUE;
        END;
    END LOOP;
    DELETE FROM tarantula.terminal_tickets WHERE created_at < clock_timestamp() - interval '24 hours'
        AND session_id NOT IN (SELECT id FROM tarantula.terminal_sessions WHERE state IN ('pending', 'connecting', 'active'));
    PERFORM set_config('tarantula.terminal_purge', COALESCE(prior_purge, ''), true);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_purged;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- O gatilho em `assets` (Pergunta 15a): mudar o endereco de gestao desliga o Telnet do ativo
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.assets_terminal_telnet_off() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.asset_transport_policy policy
    SET telnet_enabled = false, revision = policy.revision + 1, updated_at = clock_timestamp()
    WHERE policy.organization_id = NEW.organization_id AND policy.asset_id = NEW.id AND policy.telnet_enabled;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;
CREATE TRIGGER assets_terminal_telnet_off AFTER UPDATE OF management_ip ON tarantula.assets
    FOR EACH ROW WHEN (NEW.management_ip IS DISTINCT FROM OLD.management_ip AND NEW.deleted_at IS NULL)
    EXECUTE FUNCTION tarantula.assets_terminal_telnet_off();

REVOKE ALL ON FUNCTION
    tarantula.terminal_read_credentials_guard(), tarantula.asset_credentials_terminal_disjoint(),
    tarantula.terminal_public_url(), tarantula.terminal_facts(text, text, text),
    tarantula.terminal_session_create(text, text, bytea, bytea, bytea, text, text, text, integer, integer, boolean),
    tarantula.terminal_ticket_consume(bytea), tarantula.terminal_session_check(text, bytea),
    tarantula.terminal_authorization_prepare(text, bytea),
    tarantula.terminal_session_transition(text, bytea, text, text, bigint, bigint),
    tarantula.terminal_session_activity(text, bytea), tarantula.terminal_close_orphans(), tarantula.terminal_purge(),
    tarantula.assets_terminal_telnet_off()
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    tarantula.terminal_public_url(), tarantula.terminal_facts(text, text, text),
    tarantula.terminal_session_create(text, text, bytea, bytea, bytea, text, text, text, integer, integer, boolean),
    tarantula.terminal_ticket_consume(bytea), tarantula.terminal_session_check(text, bytea),
    tarantula.terminal_authorization_prepare(text, bytea),
    tarantula.terminal_session_transition(text, bytea, text, text, bigint, bigint),
    tarantula.terminal_session_activity(text, bytea), tarantula.terminal_close_orphans(), tarantula.terminal_purge()
TO tarantula_runtime;
