-- 05-T7, revisao do Senior (CONTRATO-OND-05): correcoes da 0450/0452, que sao imutaveis (checksum).
--
--   * A1 (ALTO): a declaracao de leitura fica PRESA a `revision` e `secret_revision` do perfil no instante em que o
--     administrador a fez (com TOTP). Trocar o usuario ou o segredo do perfil sem TOTP deixa de ser um caminho para
--     trocar o que a sessao de leitura faz: `terminal_facts` (selecao) e `terminal_session_check` conferem a igualdade e a
--     sessao viva encerra com `credential_unavailable`. Redeclarar (com TOTP) e o caminho de volta.
--   * A2: os dois gatilhos de disjuncao TRAVAM (advisory por organizacao e perfil) antes do EXISTS, e a disjuncao e POR
--     ORGANIZACAO (um perfil usado em `asset_credentials` de QUALQUER ativo da organizacao nao pode ser declarado de leitura
--     e vice-versa: contas compartilhadas, p. ex. TACACS). `terminal_facts` e `terminal_session_check` conferem tambem.
--   * M-1: a contagem do limite de 32 sessoes por AGENT (que atravessa organizacoes) passa a ser feita sob uma trava por
--     AGENT, sempre DEPOIS da trava da organizacao.
--   * M-2: `purge_deleted_assets` (0171) ignora o ativo que tem sessao de terminal (e os outros com FK sem ON DELETE que
--     ainda abortavam o lote: portas, topologia, mudancas, autorizacoes de escrita); um ativo com historico nao impede a
--     purga dos outros.
--   * Baixos: o gatilho que desliga o Telnet ao mudar o endereco de gestao passa a AUDITAR e vale tambem para ativo
--     excluido; a sessao grava o identificador (HMAC de rotulo) da chave de gravacao, para diagnosticar rotacao.


-- ---------------------------------------------------------------------------------------------
-- A1: a declaracao presa a revisao do perfil. Colunas novas, preenchidas pelo gatilho na insercao (o chamador nao as diz).
-- Linhas ja existentes: a revisao ATUAL do perfil (a declaracao feita ate aqui vale para o que o perfil e agora).
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.terminal_read_credentials
    ADD COLUMN declared_revision bigint,
    ADD COLUMN declared_secret_revision bigint;
ALTER TABLE tarantula.terminal_read_credentials DISABLE TRIGGER terminal_read_credentials_guard;
UPDATE tarantula.terminal_read_credentials link
SET declared_revision = profile.revision, declared_secret_revision = profile.secret_revision
FROM tarantula.credential_profiles profile
WHERE profile.organization_id = link.organization_id AND profile.id = link.credential_id;
ALTER TABLE tarantula.terminal_read_credentials ENABLE TRIGGER terminal_read_credentials_guard;
ALTER TABLE tarantula.terminal_read_credentials
    ALTER COLUMN declared_revision SET NOT NULL,
    ALTER COLUMN declared_secret_revision SET NOT NULL,
    ADD CONSTRAINT terminal_read_credentials_declared_revisions
        CHECK (declared_revision > 0 AND declared_secret_revision > 0);

-- O identificador da chave mestra de gravacao com que a sessao foi gravada (rotacao: uma gravacao que nao abre com a chave
-- de hoje diz de que chave era). Nunca a chave: so o HMAC de um rotulo, 8 bytes em hexadecimal.
ALTER TABLE tarantula.terminal_sessions
    ADD COLUMN recording_key_id text CHECK (recording_key_id IS NULL OR recording_key_id ~ '^[0-9a-f]{16}$');

-- A2 + A1: gatilho do lado do terminal. A trava e a MESMA do gatilho do outro lado, tomada antes do EXISTS: duas transacoes
-- que declaram/vinculam o mesmo perfil nas duas listas se serializam e a segunda ve a primeira.

CREATE OR REPLACE FUNCTION tarantula.terminal_read_credentials_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_ok boolean;
    v_revision bigint;
    v_secret_revision bigint;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:terminal-disjoint:' || NEW.organization_id || ':' || NEW.credential_id, 0));
    SELECT profile.purpose = 'asset' AND profile.kind IN ('ssh_password', 'ssh_key', 'telnet_password'),
           profile.revision, profile.secret_revision
    INTO v_ok, v_revision, v_secret_revision
    FROM tarantula.credential_profiles profile
    WHERE profile.organization_id = NEW.organization_id AND profile.id = NEW.credential_id
        AND profile.deleted_at IS NULL
    FOR SHARE;
    IF v_ok IS NOT TRUE THEN
        RAISE EXCEPTION 'terminal_read_credentials: not_a_terminal_credential' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM tarantula.asset_credentials link
               WHERE link.organization_id = NEW.organization_id AND link.credential_id = NEW.credential_id) THEN
        RAISE EXCEPTION 'terminal_read_credentials: credential_not_disjoint' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'INSERT' THEN
        -- A declaracao e deste estado do perfil (usuario e segredo): o gatilho a prende, ninguem a diz.
        NEW.declared_revision := v_revision;
        NEW.declared_secret_revision := v_secret_revision;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.asset_credentials_terminal_disjoint() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_clash boolean;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:terminal-disjoint:' || NEW.organization_id || ':' || NEW.credential_id, 0));
    SELECT EXISTS (SELECT 1 FROM tarantula.terminal_read_credentials terminal
                   WHERE terminal.organization_id = NEW.organization_id AND terminal.credential_id = NEW.credential_id)
    INTO v_clash;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF v_clash THEN
        RAISE EXCEPTION 'terminal_read_credentials: credential_not_disjoint' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;


-- recording_key_id e escopo da sessao: nunca muda depois do nascimento (a segunda camada da maquina de estados).

CREATE OR REPLACE FUNCTION tarantula.terminal_sessions_guard() RETURNS trigger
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
        OR NEW.rows <> OLD.rows OR NEW.recording <> OLD.recording OR NEW.created_at <> OLD.created_at
        OR NEW.recording_key_id IS DISTINCT FROM OLD.recording_key_id THEN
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


-- ---------------------------------------------------------------------------------------------
-- terminal_facts: a credencial de leitura so vale se a declaracao e deste estado do perfil (A1) e se o perfil nao e
-- tambem de coleta/escrita em NENHUM ativo da organizacao (A2).
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.terminal_facts(p_org text, p_asset text, p_transport text)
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
             AND link.declared_revision = profile.revision AND link.declared_secret_revision = profile.secret_revision
             AND NOT EXISTS (SELECT 1 FROM tarantula.asset_credentials shared
                             WHERE shared.organization_id = link.organization_id AND shared.credential_id = link.credential_id)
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


-- ---------------------------------------------------------------------------------------------
-- terminal_session_create: M-1 (trava por AGENT, depois da da organizacao) e o identificador da chave de gravacao. A
-- assinatura muda (o ultimo parametro passa de boolean a text): a antiga sai.
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.terminal_session_create(text, text, bytea, bytea, bytea, text, text, text, integer, integer, boolean);

CREATE FUNCTION tarantula.terminal_session_create(
    p_org text, p_asset text, p_id bytea, p_ticket_hash bytea, p_agent bytea, p_transport text, p_reason text,
    p_grant text, p_cols integer, p_rows integer, p_recording_key_id text)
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
        OR p_cols NOT BETWEEN 20 AND 500 OR p_rows NOT BETWEEN 5 AND 200
        OR (p_recording_key_id IS NOT NULL AND p_recording_key_id !~ '^[0-9a-f]{16}$') THEN
        RAISE EXCEPTION 'invalid terminal request' USING ERRCODE = '22023';
    END IF;
    IF v_user IS NULL OR NOT tarantula.runtime_session_context_matches() THEN
        RAISE EXCEPTION 'terminal: session' USING ERRCODE = 'PTT01';
    END IF;
    v_web := decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex');
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    -- Serializa os pedidos da organizacao: a contagem e a insercao sao um so passo.
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:terminal:' || p_org, 0));
    -- M-1: the limit per AGENT crosses organizations (an AGENT may serve several), so it is counted under the lock of the
    -- AGENT too; always AFTER the lock of the organization (one order, no deadlock).
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:terminal-agent:' || encode(p_agent, 'hex'), 0));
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
    IF v_recording AND p_recording_key_id IS NULL THEN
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
        grant_id, transport, reason, credential_id, idle_seconds, max_seconds, cols, rows, recording, created_at,
        recording_key_id)
    VALUES (p_id, p_org, p_asset, v_user, v_web, p_agent, p_grant, p_transport, p_reason,
        v_facts.r_credential, v_idle, v_max, p_cols, p_rows, v_recording, v_now,
        CASE WHEN v_recording THEN p_recording_key_id END);
    INSERT INTO tarantula.terminal_tickets (token_sha256, organization_id, session_id, user_id, created_at, expires_at)
    VALUES (p_ticket_hash, p_org, p_id, v_user, v_now, v_expires);
    INSERT INTO tarantula.terminal_session_events (organization_id, session_id, event) VALUES (p_org, p_id, 'created');
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN QUERY SELECT v_facts.r_credential, v_idle, v_max, v_recording, floor(extract(epoch FROM v_expires))::bigint;
END
$$;


-- terminal_ticket_consume: M-1, a mesma trava por AGENT na contagem que o resgate refaz.

CREATE OR REPLACE FUNCTION tarantula.terminal_ticket_consume(p_hash bytea)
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
    v_agent bytea;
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
        SELECT session.agent_instance_id INTO v_agent FROM tarantula.terminal_sessions session
        WHERE session.id = v_ticket.session_id AND session.organization_id = v_ticket.organization_id;
        PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:terminal-agent:' || encode(v_agent, 'hex'), 0));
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


-- terminal_session_check: A1 e A2 tambem na revalidacao (a sessao viva encerra com `credential_unavailable`).

CREATE OR REPLACE FUNCTION tarantula.terminal_session_check(p_org text, p_session bytea) RETURNS text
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
                                 AND link.declared_revision = profile.revision
                                 AND link.declared_secret_revision = profile.secret_revision
                                 AND NOT EXISTS (SELECT 1 FROM tarantula.asset_credentials shared
                                                 WHERE shared.organization_id = link.organization_id
                                                     AND shared.credential_id = link.credential_id)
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


-- ---------------------------------------------------------------------------------------------
-- O gatilho em `assets`: audita (o administrador ve o motivo do interruptor desligado) e vale tambem para ativo excluido
-- (restaurar um ativo nao pode devolver o Telnet ligado a um endereco novo).
-- ---------------------------------------------------------------------------------------------

DROP TRIGGER assets_terminal_telnet_off ON tarantula.assets;

CREATE POLICY audit_events_terminal_telnet_off ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND action = 'transport_policy.asset_telnet_disabled'
        AND outcome = 'completed'
    );

CREATE OR REPLACE FUNCTION tarantula.assets_terminal_telnet_off() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    WITH switched AS (
        UPDATE tarantula.asset_transport_policy policy
        SET telnet_enabled = false, revision = policy.revision + 1, updated_at = clock_timestamp()
        WHERE policy.organization_id = NEW.organization_id AND policy.asset_id = NEW.id AND policy.telnet_enabled
        RETURNING policy.revision)
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    SELECT tarantula.current_user_id(), NEW.organization_id, 'transport_policy.asset_telnet_disabled', 'completed',
           gen_random_uuid()::text,
           jsonb_build_object('asset_id', NEW.id, 'transport', 'telnet', 'reason', 'management_address_changed',
                              'revision', switched.revision)
    FROM switched;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NEW;
END
$$;
CREATE TRIGGER assets_terminal_telnet_off AFTER UPDATE OF management_ip ON tarantula.assets
    FOR EACH ROW WHEN (NEW.management_ip IS DISTINCT FROM OLD.management_ip)
    EXECUTE FUNCTION tarantula.assets_terminal_telnet_off();


-- ---------------------------------------------------------------------------------------------
-- M-2: a purga dos ativos excluidos (0171) ignora o ativo que tem historico que referencia sem cascata. Antes um ativo com
-- sessao de terminal (e, igual, com verificacao de portas, topologia, mudancas ou autorizacoes de escrita) abortava o lote
-- inteiro por violacao de FK. Corpo e privilegios da 0171 mantidos; so os NOT EXISTS sao novos. Os chamadores
-- (`assets::purge_deleted_assets` e a purga agendada) nao mudam. `tests/terminal.rs` confere que TODA tabela com FK sem
-- cascata para `assets` aparece na rotina (uma tabela nova de outra onda faz o teste falhar em vez de abortar o lote).
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.purge_deleted_assets(batch_size integer DEFAULT 500) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    retention_days integer;
    cutoff timestamptz;
    candidate record;
    organizations text[] := '{}';
    assets text[] := '{}';
    purged bigint := 0;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid purge batch size' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT settings.asset_purge_after_days INTO retention_days
    FROM tarantula.inventory_settings settings WHERE settings.singleton;
    IF retention_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    -- A fixed number of seconds: calendar days would shift with the session time zone.
    cutoff := clock_timestamp() - make_interval(secs => retention_days::double precision * 86400);

    -- An asset with configuration history (collections, versions, projection, facts, artifacts or
    -- upload tickets) stays: those rows reference it without cascade and leave only by retention
    -- (03-T16). Skipping it keeps one such asset from failing the purge of every other one. The
    -- assets of a suspended organization stay too: it takes no destructive work (DEC-067). 0451: the same for the assets
    -- that terminal sessions, port checks, topology and changes (with their authorizations) still reference.
    FOR candidate IN
        SELECT asset.organization_id, asset.id
        FROM tarantula.assets asset
        WHERE asset.deleted_at IS NOT NULL AND asset.deleted_at <= cutoff
            AND EXISTS (SELECT 1 FROM tarantula.organizations owner_organization
                WHERE owner_organization.id = asset.organization_id AND owner_organization.status = 'active')
            AND NOT EXISTS (SELECT 1 FROM tarantula.asset_configuration_state kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_collections kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.asset_facts kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_artifacts kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.artifact_upload_tickets kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.terminal_sessions kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.port_checks kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.topology_nodes kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id OR kept.bound_asset_id = asset.id OR kept.suggested_asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.topology_observations kept
                WHERE kept.organization_id = asset.organization_id AND (kept.reporter_asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.topology_binding_refusals kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.changes kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.change_previews kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.change_cycle_blocks kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id))
            AND NOT EXISTS (SELECT 1 FROM tarantula.write_authorizations kept
                WHERE kept.organization_id = asset.organization_id AND (kept.asset_id = asset.id))
        ORDER BY asset.deleted_at, asset.id
        LIMIT batch_size
        FOR UPDATE OF asset SKIP LOCKED
    LOOP
        organizations := organizations || candidate.organization_id;
        assets := assets || candidate.id;
    END LOOP;

    IF cardinality(assets) > 0 THEN
        DELETE FROM tarantula.agent_status_schedules schedule
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE schedule.organization_id = picked.organization_id AND schedule.asset_id = picked.asset_id;
        DELETE FROM tarantula.agent_asset_status_events status_event
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE status_event.organization_id = picked.organization_id AND status_event.asset_id = picked.asset_id;
        WITH gone AS (
            DELETE FROM tarantula.assets asset
            USING unnest(organizations, assets) AS picked(organization_id, asset_id)
            WHERE asset.organization_id = picked.organization_id AND asset.id = picked.asset_id
                AND asset.deleted_at IS NOT NULL
            RETURNING asset.organization_id, asset.id, asset.deleted_at
        ), audited AS (
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            SELECT NULL, gone.organization_id, 'asset.purged', 'completed', gen_random_uuid()::text,
                   jsonb_build_object('asset_id', gone.id,
                                      'deleted_at_unix_seconds', floor(extract(epoch FROM gone.deleted_at))::bigint,
                                      'retention_days', retention_days)
            FROM gone
            RETURNING 1
        )
        SELECT count(*) INTO purged FROM gone;
    END IF;

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN purged;
END
$$;


-- Privilegios: as rotinas substituidas guardam os da 0450 (CREATE OR REPLACE); a nova assinatura de
-- `terminal_session_create` nasce fechada e abre so para o runtime.
REVOKE ALL ON FUNCTION
    tarantula.terminal_session_create(text, text, bytea, bytea, bytea, text, text, text, integer, integer, text)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    tarantula.terminal_session_create(text, text, bytea, bytea, bytea, text, text, text, integer, integer, text)
TO tarantula_runtime;
