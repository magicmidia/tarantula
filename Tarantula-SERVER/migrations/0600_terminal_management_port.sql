-- O terminal usa a porta de gerência do ativo (07-T20, dívida): a autorização assinada do terminal levava SEMPRE 22 (SSH) ou
-- 23 (Telnet), então um ativo com SSH em porta não padrão coletava mas não abria terminal. Refaz `terminal_authorization_prepare`
-- da ÚLTIMA definição (0450; a única, lição 12a): a única mudança é `v_port`. SSH usa `assets.management_port` (1..65535 por CHECK;
-- NULL = 22, o comportamento anterior); Telnet continua 23 (o AGENT não serve terminal Telnet e a porta do ativo é a do SSH).
-- A porta vem do inventário, nunca do usuário nem do navegador; o AGENT ainda recusa endereço fora do pacote/lista de negação.
-- `CREATE OR REPLACE` preserva os GRANTs/REVOKEs da 0450.

CREATE OR REPLACE FUNCTION tarantula.terminal_authorization_prepare(p_org text, p_session bytea)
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
    -- A porta vem do inventario (nunca do usuario): SSH = a porta de gerencia do ativo ou 22; Telnet = 23.
    v_port := CASE v_session.transport WHEN 'ssh' THEN COALESCE(v_asset.management_port, 22) ELSE 23 END;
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
