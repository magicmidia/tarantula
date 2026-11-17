-- 07-T21 (B1 da revisão): a revalidação do terminal (`terminal_session_check`, a cada abertura e na janela de revalidação) também
-- fecha a sessão cujo usuário está com o segundo fator desligado numa organização que o exige, com o motivo `membership_revoked`
-- (o vocabulário fechado de `close_reason` não ganha valor novo: o vínculo deixou de valer para esta organização). Refeita da
-- ÚLTIMA definição (0451; a única outra é a 0450): a única mudança é a linha `WHEN EXISTS (...)` depois do teste do papel.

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
            -- 07-T21: a member whose second factor is off, in an organization that requires it, is blocked as in
            -- `second_factor_blocked` (here the user is the SESSION's, not the context's, so the same test is written out).
            WHEN EXISTS (SELECT 1 FROM tarantula.organization_second_factor_policy policy
                         JOIN tarantula.users account ON account.id = v_session.user_id
                         WHERE policy.organization_id = p_org AND policy.required AND NOT account.mfa_enabled)
                THEN 'membership_revoked'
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
