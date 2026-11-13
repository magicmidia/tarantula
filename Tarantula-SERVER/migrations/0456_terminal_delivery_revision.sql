-- 05-FIA3 (revisao do Senior sobre a FIA2, achado M-a): a ENTREGA e o PACOTE do terminal exigem a mesma prisao a revisao
-- que a ABERTURA exige (0451: `terminal_facts` e `terminal_session_check`).
--
-- A declaracao de leitura fica presa a `revision` e `secret_revision` do perfil no instante em que o administrador a fez
-- (com TOTP). Trocar o usuario ou o segredo do perfil SEM TOTP faz a abertura recusar, mas a 0455 (`terminal_linked`) e a
-- 0454 (`terminal_package_credentials`) nao conferiam isso: a entrega copiava o segredo NOVO para o cofre do AGENT como
-- credencial de leitura e o pacote seguia listando o perfil. Agora a rotacao so chega ao AGENT depois da redeclaracao
-- (falha fechada), e as duas rotinas dizem o mesmo que o guard de 0450 sobre finalidade e tipo.
--
--  1. `issue_credential_delivery`: a de 0455 literal (a ULTIMA definicao; `FUNCTION nome` procurado em todas as
--     migracoes) com `terminal_linked` acrescido de `declared_revision = p.revision AND declared_secret_revision =
--     p.secret_revision`.
--  2. `terminal_package_credentials`: a de 0454 literal (a ultima) com os mesmos dois predicados mais `purpose = 'asset'` e
--     o tipo de terminal (`ssh_password`, `ssh_key`, `telnet_password`).
-- `CREATE OR REPLACE` preserva assinatura, DEFINER, search_path e privilegios.

CREATE OR REPLACE FUNCTION tarantula.issue_credential_delivery(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_credential_id text,
    target_request_id bytea,
    max_validity_seconds bigint
)
RETURNS TABLE (
    outcome text,
    kind text,
    username text,
    expires_at_unix bigint,
    secret_revision bigint,
    nonce bytea,
    ciphertext bytea,
    issued_at_unix bigint,
    valid_until_unix bigint
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    moment timestamptz := clock_timestamp();
    agent_ok boolean;
    binding_ok boolean;
    copy_allowed boolean;
    profile record;
    verdict text;
    until_ts timestamptz;
    issued_unix bigint := floor(extract(epoch FROM moment))::bigint;
    until_unix bigint;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_request_id IS NULL OR octet_length(target_request_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR target_credential_id IS NULL OR char_length(target_credential_id) NOT BETWEEN 1 AND 64
        OR max_validity_seconds IS NULL OR max_validity_seconds NOT BETWEEN 60 AND 34560000 THEN
        RAISE EXCEPTION 'invalid credential delivery request' USING ERRCODE = '22023';
    END IF;

    -- The reads below are policy-bound to administrators; this routine is the authorized exception.
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (SELECT 1 FROM tarantula.agent_identities identity
                   WHERE identity.agent_instance_id = target_agent_id
                       AND identity.status = 'active' AND identity.session_epoch = target_session_epoch),
           EXISTS (SELECT 1 FROM tarantula.agent_organization_bindings binding
                   JOIN tarantula.organizations organization ON organization.id = binding.organization_id
                   WHERE binding.agent_instance_id = target_agent_id
                       AND binding.organization_id = target_organization_id
                       AND binding.status = 'active' AND organization.status = 'active'),
           COALESCE((SELECT policy.local_copy_allowed FROM tarantula.credential_delivery_policy policy
                     WHERE policy.organization_id = target_organization_id), false)
    INTO agent_ok, binding_ok, copy_allowed;
    SELECT p.kind AS kind, p.username AS username, p.expires_at AS expires_at, p.secret_revision AS secret_revision,
           s.nonce AS nonce, s.ciphertext AS ciphertext,
           EXISTS (SELECT 1 FROM tarantula.asset_credentials link
                   JOIN tarantula.assets asset
                       ON asset.organization_id = link.organization_id AND asset.id = link.asset_id
                   WHERE link.organization_id = p.organization_id AND link.credential_id = p.id
                       AND asset.deleted_at IS NULL) AS linked,
           -- 05-T3: a profile of the purpose `discovery` that the LATEST revision of an ENABLED scope of THIS AGENT
           -- lists (0400 allows only SNMP profiles of that purpose, at most three per scope).
           EXISTS (SELECT 1 FROM (SELECT DISTINCT ON (revision_row.scope_id) revision_row.*
                                  FROM tarantula.discovery_scope_revisions revision_row
                                  WHERE revision_row.organization_id = p.organization_id
                                  ORDER BY revision_row.scope_id, revision_row.revision DESC) latest
                   WHERE latest.state = 'enabled' AND latest.agent_instance_id = target_agent_id
                       AND p.purpose = 'discovery' AND p.id = ANY (latest.credential_ids)) AS scope_linked,
           -- 05-T8: the READ-ONLY credential of the terminal (0450) of an asset THIS AGENT serves. The disjunction of
           -- 0450 keeps it apart from `asset_credentials`, so a profile is never `linked` and `terminal_linked` of the
           -- same asset; for another asset it may be both, and each way is judged by its own rule.
           EXISTS (SELECT 1 FROM tarantula.terminal_read_credentials terminal
                   JOIN tarantula.assets asset
                       ON asset.organization_id = terminal.organization_id AND asset.id = terminal.asset_id
                   WHERE terminal.organization_id = p.organization_id AND terminal.credential_id = p.id
                       AND p.purpose = 'asset' AND p.kind IN ('ssh_password', 'ssh_key', 'telnet_password')
                       AND terminal.declared_revision = p.revision AND terminal.declared_secret_revision = p.secret_revision
                       AND asset.deleted_at IS NULL
                       AND tarantula.agent_serves_asset(target_agent_id, p.organization_id, asset.id)) AS terminal_linked
    INTO profile
    FROM tarantula.credential_profiles p
    JOIN tarantula.credential_secrets s
        ON s.organization_id = p.organization_id AND s.credential_id = p.id
    WHERE p.organization_id = target_organization_id AND p.id = target_credential_id
        AND p.deleted_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);

    IF NOT agent_ok THEN
        verdict := 'agent_not_current';
    ELSIF NOT binding_ok THEN
        verdict := 'binding_inactive';
    ELSIF NOT copy_allowed THEN
        verdict := 'local_copy_not_authorized';
    ELSIF profile.kind IS NULL THEN
        verdict := 'credential_unavailable';
    ELSIF profile.expires_at IS NOT NULL AND profile.expires_at <= moment THEN
        verdict := 'credential_expired';
    ELSIF NOT (profile.linked OR profile.scope_linked OR profile.terminal_linked) THEN
        verdict := 'not_linked';
    ELSIF EXISTS (SELECT 1 FROM tarantula.credential_deliveries delivery WHERE delivery.request_id = target_request_id) THEN
        verdict := 'duplicate_request';
    ELSE
        until_ts := LEAST(moment + make_interval(secs => max_validity_seconds), COALESCE(profile.expires_at, 'infinity'::timestamptz));
        until_unix := floor(extract(epoch FROM until_ts))::bigint;
        IF until_unix <= issued_unix THEN
            verdict := 'credential_expired';
        END IF;
    END IF;

    IF verdict IS NOT NULL THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, CASE WHEN binding_ok THEN target_organization_id END,
                'credential.delivery_refused', 'denied', encode(target_request_id, 'hex'),
                jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                                   'organization_id', target_organization_id,
                                   'credential_id', target_credential_id, 'reason', verdict));
        RETURN QUERY SELECT verdict, NULL::text, NULL::text, NULL::bigint, NULL::bigint,
                            NULL::bytea, NULL::bytea, NULL::bigint, NULL::bigint;
        RETURN;
    END IF;

    INSERT INTO tarantula.credential_deliveries
        (request_id, agent_instance_id, organization_id, credential_id, secret_revision, issued_at, valid_until)
    VALUES (target_request_id, target_agent_id, target_organization_id, target_credential_id,
            profile.secret_revision, moment, until_ts);
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, target_organization_id, 'credential.delivered', 'accepted', encode(target_request_id, 'hex'),
            jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                               'credential_id', target_credential_id,
                               'secret_revision', profile.secret_revision,
                               'valid_until_unix_seconds', until_unix));
    RETURN QUERY SELECT 'issued'::text, profile.kind::text, profile.username::text,
                        CASE WHEN profile.expires_at IS NULL THEN NULL
                             ELSE floor(extract(epoch FROM profile.expires_at))::bigint END,
                        profile.secret_revision::bigint, profile.nonce::bytea, profile.ciphertext::bytea,
                        issued_unix, until_unix;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.terminal_package_credentials(p_agent bytea, p_epoch bigint, p_organization_id text, p_asset_ids text[])
RETURNS TABLE (asset_id text, credential_id text, priority integer, secret_revision bigint, expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    authority record;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL OR p_asset_ids IS NULL
        OR cardinality(p_asset_ids) > 20000 THEN
        RAISE EXCEPTION 'invalid package request' USING ERRCODE = '22023';
    END IF;
    SELECT a.is_active INTO authority FROM tarantula.operation_package_authority(p_agent, p_epoch, p_organization_id) a;
    IF NOT FOUND OR NOT authority.is_active THEN
        RETURN;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT link.asset_id, link.credential_id, link.priority::integer, profile.secret_revision,
           COALESCE(floor(extract(epoch FROM profile.expires_at))::bigint, 0)
    FROM tarantula.terminal_read_credentials link
    JOIN tarantula.credential_profiles profile
        ON profile.organization_id = link.organization_id AND profile.id = link.credential_id
    WHERE link.organization_id = p_organization_id AND link.asset_id = ANY (p_asset_ids)
        AND profile.deleted_at IS NULL
        AND profile.purpose = 'asset' AND profile.kind IN ('ssh_password', 'ssh_key', 'telnet_password')
        AND link.declared_revision = profile.revision AND link.declared_secret_revision = profile.secret_revision
        AND tarantula.agent_serves_asset(p_agent, p_organization_id, link.asset_id)
    ORDER BY link.asset_id, link.priority, link.credential_id
    LIMIT 10001;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
