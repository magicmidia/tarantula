-- 05-FIA2 (revisao do Senior sobre a FIA, achado A1): `issue_credential_delivery` volta a ter a clausula de FINALIDADE.
--
-- A 0453 refez a rotina a partir da 0410 e perdeu o `p.purpose = 'discovery'` que a 0411 (revisao do Senior da descoberta)
-- tinha posto no vinculo `scope_linked`: um perfil listado por uma revisao antiga de escopo e depois re-finalizado voltava
-- a ser entregue como credencial de escopo (`discovery_credential_delivery`
-- `a_profile_that_is_no_longer_of_the_purpose_discovery_is_not_delivered_even_if_a_scope_lists_it` falhava). A 0453 dizia
-- que ninguem substituira a rotina depois de 0410: errado, a 0411 a substituiu (`FUNCTION nome` deve ser procurado em TODAS
-- as migracoes, nao so na anterior; ver LICOES-REVISAO).
--
-- Esta e a rotina de 0453 literal (que e a de 0411 + `terminal_linked`) com duas clausulas:
--  1. `scope_linked`: `p.purpose = 'discovery'` de volta (0411).
--  2. `terminal_linked`: o MESMO criterio do guard de 0450 (`terminal_read_credentials_guard`): finalidade `asset` e tipo
--     de terminal (`ssh_password`, `ssh_key`, `telnet_password`). Sem isso um perfil re-finalizado continuaria sendo
--     entregue como credencial de terminal.
-- `CREATE OR REPLACE` preserva os privilegios (REVOKE FROM PUBLIC, EXECUTE ao runtime).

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
