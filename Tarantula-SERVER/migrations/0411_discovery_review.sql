-- 05-T3, correcao da revisao do Senior (0410 e imutavel: checksum).
--
--   1. `issue_credential_delivery`: o gancho da credencial de escopo (0410) passa a exigir tambem
--      `p.purpose = 'discovery'` do perfil. O gatilho do escopo (0400) ja so aceita perfil dessa finalidade, mas a
--      entrega e a ultima camada antes de o segredo sair do SERVER e nao deve confiar numa so. O resto da rotina e a
--      da 0410, palavra por palavra (`CREATE OR REPLACE` mantem os privilegios).
--   2. `discovery_record_summary` (B1): o resumo do AGENT passa a trazer `rejected_batches`, a contagem dos lotes que
--      o SERVER recusou de vez (a evidencia deles NAO esta aqui). E guardada em `discovery_runs.summary` para a perda
--      ficar visivel a quem le a execucao. A rotina tem um parametro a mais, entao a assinatura antiga sai (so
--      `discovery::finish_job` a chama) e a nova entra com os mesmos privilegios.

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
           -- lists (0400 allows only SNMP profiles of that purpose, at most three per scope). 0411 (Senior's review):
           -- the purpose is also checked HERE, not only by the trigger of the scope, so a profile that was listed by an
           -- old revision and has since been re-purposed is never delivered as a scope credential.
           EXISTS (SELECT 1 FROM (SELECT DISTINCT ON (revision_row.scope_id) revision_row.*
                                  FROM tarantula.discovery_scope_revisions revision_row
                                  WHERE revision_row.organization_id = p.organization_id
                                  ORDER BY revision_row.scope_id, revision_row.revision DESC) latest
                   WHERE latest.state = 'enabled' AND latest.agent_instance_id = target_agent_id
                       AND p.purpose = 'discovery' AND p.id = ANY (latest.credential_ids)) AS scope_linked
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
    ELSIF NOT (profile.linked OR profile.scope_linked) THEN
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


-- ---------------------------------------------------------------------------------------------
-- discovery_record_summary: + p_rejected_batches (B1)
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.discovery_record_summary(bytea, text, text, bigint, integer, integer, boolean, integer, text);

CREATE FUNCTION tarantula.discovery_record_summary(
    p_agent bytea, p_organization_id text, p_job_id text, p_fencing_token bigint, p_probed integer, p_alive integer,
    p_icmp_unavailable boolean, p_refused integer, p_stopped_reason text, p_rejected_batches integer)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    updated integer;
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_stopped_reason IS NOT NULL AND p_stopped_reason NOT IN ('window_closed', 'deadline', 'agent_limit') THEN
        RAISE EXCEPTION 'invalid discovery summary' USING ERRCODE = '22023';
    END IF;
    IF p_rejected_batches IS NULL OR p_rejected_batches < 0 THEN
        RAISE EXCEPTION 'invalid discovery summary' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.discovery_runs run SET
        summary = run.summary || jsonb_build_object('probed', p_probed, 'alive', p_alive,
            'icmp_unavailable', p_icmp_unavailable, 'refused', p_refused, 'rejected_batches', p_rejected_batches),
        stopped_reason = p_stopped_reason
    FROM tarantula.jobs job
    WHERE run.organization_id = p_organization_id AND run.job_id = p_job_id AND run.state = 'running'
        AND job.organization_id = run.organization_id AND job.id = run.job_id AND job.agent_instance_id = p_agent
        AND job.fencing_token = p_fencing_token;
    GET DIAGNOSTICS updated = ROW_COUNT;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN updated = 1;
END
$$;

REVOKE ALL ON FUNCTION tarantula.discovery_record_summary(bytea, text, text, bigint, integer, integer, boolean, integer, text, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.discovery_record_summary(bytea, text, text, bigint, integer, integer, boolean, integer, text, integer)
    TO tarantula_runtime;
