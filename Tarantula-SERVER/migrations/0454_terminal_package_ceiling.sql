-- 05-T8, correcao da revisao do Senior (TAG2): o teto das referencias de LEITURA do terminal no pacote.
--
-- A 0453 devolvia `LIMIT 1501` (teto 1 500 + 1): acima disso o SERVER recusava o pacote INTEIRO (`TooLarge`), coleta
-- incluida, com uma configuracao normal (751 ativos x 2 credenciais). O teto de itens agora e o das referencias de coleta
-- (`MAX_CREDENTIAL_REFERENCES` = 10 000 = 5 000 ativos x 2) e a rotina devolve UMA a mais (`LIMIT 10001`) para que o
-- excesso seja visto. O que passar do teto de itens ou da folga em BYTES do pacote (~400 KB com todas as outras secoes
-- cheias) fica FORA do pacote (so a secao do terminal, nunca a coleta), de forma visivel e auditada, uma vez por revisao:
--
--  1. `terminal_package_credentials`: a de 0453 com o novo `LIMIT` (CREATE OR REPLACE preserva os privilegios).
--  2. `operation_package_terminal_withheld` + `record_operation_package_terminal_withheld` + a acao na politica de
--     auditoria: molde exato do `schedules_withheld` da 0181.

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
        AND tarantula.agent_serves_asset(p_agent, p_organization_id, link.asset_id)
    ORDER BY link.asset_id, link.priority, link.credential_id
    LIMIT 10001;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- The package the SERVER issues as `revision` had to leave (part of) the terminal references out: over the item
-- ceiling or over the bytes the other sections leave. The rest of the package (collection included) is valid and was
-- issued. Audited ONCE per (AGENT, organization, revision), like `operation_package_schedules_withheld`.
CREATE TABLE tarantula.operation_package_terminal_withheld (
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    organization_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (agent_instance_id, organization_id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id)
);
ALTER TABLE tarantula.operation_package_terminal_withheld ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.operation_package_terminal_withheld FORCE ROW LEVEL SECURITY;
CREATE POLICY operation_package_terminal_withheld_owner_role ON tarantula.operation_package_terminal_withheld
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_package_terminal_withheld'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_package_terminal_withheld'::regclass));
REVOKE ALL ON tarantula.operation_package_terminal_withheld FROM PUBLIC, tarantula_runtime;

-- True only the first time for that revision (the caller logs then); false for a repetition or when the session/binding
-- no longer authorizes the question. `p_reason` is a closed list: `items` (over the item ceiling) or `bytes` (over the
-- room the other sections leave).
CREATE FUNCTION tarantula.record_operation_package_terminal_withheld(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_revision bigint,
    p_reason text, p_listed integer, p_kept integer, p_body_bytes bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    recorded_rows integer;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16
        OR p_organization_id IS NULL OR char_length(p_organization_id) NOT BETWEEN 1 AND 64
        OR p_revision IS NULL OR p_revision NOT BETWEEN 1 AND 4611686018427387903
        OR p_reason IS NULL OR p_reason NOT IN ('items', 'bytes')
        OR p_listed IS NULL OR p_kept IS NULL OR p_body_bytes IS NULL THEN
        RAISE EXCEPTION 'invalid operation package record' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(p_agent, p_epoch, p_organization_id)) THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.operation_package_terminal_withheld AS w (agent_instance_id, organization_id, revision)
    VALUES (p_agent, p_organization_id, p_revision)
    ON CONFLICT (agent_instance_id, organization_id) DO UPDATE
    SET revision = excluded.revision, recorded_at = clock_timestamp()
    WHERE w.revision <> excluded.revision;
    GET DIAGNOSTICS recorded_rows = ROW_COUNT;
    IF recorded_rows = 0 THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, p_organization_id, 'operation_package.terminal_withheld', 'failed',
            encode(p_agent, 'hex'),
            jsonb_build_object('agent_instance_id', encode(p_agent, 'hex'), 'revision', p_revision,
                               'reason', p_reason, 'listed', p_listed, 'kept', p_kept, 'body_bytes', p_body_bytes));
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_operation_package_terminal_withheld(bytea, bigint, text, bigint, text, integer, integer, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_operation_package_terminal_withheld(bytea, bigint, text, bigint, text, integer, integer, bigint) TO tarantula_runtime;

ALTER POLICY audit_events_operation_packages ON tarantula.audit_events
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('operation_package.issued', 'operation_package.acked',
                       'operation_package.rejected_by_agent', 'operation_package.too_large',
                       'operation_package.schedules_withheld', 'operation_package.terminal_withheld')
        AND outcome IN ('accepted', 'completed', 'failed')
    );
