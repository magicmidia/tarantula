-- 05-T5 / 06-T2 (decisao do Gerente): `topology.read` passa a ser elegivel a token de servico, para `reader` e para
-- `operator` (leitura; DEC-131 #3). So o vocabulario dos escopos muda: `topology_link.manage` e o `refresh`
-- (`collection.run`) seguem como estavam. A funcao e a mesma de 0500 com um nome a mais em cada lista; os CHECK que a
-- chamam (`service_accounts_scopes`) continuam valendo como estao e as concessoes da funcao ficam (CREATE OR REPLACE).
-- A lista elegivel do codigo e `Capability::service_eligible()` e um teste compara as duas.
CREATE OR REPLACE FUNCTION tarantula.service_scopes_valid(p_role text, p_scopes text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT p_role IN ('reader', 'operator')
        AND p_scopes IS NOT NULL
        AND cardinality(p_scopes) BETWEEN 1 AND 40
        AND cardinality(p_scopes) = (SELECT count(DISTINCT scope) FROM unnest(p_scopes) AS scope)
        AND p_scopes <@ CASE p_role
            WHEN 'reader' THEN ARRAY[
                'asset.read', 'site.read', 'agent.read', 'transport_policy.read', 'artifact.read',
                'retention.read', 'collection.read', 'schedule.read', 'policy.read', 'alert.read', 'change.read',
                'topology.read'
            ]::text[]
            ELSE ARRAY[
                'asset.read', 'site.read', 'agent.read', 'transport_policy.read', 'artifact.read',
                'retention.read', 'collection.read', 'schedule.read', 'policy.read', 'alert.read', 'change.read',
                'topology.read',
                'asset.create', 'asset.update', 'alert.acknowledge', 'agent_log.read', 'collection.run',
                'change.apply'
            ]::text[]
        END
$$;
