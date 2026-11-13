-- 07-T8 (PERF): `collection_schedule_entries` (o pacote de operação, a cada abertura de sessão de um AGENT de uma organização com
-- agenda de coleta) elegia o AGENT de cada ativo agregando TODAS as agendas de status ativas DA ORGANIZAÇÃO (CTE `serving`:
-- `array_agg(... ORDER BY agent_instance_id)[1]` por ativo) e só então filtrava `elected = p_agent`. Custo por sessão
-- proporcional ao tamanho da organização, logo quadrático no sistema. Medido (perfil `cadencia-config`, 10 organizações de
-- 5 000 agendas de status): 15,9 ms por chamada, 14,8 ms só na CTE; na mesma CTE com 100 000 agendas numa organização:
-- 2 145 ms, 702 948 buffers e ordenação em disco (carga-2026-11-13-perf.md, seção 6).
--
-- Mesma eleição, lida pelo lado do AGENT: este AGENT serve o ativo (agenda de status ativa, não vencida, identidade e
-- vínculo ativos) e NENHUM outro AGENT válido (mesmas condições) de id menor o serve. `bytea` ordena como no `ORDER BY`
-- anterior, então o eleito é o mesmo (o teste `tests/query_plans.rs` compara com a CTE da 0300 em estados variados).
-- Parte da ÚLTIMA definição da rotina (0300; lição 12a): só a CTE `serving` e o join com ela mudam; o resto é a 0300.
--
-- Índice: a procura do rival (`organization_id`, `asset_id`) não tinha índice (o `agent_status_schedules_delivery`, 0021, começa
-- pelo AGENT; o da 0540 também). Parcial nas agendas ativas, que são as que elegem. CREATE INDEX comum (ver 0540).
CREATE INDEX agent_status_schedules_by_asset
    ON tarantula.agent_status_schedules (organization_id, asset_id)
    WHERE status = 'active';

CREATE OR REPLACE FUNCTION tarantula.collection_schedule_entries(p_agent bytea, p_organization_id text)
RETURNS TABLE (
    schedule_id text, revision bigint, kind text, state text, model_sha256 bytea, flow text, cadence text,
    cron_expression text, time_zone text, interval_seconds integer, anchor_unix bigint, starts_unix bigint,
    ends_unix bigint, effective_from_unix bigint, authorized_until_unix bigint, assets jsonb)
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    WITH serving AS (
        SELECT mine.asset_id
        FROM tarantula.agent_status_schedules mine
        JOIN tarantula.agent_identities identity
            ON identity.agent_instance_id = mine.agent_instance_id AND identity.status = 'active'
        JOIN tarantula.agent_organization_bindings binding
            ON binding.agent_instance_id = mine.agent_instance_id
            AND binding.organization_id = mine.organization_id AND binding.status = 'active'
        WHERE mine.agent_instance_id = p_agent AND mine.organization_id = p_organization_id AND mine.status = 'active'
            AND mine.expires_at > clock_timestamp()
            AND NOT EXISTS (
                SELECT 1
                FROM tarantula.agent_status_schedules rival
                JOIN tarantula.agent_identities rival_identity
                    ON rival_identity.agent_instance_id = rival.agent_instance_id AND rival_identity.status = 'active'
                JOIN tarantula.agent_organization_bindings rival_binding
                    ON rival_binding.agent_instance_id = rival.agent_instance_id
                    AND rival_binding.organization_id = rival.organization_id AND rival_binding.status = 'active'
                WHERE rival.organization_id = p_organization_id AND rival.asset_id = mine.asset_id
                    AND rival.status = 'active' AND rival.expires_at > clock_timestamp()
                    AND rival.agent_instance_id < p_agent)
        GROUP BY mine.asset_id),
    latest AS (
        SELECT schedule.kind AS schedule_kind, revision.*
        FROM tarantula.schedules schedule
        JOIN tarantula.schedule_revisions revision ON revision.schedule_id = schedule.id
            AND revision.revision = (SELECT max(newest.revision) FROM tarantula.schedule_revisions newest WHERE newest.schedule_id = schedule.id)
        WHERE schedule.organization_id = p_organization_id
            AND schedule.kind IN ('config', 'facts') AND revision.model_sha256 IS NOT NULL
            AND (revision.state <> 'removed' OR revision.created_at > clock_timestamp() - interval '60 days')),
    authorized AS (
        SELECT latest.schedule_id AS authorized_schedule_id
        FROM latest
        JOIN tarantula.users person ON person.id = latest.authorized_by
        JOIN tarantula.organizations organization ON organization.id = p_organization_id
        JOIN tarantula.memberships membership
            ON membership.organization_id = organization.id AND membership.user_id = person.id
        WHERE latest.state = 'active' AND person.status = 'active' AND organization.status = 'active'
            AND membership.status = 'active'
            AND (membership.role = 'organization_administrator'
                 OR (person.is_global_administrator AND membership.role = 'operator'))),
    eligible AS (
        SELECT latest.schedule_id AS eligible_schedule_id,
               jsonb_agg(jsonb_build_object(
                   'asset_id', asset.id,
                   'rest_tls_sha256', COALESCE(encode(CASE WHEN trust.state = 'approved' AND trust.bound_ip = asset.management_ip
                                                           THEN trust.certificate_sha256 END, 'hex'), ''))
                   ORDER BY asset.id) AS eligible_assets
        FROM latest
        JOIN tarantula.assets asset ON asset.organization_id = latest.organization_id
        JOIN serving ON serving.asset_id = asset.id
        LEFT JOIN tarantula.asset_rest_trust trust
            ON trust.organization_id = asset.organization_id AND trust.asset_id = asset.id
        WHERE asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
            AND (latest.asset_id IS NULL OR asset.id = latest.asset_id)
            AND (latest.filter_site_id IS NULL OR asset.site_id = latest.filter_site_id)
            AND (latest.filter_tag IS NULL OR asset.tags ? latest.filter_tag)
            AND (latest.filter_model IS NULL OR lower(asset.model) = lower(latest.filter_model))
            AND (latest.state <> 'active'
                 OR (latest.schedule_id IN (SELECT authorized.authorized_schedule_id FROM authorized)
                     AND EXISTS (
                        SELECT 1 FROM tarantula.operator_grants grant_row
                        WHERE grant_row.organization_id = p_organization_id AND grant_row.user_id = latest.authorized_by
                            AND grant_row.capability = 'collection.run'
                            AND grant_row.granted_by <> grant_row.user_id
                            AND grant_row.valid_from <= clock_timestamp()
                            AND clock_timestamp() < LEAST(grant_row.valid_until, COALESCE(grant_row.revoked_at, 'infinity'::timestamptz))
                            AND (grant_row.scope_kind = 'organization'
                                 OR (grant_row.scope_kind = 'site' AND grant_row.scope_site_id = asset.site_id)
                                 OR (grant_row.scope_kind = 'tag' AND asset.tags ? grant_row.scope_tag)
                                 OR (grant_row.scope_kind = 'asset' AND grant_row.scope_asset_id = asset.id)))))
        GROUP BY latest.schedule_id)
    SELECT latest.schedule_id, latest.revision, latest.schedule_kind, latest.state, latest.model_sha256, latest.flow,
           latest.cadence, latest.cron_expression, latest.time_zone, latest.interval_seconds,
           floor(extract(epoch FROM latest.anchor_at))::bigint,
           floor(extract(epoch FROM latest.starts_at))::bigint,
           COALESCE(floor(extract(epoch FROM latest.ends_at))::bigint, 0),
           floor(extract(epoch FROM latest.created_at))::bigint,
           floor(extract(epoch FROM latest.authorized_until))::bigint,
           eligible.eligible_assets
    FROM latest JOIN eligible ON eligible.eligible_schedule_id = latest.schedule_id
$$;
REVOKE ALL ON FUNCTION tarantula.collection_schedule_entries(bytea, text) FROM PUBLIC, tarantula_runtime;
