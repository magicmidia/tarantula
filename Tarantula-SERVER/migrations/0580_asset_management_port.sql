-- Porta de gerência por ativo (DEC-113): equipamento real tem SSH/HTTPS em porta que não é a padrão. `management_port`
-- é opcional (NULL = a porta do transporte do modelo, o comportamento anterior) e fica entre 1 e 65535 no BANCO, além da
-- API. Dois caminhos levam a porta ao AGENT, sem tocar o `dispatch_candidates` (0420):
--   * trabalho despachado (coleta manual, mudança): `dispatch_asset_ports`, que só serve uma sessão de AGENT válida na
--     organização do contexto e só ativos dela;
--   * agenda de coleta offline (pacote de operação): `collection_schedule_entries` passa a levar `management_port` em
--     cada ativo da agenda. Parte da ÚLTIMA definição (0541; lição 12a): só o objeto JSON de cada ativo ganha um membro.

ALTER TABLE tarantula.assets
    ADD COLUMN management_port integer CHECK (management_port BETWEEN 1 AND 65535);

CREATE FUNCTION tarantula.dispatch_asset_ports(p_agent bytea, p_epoch bigint, p_organization_id text, p_asset_ids text[])
RETURNS TABLE (asset_id text, management_port integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_asset_ids IS NULL OR cardinality(p_asset_ids) > 64 THEN
        RAISE EXCEPTION 'invalid asset port request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT asset.id, asset.management_port FROM tarantula.assets asset
    WHERE asset.organization_id = p_organization_id AND asset.id = ANY (p_asset_ids)
        AND asset.deleted_at IS NULL AND asset.management_port IS NOT NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

REVOKE ALL ON FUNCTION tarantula.dispatch_asset_ports(bytea, bigint, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.dispatch_asset_ports(bytea, bigint, text, text[]) TO tarantula_runtime;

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
                   'management_port', asset.management_port,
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

-- Mudar a porta de gerência também leva a credencial a outro destino: o interruptor Telnet do ativo (0451) desliga como na
-- troca de endereço. Só o gatilho é refeito (mesma função); passa a olhar IP OU porta.
DROP TRIGGER assets_terminal_telnet_off ON tarantula.assets;
CREATE TRIGGER assets_terminal_telnet_off AFTER UPDATE OF management_ip, management_port ON tarantula.assets
    FOR EACH ROW WHEN (NEW.management_ip IS DISTINCT FROM OLD.management_ip
                       OR NEW.management_port IS DISTINCT FROM OLD.management_port)
    EXECUTE FUNCTION tarantula.assets_terminal_telnet_off();
