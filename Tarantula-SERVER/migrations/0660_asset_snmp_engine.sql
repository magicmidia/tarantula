-- B7 (03-T9, requisito aberto do engine ID SNMPv3): the engine ID of the SNMPv3 agent is PINNED per asset. The discovery of
-- the USM (RFC 3414 §4) is not authenticated and one credential may serve many assets: without a pin, a replaced or
-- impostor device with another engine ID receives the SNMPv3 traffic with no warning (same class of risk as the SSH host key,
-- 03-T5/0630, with the same trust-on-first-use pattern).
--
--   * `asset_snmp_engines`: at most ONE row per asset (the pinned engine). `engine_id` is what the AGENT must see;
--     `pending_engine_id` is the last DIFFERENT engine the AGENT reported (never trusted). The pin never moves by itself:
--     an administrator accepts the pending one (`engine_id := pending`) or clears the row (the next authenticated contact is
--     learned again, TOFU) through the REST route (`snmp_engines.rs`). Both moves change `revision`, the ETag.
--   * `agent_snmp_engine_report`: the AGENT reports engines with a mark `authenticated` (true only for an engine it saw in a
--     response with a valid MAC; false for one it REFUSED, which is the unauthenticated discovery of the USM and can be
--     forged). Only an authenticated observation CREATES the pin (trust on first use; audit `asset_snmp_engine.learned`): an
--     unauthenticated one for an asset with no row writes nothing (refused, counted and audited). Same engine: nothing. A
--     different one (either mark): it becomes `pending_engine_id` and the
--     outbox event `asset_snmp_engine.changed` (the alert consumer raises `snmp_engine_id_changed`, critical). Same gate,
--     serves-the-asset check, advisory lock and "not trusted" validation as `agent_host_key_report` (0630); a suspended
--     organization writes nothing (DEC-067). The routine never decides for the administrator.
--   * `snmp_engine_package_pins`: the pins of the assets a package assigns (`AssetAssignment.snmp_engine_id`), in the same
--     authority as `port_check_asset_addresses` (0412).
--   * `alert_catalog` is redefined WITH THE BODY OF 0550 (its last definition: 0260 and 0550 are the only ones) and ONE new row.
--   * The table forces RLS: administrators of the organization read/update/delete; the routine (owner role) inserts. The
--     runtime cannot INSERT directly, nor change the organization, the asset or the learned instant.

CREATE TABLE tarantula.asset_snmp_engines (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    engine_id bytea NOT NULL CONSTRAINT asset_snmp_engines_engine_shape CHECK (octet_length(engine_id) BETWEEN 5 AND 32),
    pending_engine_id bytea CONSTRAINT asset_snmp_engines_pending_shape CHECK (
        pending_engine_id IS NULL OR (octet_length(pending_engine_id) BETWEEN 5 AND 32 AND pending_engine_id <> engine_id)),
    learned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    changed_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, asset_id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT asset_snmp_engines_changed_pair CHECK ((pending_engine_id IS NULL) OR changed_at IS NOT NULL)
);

ALTER TABLE tarantula.asset_snmp_engines ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_snmp_engines FORCE ROW LEVEL SECURITY;
CREATE POLICY asset_snmp_engines_read ON tarantula.asset_snmp_engines FOR SELECT
    USING (tarantula.is_organization_administrator(organization_id));
CREATE POLICY asset_snmp_engines_update ON tarantula.asset_snmp_engines FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY asset_snmp_engines_delete ON tarantula.asset_snmp_engines FOR DELETE
    USING (tarantula.is_organization_administrator(organization_id));
-- The routines write as the table owner (same pattern as 0610/0630); the runtime is not the owner.
CREATE POLICY asset_snmp_engines_owner_role ON tarantula.asset_snmp_engines
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_snmp_engines'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.asset_snmp_engines'::regclass));

REVOKE ALL ON tarantula.asset_snmp_engines FROM PUBLIC, tarantula_runtime;
GRANT SELECT, DELETE ON tarantula.asset_snmp_engines TO tarantula_runtime;
GRANT UPDATE (engine_id, pending_engine_id, changed_at, revision, updated_at) ON tarantula.asset_snmp_engines TO tarantula_runtime;

-- The audit rows of the report routine (no user actor): owner-role policy over a closed list (same pattern as 0630).
CREATE POLICY audit_events_agent_snmp_engine ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('asset_snmp_engine.learned', 'asset_snmp_engine.changed', 'asset_snmp_engine.report_refused')
        AND outcome IN ('completed', 'denied')
    );

-- `p_observations`: a jsonb array of at most 128 objects {asset_id, engine_id, authenticated} (`engine_id` is lowercase hex, 10..64
-- digits; `authenticated` a boolean, absent means false). Per asset the authenticated ones are processed FIRST, so a frame with the
-- learned X and the refused Y pins X whatever their order.
-- Answers {"status":"ok","stored":N,"refused":M} or {"status":"suspended"}.
CREATE FUNCTION tarantula.agent_snmp_engine_report(
    p_agent bytea, p_epoch bigint, p_organization_id text, p_observations jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    item jsonb;
    v_asset text;
    v_hex text;
    v_engine bytea;
    known tarantula.asset_snmp_engines%ROWTYPE;
    stored integer := 0;
    refused integer := 0;
    prior_global text := current_setting('tarantula.global_administrator', true);
    serves boolean;
    v_auth boolean;
    v_rev bigint;
BEGIN
    PERFORM tarantula.agent_log_gate(p_agent, p_epoch, p_organization_id);
    IF p_observations IS NULL OR jsonb_typeof(p_observations) <> 'array'
        OR jsonb_array_length(p_observations) > 128 THEN
        RAISE EXCEPTION 'invalid snmp engine report' USING ERRCODE = '22023';
    END IF;
    IF NOT tarantula.agent_log_organization_active(p_organization_id) THEN
        RETURN jsonb_build_object('status', 'suspended');
    END IF;
    -- Ordered by asset: two reports that touch the same assets take the advisory locks in the same order (no deadlock).
    FOR item IN SELECT value FROM jsonb_array_elements(p_observations)
        ORDER BY value ->> 'asset_id', COALESCE(value -> 'authenticated' = 'true'::jsonb, false) DESC, value ->> 'engine_id' LOOP
        IF jsonb_typeof(item) <> 'object'
            OR jsonb_typeof(item -> 'asset_id') IS DISTINCT FROM 'string'
            OR jsonb_typeof(item -> 'engine_id') IS DISTINCT FROM 'string' THEN
            refused := refused + 1;
            CONTINUE;
        END IF;
        v_asset := item ->> 'asset_id';
        v_hex := item ->> 'engine_id';
        v_auth := COALESCE(item -> 'authenticated' = 'true'::jsonb, false);
        IF char_length(v_asset) NOT BETWEEN 1 AND 64 OR v_hex !~ '^[0-9a-f]{10,64}$' OR char_length(v_hex) % 2 <> 0 THEN
            refused := refused + 1;
            CONTINUE;
        END IF;
        v_engine := decode(v_hex, 'hex');
        -- `agent_serves_asset` reads `organizations` (members or the global administrator only): the flag is raised for the
        -- length of the call only and put back, as in 0630.
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        serves := tarantula.agent_serves_asset(p_agent, p_organization_id, v_asset)
            AND EXISTS (SELECT 1 FROM tarantula.assets x WHERE x.organization_id = p_organization_id
                AND x.id = v_asset AND x.deleted_at IS NULL);
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        IF NOT serves THEN
            refused := refused + 1;
            CONTINUE;
        END IF;

        PERFORM pg_advisory_xact_lock(hashtext('tarantula:asset-snmp-engine:' || p_organization_id || ':' || v_asset));
        SELECT * INTO known FROM tarantula.asset_snmp_engines e
        WHERE e.organization_id = p_organization_id AND e.asset_id = v_asset FOR UPDATE;
        IF NOT FOUND AND NOT v_auth THEN
            -- An engine nobody authenticated pins nothing: the discovery of the USM is not authenticated (RFC 3414 §4).
            refused := refused + 1;
            CONTINUE;
        ELSIF NOT FOUND THEN
            INSERT INTO tarantula.asset_snmp_engines (organization_id, asset_id, engine_id)
            VALUES (p_organization_id, v_asset, v_engine);
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'asset_snmp_engine.learned', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('asset_id', v_asset, 'engine_id', v_hex, 'agent_instance_id', encode(p_agent, 'hex')));
        ELSIF known.engine_id <> v_engine THEN
            -- A CHANGE: the pin stays; the observed engine waits for the administrator. A moved pending engine moves the
            -- revision, so an `If-Match` taken on what the administrator saw before it no longer applies.
            v_rev := known.revision;
            IF known.pending_engine_id IS DISTINCT FROM v_engine THEN
                UPDATE tarantula.asset_snmp_engines
                SET pending_engine_id = v_engine, changed_at = clock_timestamp(), revision = revision + 1,
                    updated_at = clock_timestamp()
                WHERE organization_id = p_organization_id AND asset_id = v_asset;
                v_rev := v_rev + 1;
            END IF;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'asset_snmp_engine.changed', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('asset_id', v_asset, 'engine_id', v_hex, 'pinned_engine_id', encode(known.engine_id, 'hex'),
                                       'agent_instance_id', encode(p_agent, 'hex')));
            -- One event per (pin row, revision, engine): the same pending engine reported again is not a second change.
            INSERT INTO tarantula.outbox (organization_id, aggregate_type, aggregate_id, event_type, dedupe_key, payload)
            VALUES (p_organization_id, 'asset', v_asset, 'asset_snmp_engine.changed',
                    'asset_snmp_engine_changed:' || v_asset || ':' || v_hex || ':' || v_rev::text || ':'
                        || (extract(epoch FROM known.learned_at) * 1000000)::bigint::text,
                    jsonb_build_object('asset_id', v_asset, 'engine_id', v_hex, 'pinned_engine_id', encode(known.engine_id, 'hex')))
            ON CONFLICT (organization_id, dedupe_key) DO NOTHING;
        END IF;
        stored := stored + 1;
    END LOOP;
    IF refused > 0 THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'asset_snmp_engine.report_refused', 'denied', gen_random_uuid()::text,
                jsonb_build_object('agent_instance_id', encode(p_agent, 'hex'), 'refused', refused, 'stored', stored));
    END IF;
    RETURN jsonb_build_object('status', 'ok', 'stored', stored, 'refused', refused);
END
$$;
REVOKE ALL ON FUNCTION tarantula.agent_snmp_engine_report(bytea, bigint, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.agent_snmp_engine_report(bytea, bigint, text, jsonb) TO tarantula_runtime;

-- The pins of the assets a package assigns: only assets this AGENT serves, only of an active authority (0412 pattern).
CREATE FUNCTION tarantula.snmp_engine_package_pins(p_agent bytea, p_epoch bigint, p_organization_id text, p_asset_ids text[])
RETURNS TABLE (asset_id text, engine_id bytea)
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
    SELECT e.asset_id, e.engine_id
    FROM tarantula.asset_snmp_engines e
    WHERE e.organization_id = p_organization_id AND e.asset_id = ANY (p_asset_ids)
        AND tarantula.agent_serves_asset(p_agent, p_organization_id, e.asset_id);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.snmp_engine_package_pins(bytea, bigint, text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.snmp_engine_package_pins(bytea, bigint, text, text[]) TO tarantula_runtime;

CREATE OR REPLACE FUNCTION tarantula.alert_catalog()
RETURNS TABLE (c_type text, c_severity text, c_resolution text, c_required boolean, c_unit text,
               c_default integer, c_min integer, c_max integer, c_source boolean, c_gap text)
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT * FROM (VALUES
        ('agent_offline', 'critical', 'auto', false, 'minutes', 15, 5, 1440, true, NULL::text),
        ('collection_failing', 'medium', 'auto', false, 'failures', 3, 2, 100, true, NULL),
        ('auth_failure', 'critical', 'auto', false, 'failures', 1, 1, 10, true, NULL),
        ('host_key_changed', 'critical', 'auto', true, NULL, NULL, NULL, NULL, true, NULL),
        ('credential_expiring', 'medium', 'auto', false, 'days', 14, 1, 90, true, NULL),
        ('agent_certificate_expiring', 'medium', 'auto', false, 'days', 14, 1, 90, true, NULL),
        ('agent_disk_full', 'critical', 'auto', false, NULL, NULL, NULL, NULL, false, 'agent_does_not_report_storage'),
        ('time_untrusted', 'medium', 'auto', true, 'minutes', 5, 1, 60, false, 'agent_does_not_report_time_trust'),
        ('critical_violation', 'critical', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('evaluation_error', 'medium', 'auto', false, 'evaluations', 3, 1, 20, false, 'no_consecutive_evaluation_counter'),
        ('change_outside_window', 'medium', 'manual', false, NULL, NULL, NULL, NULL, false, 'awaiting_04_t12'),
        ('git_export_failed', 'medium', 'auto', false, 'minutes', 60, 15, 1440, true, NULL),
        ('retention_error', 'medium', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('package_expiring', 'medium', 'auto', false, 'days', 7, 1, 45, true, NULL),
        ('artifact_backend_unavailable', 'critical', 'auto', true, 'minutes', 5, 1, 60, false, 'no_storage_health_signal'),
        ('change_failed', 'critical', 'manual', true, NULL, NULL, NULL, NULL, true, NULL),
        ('change_uncertain', 'critical', 'auto', true, NULL, NULL, NULL, NULL, true, NULL),
        ('remediation_cycle_exhausted', 'critical', 'auto', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t5'),
        ('change_offline_unverified', 'medium', 'manual', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t7'),
        -- B7: resolved by a person (accepting or clearing the pin is an administrator's decision, not a condition).
        ('snmp_engine_id_changed', 'critical', 'manual', true, NULL, NULL, NULL, NULL, true, NULL)
    ) AS catalog (c_type, c_severity, c_resolution, c_required, c_unit, c_default, c_min, c_max, c_source, c_gap)
$$;
