-- 04-T7 (DEC-019/020/026/035/036/071/126 #4/130): the signed authorization of a write to equipment, the policy
-- of writing offline and the ceilings of validity.
--
--   * `write_policy` (one row per organization, no row = the defaults): writing offline is OFF by default
--     (DEC-020); the ceiling of validity per type of action (`manual`, `restore`, `remediation`) is set by an
--     administrator and never above the installation's maximum (7 days). NULL = the provisional default of
--     DEC-130 #3 (manual 4 h, restore 4 h, remediation 24 h); 0 = that type has no offline writing.
--   * `write_authorizations`: what the SERVER signed for one change (the signed bytes are in
--     `changes.write_authorization`; here the facts that are safe to show: no hash, no signature, no command).
--     One per (change, attempt). The content never changes (trigger, for the runtime and the owner alike); the
--     state goes `issued -> used | revoked` and no further. `expired` is not stored: it is `valid_until` passed.
--     The ceiling of validity and the offline switch are checked HERE too (BEFORE INSERT), so a statement made by
--     hand, by the owner, does not get an authorization the policy refuses.
--   * `write_authorization_reports`: what the AGENT reported against an authorization, kept even when the
--     authorization had already expired or been revoked (DEC-071: the report is accepted and registered, it never
--     reopens a final state).
--   * Revocation: a change that is cancelled (or whose cancellation is requested), a change that fails, an AGENT
--     or a binding that is revoked revoke the authorization that was never used (triggers below). An organization
--     or a user that is SUSPENDED does not: accepted work keeps its original authorization and validity (DEC-071).
--
-- Routines (SECURITY DEFINER, fixed search_path, REVOKE FROM PUBLIC, PTA20 organization context):
-- `write_authorization_facts`, `write_authorization_issue`, `write_authorization_report`.

-- ---------------------------------------------------------------------------------------------
-- The policy of writing and the ceilings
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.write_policy (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations (id),
    offline_write_enabled boolean NOT NULL DEFAULT false,
    -- NULL: the provisional default; 0: no offline writing for the type; otherwise 15 minutes to 7 days.
    manual_ceiling_seconds integer CHECK (manual_ceiling_seconds IS NULL OR manual_ceiling_seconds = 0 OR manual_ceiling_seconds BETWEEN 900 AND 604800),
    restore_ceiling_seconds integer CHECK (restore_ceiling_seconds IS NULL OR restore_ceiling_seconds = 0 OR restore_ceiling_seconds BETWEEN 900 AND 604800),
    remediation_ceiling_seconds integer CHECK (remediation_ceiling_seconds IS NULL OR remediation_ceiling_seconds = 0 OR remediation_ceiling_seconds BETWEEN 900 AND 604800),
    updated_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0)
);

CREATE FUNCTION tarantula.write_policy_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.organization_id <> OLD.organization_id THEN
            RAISE EXCEPTION 'the organization of a policy never changes' USING ERRCODE = '42501';
        END IF;
        NEW.row_version := OLD.row_version + 1;
    ELSE
        NEW.row_version := 1;
    END IF;
    NEW.updated_by := tarantula.current_user_id();
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER write_policy_guard BEFORE INSERT OR UPDATE ON tarantula.write_policy
    FOR EACH ROW EXECUTE FUNCTION tarantula.write_policy_guard();
ALTER TABLE tarantula.write_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.write_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY write_policy_scope ON tarantula.write_policy
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.write_policy FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.write_policy TO tarantula_runtime;
GRANT INSERT (organization_id, offline_write_enabled, manual_ceiling_seconds, restore_ceiling_seconds, remediation_ceiling_seconds)
    ON tarantula.write_policy TO tarantula_runtime;
GRANT UPDATE (offline_write_enabled, manual_ceiling_seconds, restore_ceiling_seconds, remediation_ceiling_seconds)
    ON tarantula.write_policy TO tarantula_runtime;

-- The ceiling in force for a type: the organization's, or the provisional default (DEC-130 #3). Unknown type: NULL.
CREATE FUNCTION tarantula.write_ceiling_seconds(p_org text, p_type text) RETURNS integer
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_set integer;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() AND NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT CASE p_type WHEN 'manual' THEN policy.manual_ceiling_seconds
                       WHEN 'restore' THEN policy.restore_ceiling_seconds
                       WHEN 'remediation' THEN policy.remediation_ceiling_seconds END
    INTO v_set FROM tarantula.write_policy policy WHERE policy.organization_id = p_org;
    RETURN COALESCE(v_set, CASE p_type WHEN 'manual' THEN 14400 WHEN 'restore' THEN 14400 WHEN 'remediation' THEN 86400 END);
END
$$;
REVOKE ALL ON FUNCTION tarantula.write_ceiling_seconds(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.write_ceiling_seconds(text, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The authorizations issued
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.write_authorizations (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    change_id text NOT NULL,
    attempt integer NOT NULL DEFAULT 1 CHECK (attempt >= 1),
    asset_id text NOT NULL,
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities (agent_instance_id),
    origin text NOT NULL CHECK (origin IN ('manual', 'approval', 'automatic')),
    authorized_by text NOT NULL REFERENCES tarantula.users (id),
    action_type text NOT NULL CHECK (action_type IN ('manual', 'remediation', 'restore')),
    offline_ok boolean NOT NULL,
    issued_at timestamptz NOT NULL,
    not_before timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'issued' CHECK (state IN ('issued', 'used', 'revoked')),
    revoked_at timestamptz,
    revoked_by text REFERENCES tarantula.users (id),
    revoked_code text CHECK (revoked_code IN ('cancelled', 'change_closed', 'agent_revoked')),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, change_id) REFERENCES tarantula.changes (organization_id, id),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    UNIQUE (organization_id, change_id, attempt),
    -- Never valid before it exists; the installation's maximum (7 days, `MAX_WRITE_AUTH_SECONDS`) is the last word.
    CONSTRAINT write_authorizations_window CHECK (
        not_before >= issued_at AND valid_until > not_before AND valid_until <= issued_at + interval '604800 seconds'),
    CONSTRAINT write_authorizations_revoked_shape CHECK (
        (state = 'revoked') = (revoked_at IS NOT NULL) AND (state = 'revoked') = (revoked_code IS NOT NULL))
);
CREATE INDEX write_authorizations_by_organization ON tarantula.write_authorizations (organization_id, issued_at DESC, id);
CREATE INDEX write_authorizations_open_by_agent ON tarantula.write_authorizations (agent_instance_id) WHERE state = 'issued';

-- A new authorization is only for a change that is authorized or prepared, of the same asset, type, origin and
-- person; its window cannot outlive the window the change was accepted with; offline needs the organization's
-- switch and a ceiling above zero, and no window is longer than that ceiling (online: the 15 minutes of the
-- online window, `change::ONLINE_WINDOW_SECONDS`).
CREATE FUNCTION tarantula.write_authorizations_insert_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_change tarantula.changes%ROWTYPE;
    v_enabled boolean;
    v_ceiling integer;
    v_seconds double precision := extract(epoch FROM NEW.valid_until - NEW.issued_at);
BEGIN
    SELECT * INTO v_change FROM tarantula.changes change
    WHERE change.organization_id = NEW.organization_id AND change.id = NEW.change_id;
    IF NOT FOUND OR v_change.state NOT IN ('authorized', 'prepared') OR v_change.asset_id <> NEW.asset_id
        OR v_change.action_type <> NEW.action_type OR v_change.origin <> NEW.origin
        OR v_change.authorized_by IS DISTINCT FROM NEW.authorized_by OR v_change.offline_ok <> NEW.offline_ok THEN
        RAISE EXCEPTION 'write_authorization: scope' USING ERRCODE = '42501';
    END IF;
    IF v_change.authorized_until IS NULL OR NEW.valid_until > v_change.authorized_until THEN
        RAISE EXCEPTION 'write_authorization: window' USING ERRCODE = '42501';
    END IF;
    IF NEW.offline_ok THEN
        SELECT policy.offline_write_enabled INTO v_enabled FROM tarantula.write_policy policy
        WHERE policy.organization_id = NEW.organization_id;
        v_ceiling := tarantula.write_ceiling_seconds(NEW.organization_id, NEW.action_type);
        IF NOT COALESCE(v_enabled, false) OR COALESCE(v_ceiling, 0) = 0 THEN
            RAISE EXCEPTION 'write_authorization: offline_disabled' USING ERRCODE = '42501';
        END IF;
        IF v_seconds > v_ceiling THEN
            RAISE EXCEPTION 'write_authorization: above_ceiling' USING ERRCODE = '42501';
        END IF;
    ELSIF v_seconds > 900 THEN
        RAISE EXCEPTION 'write_authorization: above_ceiling' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER write_authorizations_insert_guard BEFORE INSERT ON tarantula.write_authorizations
    FOR EACH ROW EXECUTE FUNCTION tarantula.write_authorizations_insert_guard();

-- The content never changes; `issued` goes to `used` or `revoked` once, and those two are final.
CREATE FUNCTION tarantula.write_authorizations_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'an authorization that was issued is history' USING ERRCODE = '42501';
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.change_id <> OLD.change_id
        OR NEW.attempt <> OLD.attempt OR NEW.asset_id <> OLD.asset_id OR NEW.agent_instance_id <> OLD.agent_instance_id
        OR NEW.origin <> OLD.origin OR NEW.authorized_by <> OLD.authorized_by OR NEW.action_type <> OLD.action_type
        OR NEW.offline_ok <> OLD.offline_ok OR NEW.issued_at <> OLD.issued_at OR NEW.not_before <> OLD.not_before
        OR NEW.valid_until <> OLD.valid_until OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the content of an issued authorization never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.state <> 'issued' OR NEW.state = 'issued' THEN
        RAISE EXCEPTION 'an authorization is issued once and goes to used or revoked once' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'revoked' THEN
        NEW.revoked_at := clock_timestamp();
        NEW.revoked_by := tarantula.current_user_id();
    ELSIF NEW.revoked_code IS NOT NULL THEN
        RAISE EXCEPTION 'only a revoked authorization has a revocation code' USING ERRCODE = '42501';
    END IF;
    NEW.row_version := OLD.row_version + 1;
    RETURN NEW;
END
$$;
CREATE TRIGGER write_authorizations_guard BEFORE UPDATE OR DELETE ON tarantula.write_authorizations
    FOR EACH ROW EXECUTE FUNCTION tarantula.write_authorizations_guard();

CREATE FUNCTION tarantula.write_history_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the history of the authorizations is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER write_authorizations_no_truncate BEFORE TRUNCATE ON tarantula.write_authorizations
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.write_history_frozen();

ALTER TABLE tarantula.write_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.write_authorizations FORCE ROW LEVEL SECURITY;
CREATE POLICY write_authorizations_scope ON tarantula.write_authorizations
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.write_authorizations FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.write_authorizations TO tarantula_runtime;

-- What the AGENT reported against an authorization (append-only).
CREATE TABLE tarantula.write_authorization_reports (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    authorization_id bytea NOT NULL REFERENCES tarantula.write_authorizations (id),
    change_id text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('applied', 'rejected', 'partial', 'uncertain', 'refused')),
    offline boolean NOT NULL,
    time_proof text NOT NULL CHECK (time_proof IN ('trusted', 'untrusted')),
    -- The state the authorization was in when the report arrived (`expired`: issued, but `valid_until` had passed).
    state_at_arrival text NOT NULL CHECK (state_at_arrival IN ('issued', 'expired', 'used', 'revoked')),
    -- It had expired when it arrived and the AGENT could not prove its time: accepted, visible, never undone.
    late_unverified boolean NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, change_id) REFERENCES tarantula.changes (organization_id, id),
    UNIQUE (authorization_id, outcome)
);
CREATE TRIGGER write_authorization_reports_frozen BEFORE UPDATE OR DELETE ON tarantula.write_authorization_reports
    FOR EACH ROW EXECUTE FUNCTION tarantula.write_history_frozen();
CREATE TRIGGER write_authorization_reports_no_truncate BEFORE TRUNCATE ON tarantula.write_authorization_reports
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.write_history_frozen();
ALTER TABLE tarantula.write_authorization_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.write_authorization_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY write_authorization_reports_scope ON tarantula.write_authorization_reports
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.write_authorization_reports FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.write_authorization_reports TO tarantula_runtime;

-- The actions the SYSTEM records about an authorization (the report of an AGENT, a revocation nobody asked for).
CREATE POLICY audit_events_insert_write_authorizations ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND action IN ('write_authorization.reconciled', 'write_authorization.late_unverified')
        AND outcome IN ('completed', 'failed'));

-- ---------------------------------------------------------------------------------------------
-- Revocation
-- ---------------------------------------------------------------------------------------------

-- A change that is cancelled, whose cancellation is requested, or that fails never uses an authorization that
-- was not used: it is revoked. (A used one is history; a report that arrives late is still registered.)
CREATE FUNCTION tarantula.write_authorizations_change_closed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    UPDATE tarantula.write_authorizations authorization_row
    SET state = 'revoked',
        revoked_code = CASE WHEN NEW.state = 'cancelled' OR NEW.state = OLD.state THEN 'cancelled' ELSE 'change_closed' END
    WHERE authorization_row.organization_id = NEW.organization_id AND authorization_row.change_id = NEW.id
        AND authorization_row.state = 'issued';
    RETURN NULL;
END
$$;
CREATE TRIGGER write_authorizations_change_closed AFTER UPDATE ON tarantula.changes
    FOR EACH ROW WHEN (
        (NEW.cancel_requested_at IS NOT NULL AND OLD.cancel_requested_at IS NULL)
        OR (NEW.state IN ('cancelled', 'failed') AND OLD.state IS DISTINCT FROM NEW.state))
    EXECUTE FUNCTION tarantula.write_authorizations_change_closed();

-- An AGENT or a binding that is revoked: what was issued to it and never used is revoked (an AGENT in
-- isolation only learns it when it comes back; the validity is what bounds it, ARQUITETURA).
CREATE FUNCTION tarantula.write_authorizations_agent_revoked() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF TG_TABLE_NAME = 'agent_identities' THEN
        UPDATE tarantula.write_authorizations authorization_row
        SET state = 'revoked', revoked_code = 'agent_revoked'
        WHERE authorization_row.agent_instance_id = NEW.agent_instance_id AND authorization_row.state = 'issued';
    ELSE
        UPDATE tarantula.write_authorizations authorization_row
        SET state = 'revoked', revoked_code = 'agent_revoked'
        WHERE authorization_row.agent_instance_id = NEW.agent_instance_id AND authorization_row.state = 'issued'
            AND authorization_row.organization_id = NEW.organization_id;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NULL;
END
$$;
CREATE TRIGGER write_authorizations_identity_revoked AFTER UPDATE OF status ON tarantula.agent_identities
    FOR EACH ROW WHEN (NEW.status = 'revoked' AND OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION tarantula.write_authorizations_agent_revoked();
CREATE TRIGGER write_authorizations_binding_revoked AFTER UPDATE OF status ON tarantula.agent_organization_bindings
    FOR EACH ROW WHEN (NEW.status = 'revoked' AND OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION tarantula.write_authorizations_agent_revoked();

REVOKE ALL ON FUNCTION tarantula.write_authorizations_insert_guard(), tarantula.write_authorizations_change_closed(),
    tarantula.write_authorizations_agent_revoked() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Routines
-- ---------------------------------------------------------------------------------------------

-- What the SERVER needs to sign for a change and the runtime cannot read: the AGENT that serves the asset (an
-- active schedule of an active identity and binding), the hash of the normalized configuration the preview was
-- over (administrators only; it never leaves the signed body), the two switches of Telnet and up to FIVE approved
-- host keys (the caller refuses above four: a silent cut would be a different scope).
CREATE FUNCTION tarantula.write_authorization_facts(p_org text, p_change text)
RETURNS TABLE (agent_count integer, agent_instance_id bytea, base_sha256 bytea, telnet_organization boolean,
    telnet_asset boolean, host_keys text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_asset text;
    v_version bytea;
    v_agents bytea[];
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT change.asset_id, change.preview_base_version_id INTO v_asset, v_version
    FROM tarantula.changes change WHERE change.organization_id = p_org AND change.id = p_change;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT array_agg(DISTINCT schedule.agent_instance_id) INTO v_agents
    FROM tarantula.agent_status_schedules schedule
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = schedule.agent_instance_id
    JOIN tarantula.agent_organization_bindings binding
        ON binding.agent_instance_id = schedule.agent_instance_id AND binding.organization_id = schedule.organization_id
    WHERE schedule.organization_id = p_org AND schedule.asset_id = v_asset AND schedule.status = 'active'
        AND schedule.expires_at > clock_timestamp() AND identity.status = 'active' AND binding.status = 'active';
    RETURN QUERY SELECT
        COALESCE(cardinality(v_agents), 0),
        CASE WHEN cardinality(v_agents) = 1 THEN v_agents[1] END,
        (SELECT version.normalized_sha256 FROM tarantula.config_versions version
            WHERE version.organization_id = p_org AND version.id = v_version),
        COALESCE((SELECT policy.telnet_enabled FROM tarantula.organization_transport_policy policy
            WHERE policy.organization_id = p_org), false),
        COALESCE((SELECT policy.telnet_enabled FROM tarantula.asset_transport_policy policy
            WHERE policy.organization_id = p_org AND policy.asset_id = v_asset), false),
        COALESCE((SELECT array_agg(fingerprint ORDER BY fingerprint) FROM (
            SELECT key.fingerprint FROM tarantula.asset_host_keys key
            WHERE key.organization_id = p_org AND key.asset_id = v_asset AND key.state = 'approved'
            ORDER BY key.fingerprint LIMIT 5) approved), ARRAY[]::text[]);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.write_authorization_facts(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.write_authorization_facts(text, text) TO tarantula_runtime;

-- Records the authorization of a change and the signed bytes (`changes.write_authorization`, written once, only
-- while the change is authorized or prepared) in one step. The INSERT trigger is the last word on scope, window and
-- ceiling. A second issuance for the same change is the unique violation (`already_issued`), never a longer window.
CREATE FUNCTION tarantula.write_authorization_issue(p_org text, p_change text, p_id bytea, p_agent bytea,
    p_issued bigint, p_not_before bigint, p_valid_until bigint, p_envelope bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_change tarantula.changes%ROWTYPE;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_id IS NULL OR octet_length(p_id) <> 16 OR p_agent IS NULL OR octet_length(p_agent) <> 16
        OR p_envelope IS NULL OR octet_length(p_envelope) NOT BETWEEN 1 AND 8192
        OR p_issued IS NULL OR p_not_before IS NULL OR p_valid_until IS NULL THEN
        RAISE EXCEPTION 'invalid write authorization' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_change FROM tarantula.changes change
    WHERE change.organization_id = p_org AND change.id = p_change FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'write_authorization: scope' USING ERRCODE = '42501';
    END IF;
    IF v_change.write_authorization IS NOT NULL THEN
        RAISE EXCEPTION 'write_authorization: already_issued' USING ERRCODE = '42501';
    END IF;
    -- The AGENT the authorization names is active in this organization and cannot be revoked until the commit: a
    -- revocation that waits for us then finds the authorization and revokes it with the rest.
    PERFORM 1 FROM tarantula.agent_organization_bindings binding
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = binding.agent_instance_id
    WHERE binding.agent_instance_id = p_agent AND binding.organization_id = p_org
        AND binding.status = 'active' AND identity.status = 'active'
    FOR SHARE OF binding, identity;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'write_authorization: agent' USING ERRCODE = '42501';
    END IF;
    INSERT INTO tarantula.write_authorizations (id, organization_id, change_id, asset_id, agent_instance_id, origin,
        authorized_by, action_type, offline_ok, issued_at, not_before, valid_until)
    VALUES (p_id, p_org, p_change, v_change.asset_id, p_agent, v_change.origin, v_change.authorized_by,
        v_change.action_type, v_change.offline_ok, to_timestamp(p_issued), to_timestamp(p_not_before),
        to_timestamp(p_valid_until));
    UPDATE tarantula.changes SET write_authorization = p_envelope
    WHERE organization_id = p_org AND id = p_change AND write_authorization IS NULL;
END
$$;
REVOKE ALL ON FUNCTION tarantula.write_authorization_issue(text, text, bytea, bytea, bigint, bigint, bigint, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.write_authorization_issue(text, text, bytea, bytea, bigint, bigint, bigint, bytea)
    TO tarantula_runtime;

-- The report of the AGENT against the authorization of its change (called by the SERVER, in the transaction that
-- closes the job). `none`: this change has no authorization on record (nothing to check); `mismatch`: the id the
-- AGENT reports is not the one issued, or the AGENT is not the one it names, so the report is refused; `refused_unverifiable`: a refusal that could not
-- name the authorization (all zeros: the AGENT could not verify one), accepted and not recorded; `duplicate`: seen;
-- `recorded`, `late_unverified`: registered. Only a report of work that was tried (anything but a refusal) marks the
-- authorization `used`; a final authorization (revoked, or `valid_until` passed) still registers the report and
-- keeps its state (DEC-071).
CREATE FUNCTION tarantula.write_authorization_report(p_org text, p_change text, p_authorization bytea, p_agent bytea,
    p_outcome text, p_offline boolean, p_time_proof text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_row tarantula.write_authorizations%ROWTYPE;
    v_expired boolean;
    v_late boolean;
    v_inserted integer;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_outcome NOT IN ('applied', 'rejected', 'partial', 'uncertain', 'refused')
        OR p_time_proof NOT IN ('trusted', 'untrusted') OR p_authorization IS NULL OR octet_length(p_authorization) <> 16
        OR p_agent IS NULL OR octet_length(p_agent) <> 16 THEN
        RAISE EXCEPTION 'invalid write authorization report' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_row FROM tarantula.write_authorizations authorization_row
    WHERE authorization_row.organization_id = p_org AND authorization_row.change_id = p_change FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'none';
    END IF;
    IF p_authorization <> v_row.id THEN
        IF p_outcome = 'refused' AND p_authorization = '\x00000000000000000000000000000000'::bytea THEN
            RETURN 'refused_unverifiable';
        END IF;
        RETURN 'mismatch';
    END IF;
    -- Only the AGENT the authorization names reports against it (another AGENT of the organization that was handed
    -- the job has the envelope, not the authority).
    IF p_agent <> v_row.agent_instance_id THEN
        RETURN 'mismatch';
    END IF;
    v_expired := v_row.valid_until <= clock_timestamp();
    v_late := p_outcome <> 'refused' AND v_expired AND p_time_proof <> 'trusted';
    INSERT INTO tarantula.write_authorization_reports (organization_id, authorization_id, change_id, outcome, offline,
        time_proof, state_at_arrival, late_unverified)
    VALUES (p_org, v_row.id, p_change, p_outcome, p_offline, p_time_proof,
        CASE WHEN v_row.state = 'issued' AND v_expired THEN 'expired' ELSE v_row.state END, v_late)
    ON CONFLICT (authorization_id, outcome) DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted = 0 THEN
        RETURN 'duplicate';
    END IF;
    -- An authorization whose time had already passed is not marked used: expired stays expired (DEC-071).
    IF p_outcome <> 'refused' AND v_row.state = 'issued' AND NOT v_expired THEN
        UPDATE tarantula.write_authorizations SET state = 'used' WHERE id = v_row.id;
    END IF;
    RETURN CASE WHEN v_late THEN 'late_unverified' ELSE 'recorded' END;
END
$$;
REVOKE ALL ON FUNCTION tarantula.write_authorization_report(text, text, bytea, bytea, text, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.write_authorization_report(text, text, bytea, bytea, text, boolean, text) TO tarantula_runtime;
