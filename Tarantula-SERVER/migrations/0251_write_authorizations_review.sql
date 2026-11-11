-- 04-T7, correções da revisão do Sênior sobre a 0250 (a 0250 é imutável; checksum).
--
--   * M2 Turning offline writing OFF revokes the offline authorizations that were issued and NOT yet handed to an AGENT
--     (the job still `accepted`, or not yet created); and the dispatch no longer hands out an offline change while the
--     policy is off. What an AGENT already holds is limited by its validity only (DEC-020/035): there is no channel to
--     take it back.
--   * M3 A suspended organization keeps failing closed end to end: `dispatch_candidates` already hands out nothing for it
--     (0230); nothing here changes that (DEC-071 does not cover writing to equipment).
--   * M4 A change job is handed out only to the AGENT its authorization names, while that authorization is `issued`;
--     `prepared -> started` needs an issued authorization too (the SERVER also checks the AGENT that starts it).
--   * L1 The report routine refuses a session that has a person; the issuance routine only works for the person who
--     confirmed the change.
--   * L2 A report of work (anything but a refusal) against a change with no authorization on record is a mismatch.
--   * L3 The policy row is read FOR SHARE by the issuance and by the guard of the INSERT, so a concurrent switch-off waits
--     for the commit and then revokes what was issued.

-- M2: a new reason of revocation.
ALTER TABLE tarantula.write_authorizations DROP CONSTRAINT write_authorizations_revoked_code_check;
ALTER TABLE tarantula.write_authorizations ADD CONSTRAINT write_authorizations_revoked_code_check
    CHECK (revoked_code IN ('cancelled', 'change_closed', 'agent_revoked', 'offline_disabled'));

CREATE FUNCTION tarantula.write_policy_switched_off() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    UPDATE tarantula.write_authorizations authorization_row
    SET state = 'revoked', revoked_code = 'offline_disabled'
    WHERE authorization_row.organization_id = NEW.organization_id AND authorization_row.state = 'issued'
        AND authorization_row.offline_ok
        AND NOT EXISTS (
            SELECT 1 FROM tarantula.changes change
            JOIN tarantula.jobs job ON job.organization_id = change.organization_id AND job.id = change.apply_job_id
            WHERE change.organization_id = authorization_row.organization_id AND change.id = authorization_row.change_id
                AND job.state <> 'accepted');
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION tarantula.write_policy_switched_off() FROM PUBLIC;
CREATE TRIGGER write_policy_switched_off AFTER UPDATE OF offline_write_enabled ON tarantula.write_policy
    FOR EACH ROW WHEN (OLD.offline_write_enabled AND NOT NEW.offline_write_enabled)
    EXECUTE FUNCTION tarantula.write_policy_switched_off();

-- L3: the guard of the INSERT holds the policy row until the commit.
CREATE OR REPLACE FUNCTION tarantula.write_authorizations_insert_guard() RETURNS trigger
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
        WHERE policy.organization_id = NEW.organization_id FOR SHARE;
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

-- L1: only the person who confirmed issues it.
CREATE OR REPLACE FUNCTION tarantula.write_authorization_issue(p_org text, p_change text, p_id bytea, p_agent bytea,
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
    IF NOT FOUND OR tarantula.current_user_id() IS DISTINCT FROM v_change.authorized_by THEN
        RAISE EXCEPTION 'write_authorization: scope' USING ERRCODE = '42501';
    END IF;
    IF v_change.write_authorization IS NOT NULL THEN
        RAISE EXCEPTION 'write_authorization: already_issued' USING ERRCODE = '42501';
    END IF;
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

-- L1, L2: the report is the system's (no person), and a report of work without an authorization on record is refused.
CREATE OR REPLACE FUNCTION tarantula.write_authorization_report(p_org text, p_change text, p_authorization bytea,
    p_agent bytea, p_outcome text, p_offline boolean, p_time_proof text) RETURNS text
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
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'a report of an AGENT is not made in the session of a person' USING ERRCODE = '42501';
    END IF;
    IF p_outcome NOT IN ('applied', 'rejected', 'partial', 'uncertain', 'refused')
        OR p_time_proof NOT IN ('trusted', 'untrusted') OR p_authorization IS NULL OR octet_length(p_authorization) <> 16
        OR p_agent IS NULL OR octet_length(p_agent) <> 16 THEN
        RAISE EXCEPTION 'invalid write authorization report' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_row FROM tarantula.write_authorizations authorization_row
    WHERE authorization_row.organization_id = p_org AND authorization_row.change_id = p_change FOR UPDATE;
    IF NOT FOUND THEN
        -- Nothing on record: only a refusal (no effect) can be taken without the authorization it should name.
        RETURN CASE WHEN p_outcome = 'refused' THEN 'none' ELSE 'mismatch' END;
    END IF;
    IF p_authorization <> v_row.id THEN
        IF p_outcome = 'refused' AND p_authorization = '\x00000000000000000000000000000000'::bytea THEN
            RETURN 'refused_unverifiable';
        END IF;
        RETURN 'mismatch';
    END IF;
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
    IF p_outcome <> 'refused' AND v_row.state = 'issued' AND NOT v_expired THEN
        UPDATE tarantula.write_authorizations SET state = 'used' WHERE id = v_row.id;
    END IF;
    RETURN CASE WHEN v_late THEN 'late_unverified' ELSE 'recorded' END;
END
$$;

-- M4: `prepared -> started` needs an authorization that is issued (the AGENT that starts it is checked by the SERVER,
-- which knows the session; the database does not).
CREATE FUNCTION tarantula.changes_started_needs_authorization() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tarantula.write_authorizations authorization_row
            WHERE authorization_row.organization_id = NEW.organization_id AND authorization_row.change_id = NEW.id
                AND authorization_row.state = 'issued') THEN
        RAISE EXCEPTION 'a start needs an issued authorization' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER changes_started_needs_authorization BEFORE UPDATE ON tarantula.changes
    FOR EACH ROW WHEN (OLD.state = 'prepared' AND NEW.state = 'started')
    EXECUTE FUNCTION tarantula.changes_started_needs_authorization();

-- M2, M4: the job of a change is handed out only to the AGENT its authorization names, only while that authorization
-- is issued, and an offline one only while the organization keeps offline writing on. (0230 version, with those
-- conditions in the branch of `change.apply`.)
CREATE OR REPLACE FUNCTION tarantula.dispatch_candidates(p_agent bytea, p_epoch bigint, p_organization_id text, p_limit integer)
RETURNS TABLE (job_id text, asset_id text, host text, attempt integer, payload jsonb, rest_sha256 bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    organization_active boolean;
BEGIN
    IF p_agent IS NULL OR octet_length(p_agent) <> 16 OR p_epoch IS NULL OR p_organization_id IS NULL
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 16 THEN
        RAISE EXCEPTION 'invalid dispatch request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.agent_job_session(p_agent, p_epoch, p_organization_id) THEN
        RAISE EXCEPTION 'agent session or organization binding is not active' USING ERRCODE = 'PTA01';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = p_organization_id;
    IF organization_active IS TRUE THEN
        RETURN QUERY
        SELECT job.id, job.asset_id, asset.management_ip, job.attempt, job.payload,
               CASE WHEN trust.state = 'approved' AND trust.bound_ip = asset.management_ip
                    THEN trust.certificate_sha256 END
        FROM tarantula.jobs job
        JOIN tarantula.assets asset ON asset.organization_id = job.organization_id AND asset.id = job.asset_id
        LEFT JOIN tarantula.asset_rest_trust trust
            ON trust.organization_id = job.organization_id AND trust.asset_id = job.asset_id
        WHERE job.organization_id = p_organization_id AND job.asset_id IS NOT NULL
            AND job.cancel_requested_at IS NULL
            AND job.authorized_until > clock_timestamp()
            AND ((job.kind <> 'change.apply'
                    AND (job.state = 'accepted' OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp())))
                -- The job of a change is handed out ONCE, only for a prepared change that has its signed authorization
                -- (issued, in the name of THIS AGENT; offline only while the organization keeps it on) and no cancellation.
                OR (job.kind = 'change.apply' AND job.state = 'accepted' AND EXISTS (
                    SELECT 1 FROM tarantula.changes change
                    JOIN tarantula.write_authorizations authorization_row
                        ON authorization_row.organization_id = change.organization_id AND authorization_row.change_id = change.id
                    WHERE change.organization_id = job.organization_id AND change.apply_job_id = job.id
                        AND change.state = 'prepared' AND change.write_authorization IS NOT NULL
                        AND change.cancel_requested_at IS NULL
                        AND authorization_row.state = 'issued' AND authorization_row.agent_instance_id = p_agent
                        AND (NOT authorization_row.offline_ok OR COALESCE((
                            SELECT policy.offline_write_enabled FROM tarantula.write_policy policy
                            WHERE policy.organization_id = change.organization_id), false)))))
            AND asset.deleted_at IS NULL AND asset.management_ip IS NOT NULL AND asset.status <> 'decommissioned'
            -- The AGENT serves the asset in its current package (an ACTIVE status schedule, D1).
            AND EXISTS (
                SELECT 1 FROM tarantula.agent_status_schedules schedule
                WHERE schedule.agent_instance_id = p_agent AND schedule.organization_id = job.organization_id
                    AND schedule.asset_id = job.asset_id AND schedule.status = 'active'
                    AND schedule.expires_at > clock_timestamp())
        ORDER BY job.accepted_at, job.id
        LIMIT p_limit
        FOR UPDATE OF job SKIP LOCKED;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
