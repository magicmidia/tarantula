-- 07-T18, revisao do Senior (DEC-019/130 #2): the authorization is tied to WHAT it authorized.
--
--   1. [ALTA] The authorization named only (policy, rule, action): whoever republished the policy with the same action and
--      OTHER parameters made the engine apply, in the name of the administrator, a correction he never saw. Now each
--      revision records `remediation_sha256` (the hash of the action and the resolved parameters of the rule at the act)
--      and the `policy_revision` observed, and the database only lets the SYSTEM confirm a change whose own step (action +
--      parameters, as stored with the change) hashes to what the latest revision authorized. A republished policy with
--      the same remediation stays covered; with another one it is NOT covered until an administrator renews it. A
--      revision of 0560 has no hash (NULL) and covers nothing: it fails closed and asks for a renewal.
--      The hash is defined HERE, once (`automation_remediation_hash`): the action, a NUL and the canonical text of the
--      `jsonb` parameters; the API and the engine ask the database for it, nobody recomputes it.
--   4. `changes_guard` (REPLACED from its LAST definition, 0560; `grep "FUNCTION tarantula.changes_guard"` finds only 0230
--      and 0560): a person never confirms an AUTOMATIC change, whatever kind of authorization the statement names.
--   7. `automation_authorization_check` (REPLACED; its only definition is 0560) also refuses an asset that is
--      `decommissioned`, as the candidates of the engine and `changes::compute` already do.
--   The revisions guard (0560) is untouched: a revision is still history, and the two new columns are written once, with
--   the revision, by the act of the administrator.

ALTER TABLE tarantula.automation_authorization_revisions
    ADD COLUMN remediation_sha256 bytea CHECK (remediation_sha256 IS NULL OR octet_length(remediation_sha256) = 32),
    ADD COLUMN policy_revision bigint CHECK (policy_revision IS NULL OR policy_revision >= 1);

CREATE FUNCTION tarantula.automation_remediation_hash(p_action text, p_params jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT sha256(convert_to(p_action, 'UTF8') || decode('00', 'hex') || convert_to(COALESCE(p_params, '{}'::jsonb)::text, 'UTF8'))
$$;
REVOKE ALL ON FUNCTION tarantula.automation_remediation_hash(text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.automation_remediation_hash(text, jsonb) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Is the authorization in force for THIS change now? 0560 plus the remediation and the decommissioned asset
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.automation_authorization_check(text, text, bigint, text, text, text, text, text, timestamptz, boolean);

CREATE FUNCTION tarantula.automation_authorization_check(p_org text, p_authorization text, p_revision bigint,
    p_asset text, p_policy text, p_rule text, p_action text, p_remediation bytea, p_authorized_by text,
    p_until timestamptz, p_offline boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_ok boolean;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    -- A revocation, a renewal or a switch-off in flight waits for this transaction (and is seen by the next one).
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:automation:' || p_authorization, 0));
    PERFORM 1 FROM tarantula.automation_settings settings WHERE settings.organization_id = p_org AND settings.enabled FOR SHARE;
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.automation_authorization_revisions revision
        JOIN tarantula.organizations organization ON organization.id = revision.organization_id AND organization.status = 'active'
        JOIN tarantula.automation_settings settings ON settings.organization_id = revision.organization_id AND settings.enabled
        JOIN tarantula.assets asset ON asset.organization_id = revision.organization_id AND asset.id = p_asset
            AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
        WHERE revision.organization_id = p_org AND revision.authorization_id = p_authorization AND revision.revision = p_revision
            AND revision.state = 'active'
            AND revision.revision = (SELECT max(latest.revision) FROM tarantula.automation_authorization_revisions latest
                                     WHERE latest.authorization_id = revision.authorization_id)
            AND revision.policy_id = p_policy AND revision.rule_id = p_rule AND revision.action = p_action
            -- What the change would write is exactly what the administrator authorized (NULL: no hash, covers nothing).
            AND revision.remediation_sha256 IS NOT NULL AND revision.remediation_sha256 = p_remediation
            AND revision.authorized_by = p_authorized_by
            AND revision.valid_until > clock_timestamp() AND p_until <= revision.valid_until
            AND (NOT p_offline OR revision.allow_offline)
            AND (revision.scope_kind = 'organization'
                 OR (revision.scope_kind = 'site' AND revision.scope_site_id = asset.site_id)
                 OR (revision.scope_kind = 'tag' AND asset.tags ? revision.scope_tag)
                 OR (revision.scope_kind = 'asset' AND revision.scope_asset_id = asset.id))
            AND tarantula.automation_owner_active(p_org, revision.authorized_by)) INTO v_ok;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN COALESCE(v_ok, false);
END
$$;
REVOKE ALL ON FUNCTION tarantula.automation_authorization_check(text, text, bigint, text, text, text, text, bytea, text, timestamptz, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.automation_authorization_check(text, text, bigint, text, text, text, text, bytea, text, timestamptz, boolean) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The guard of the change: 0560 (the last definition) plus the hash of the step and "a person never confirms automatic"
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.changes_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moved boolean := NEW.state <> OLD.state;
    instant timestamptz := clock_timestamp();
    actor text := tarantula.current_user_id();
    apply_state text;
    v_steps integer;
    v_policy text;
    v_rule text;
    v_action text;
    v_params jsonb;
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.asset_id <> OLD.asset_id
        OR NEW.origin <> OLD.origin OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
        OR NEW.reason IS DISTINCT FROM OLD.reason OR NEW.action_type <> OLD.action_type
        OR NEW.model_sha256 <> OLD.model_sha256 OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'what was requested and confirmed never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'failed', 'cancelled') THEN
        RAISE EXCEPTION 'a finished change is frozen' USING ERRCODE = '42501';
    END IF;

    -- Written once (a field that has a value keeps it).
    IF (OLD.preview_digest IS NOT NULL AND NEW.preview_digest IS DISTINCT FROM OLD.preview_digest)
        OR (OLD.preview_base_version_id IS NOT NULL AND NEW.preview_base_version_id IS DISTINCT FROM OLD.preview_base_version_id)
        OR (OLD.authorization_kind IS NOT NULL AND NEW.authorization_kind IS DISTINCT FROM OLD.authorization_kind)
        OR (OLD.authorized_by IS NOT NULL AND NEW.authorized_by IS DISTINCT FROM OLD.authorized_by)
        OR (OLD.authorized_at IS NOT NULL AND NEW.authorized_at IS DISTINCT FROM OLD.authorized_at)
        OR (OLD.authorized_until IS NOT NULL AND NEW.authorized_until IS DISTINCT FROM OLD.authorized_until)
        OR (OLD.confirm_reason IS NOT NULL AND NEW.confirm_reason IS DISTINCT FROM OLD.confirm_reason)
        OR (OLD.totp_used IS NOT NULL AND NEW.totp_used IS DISTINCT FROM OLD.totp_used)
        OR (OLD.snapshot_collection_id IS NOT NULL AND NEW.snapshot_collection_id IS DISTINCT FROM OLD.snapshot_collection_id)
        OR (OLD.base_config_version_id IS NOT NULL AND NEW.base_config_version_id IS DISTINCT FROM OLD.base_config_version_id)
        OR (OLD.apply_job_id IS NOT NULL AND NEW.apply_job_id IS DISTINCT FROM OLD.apply_job_id)
        OR (OLD.write_authorization IS NOT NULL AND NEW.write_authorization IS DISTINCT FROM OLD.write_authorization)
        OR (OLD.started_at IS NOT NULL AND NEW.started_at IS DISTINCT FROM OLD.started_at)
        OR (OLD.cancel_requested_at IS NOT NULL AND NEW.cancel_requested_at IS DISTINCT FROM OLD.cancel_requested_at)
        OR (OLD.verification_started_at IS NOT NULL AND NEW.verification_started_at IS DISTINCT FROM OLD.verification_started_at)
        OR (OLD.verify_collection_id IS NOT NULL AND NEW.verify_collection_id IS DISTINCT FROM OLD.verify_collection_id)
        OR (OLD.result_version_id IS NOT NULL AND NEW.result_version_id IS DISTINCT FROM OLD.result_version_id)
        OR (OLD.late_report_at IS NOT NULL AND NEW.late_report_at IS DISTINCT FROM OLD.late_report_at)
        OR (OLD.automation_authorization_id IS NOT NULL AND NEW.automation_authorization_id IS DISTINCT FROM OLD.automation_authorization_id)
        OR (OLD.automation_authorization_revision IS NOT NULL AND NEW.automation_authorization_revision IS DISTINCT FROM OLD.automation_authorization_revision)
        OR (OLD.resolved_by IS NOT NULL AND NEW.resolved_by IS DISTINCT FROM OLD.resolved_by) THEN
        RAISE EXCEPTION 'this field of a change is written once' USING ERRCODE = '42501';
    END IF;
    IF NEW.offline_ok IS DISTINCT FROM OLD.offline_ok AND NOT (OLD.state = 'requested' AND NEW.state = 'authorized') THEN
        RAISE EXCEPTION 'offline writing is decided at the confirmation and never afterwards' USING ERRCODE = '42501';
    END IF;
    IF NEW.write_authorization IS DISTINCT FROM OLD.write_authorization AND OLD.state NOT IN ('authorized', 'prepared') THEN
        RAISE EXCEPTION 'the signed authorization is issued for an authorized or prepared change' USING ERRCODE = '42501';
    END IF;
    IF NEW.cancel_requested_at IS DISTINCT FROM OLD.cancel_requested_at AND NOT (
        OLD.state = 'prepared' AND NEW.state = 'prepared' AND actor IS NOT NULL) THEN
        RAISE EXCEPTION 'a cancellation is requested by a person, of a prepared change' USING ERRCODE = '42501';
    END IF;
    IF NEW.partial_effect AND NOT OLD.partial_effect AND NEW.state <> 'failed' THEN
        RAISE EXCEPTION 'a partial effect belongs to a failure' USING ERRCODE = '42501';
    END IF;
    IF NEW.reconciled AND NOT OLD.reconciled AND NOT (OLD.state = 'uncertain' AND NEW.state = 'completed') THEN
        RAISE EXCEPTION 'a reconciliation closes an uncertain change as completed' USING ERRCODE = '42501';
    END IF;
    IF NEW.late_report_at IS DISTINCT FROM OLD.late_report_at AND OLD.state <> 'uncertain' THEN
        RAISE EXCEPTION 'a late report is of an uncertain change' USING ERRCODE = '42501';
    END IF;

    IF moved THEN
        IF (OLD.state, NEW.state) NOT IN (
            ('requested', 'authorized'), ('requested', 'cancelled'),
            ('authorized', 'prepared'), ('authorized', 'failed'), ('authorized', 'cancelled'),
            ('prepared', 'started'), ('prepared', 'verifying'), ('prepared', 'failed'),
            ('prepared', 'uncertain'), ('prepared', 'cancelled'),
            ('started', 'verifying'), ('started', 'failed'), ('started', 'uncertain'),
            ('verifying', 'completed'), ('verifying', 'failed'),
            ('uncertain', 'verifying'), ('uncertain', 'completed'), ('uncertain', 'failed')
        ) THEN
            RAISE EXCEPTION 'invalid change transition % -> %', OLD.state, NEW.state USING ERRCODE = '42501';
        END IF;
        -- Who: the system moves what happens at the equipment; a person decides, cancels and resolves.
        IF actor IS NOT NULL AND (
            (OLD.state, NEW.state) IN (
                ('authorized', 'prepared'), ('authorized', 'failed'), ('prepared', 'started'),
                ('prepared', 'verifying'), ('prepared', 'failed'), ('prepared', 'uncertain'),
                ('started', 'verifying'), ('started', 'failed'), ('started', 'uncertain'),
                ('verifying', 'completed'), ('verifying', 'failed'), ('uncertain', 'verifying'))
            OR (OLD.state = 'uncertain' AND NEW.resolved_by IS NULL)) THEN
            RAISE EXCEPTION 'a person does not make a transition that belongs to the system' USING ERRCODE = '42501';
        END IF;
        IF actor IS NULL AND ((OLD.state, NEW.state) IN (
                ('requested', 'cancelled'), ('authorized', 'cancelled'))
            -- Only the system confirms an AUTOMATIC change (07-T18); a person never does it for it.
            OR ((OLD.state, NEW.state) = ('requested', 'authorized') AND NEW.authorization_kind IS DISTINCT FROM 'automation')
            OR (OLD.state = 'uncertain' AND NEW.resolved_by IS NOT NULL)) THEN
            RAISE EXCEPTION 'only a person confirms, cancels or resolves' USING ERRCODE = '42501';
        END IF;

        IF NEW.state = 'authorized' THEN
            -- The other half of the rule above (0560 only wrote it): a person never confirms an automatic change.
            IF actor IS NOT NULL AND OLD.origin = 'automatic' THEN
                RAISE EXCEPTION 'only the system confirms an automatic change' USING ERRCODE = '42501';
            END IF;
            IF NEW.authorization_kind = 'automation' THEN
                -- 07-T18: the accept of the SYSTEM, only under an authorization of automation that is in force now.
                SELECT count(*), min(step.policy_id), min(step.rule_id), min(step.action), (array_agg(step.params))[1]
                INTO v_steps, v_policy, v_rule, v_action, v_params
                FROM tarantula.change_steps_def step
                WHERE step.organization_id = NEW.organization_id AND step.change_id = NEW.id;
                IF actor IS NOT NULL OR OLD.origin <> 'automatic' OR NEW.automation_authorization_id IS NULL
                    OR NEW.authorized_by IS NULL OR NEW.authorized_until IS NULL OR NEW.authorized_until <= instant
                    OR NEW.confirm_reason IS NULL OR NEW.totp_used IS DISTINCT FROM false
                    OR NEW.preview_digest IS NULL OR NEW.preview_base_version_id IS NULL
                    OR v_steps <> 1 OR v_policy IS NULL OR v_rule IS NULL THEN
                    RAISE EXCEPTION 'an automatic confirmation names the authorization, the preview, a window that has not ended and one step of a rule' USING ERRCODE = '42501';
                END IF;
                IF NOT tarantula.automation_authorization_check(NEW.organization_id, NEW.automation_authorization_id,
                        NEW.automation_authorization_revision, NEW.asset_id, v_policy, v_rule, v_action,
                        tarantula.automation_remediation_hash(v_action, v_params),
                        NEW.authorized_by, NEW.authorized_until, NEW.offline_ok) THEN
                    RAISE EXCEPTION 'the authorization of automation does not cover this change now' USING ERRCODE = '42501';
                END IF;
            ELSE
                -- The accept (DEC-071). The grant is the SERVER's decision (Rust, under lock); here: a person
                -- with an active vinculo, a reason and a window that has not ended.
                IF NEW.authorization_kind IS DISTINCT FROM 'user' OR NEW.authorized_by IS DISTINCT FROM actor
                    OR NEW.authorized_until IS NULL OR NEW.authorized_until <= instant OR NEW.confirm_reason IS NULL
                    OR NEW.totp_used IS NULL OR NEW.preview_digest IS NULL OR NEW.preview_base_version_id IS NULL THEN
                    RAISE EXCEPTION 'a confirmation names the person, the preview, the reason and a window that has not ended' USING ERRCODE = '42501';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM tarantula.memberships membership
                        WHERE membership.organization_id = NEW.organization_id AND membership.user_id = actor
                            AND membership.status = 'active'
                            AND membership.role IN ('organization_administrator', 'operator')) THEN
                    RAISE EXCEPTION 'whoever confirms needs an active vinculo to the organization' USING ERRCODE = '42501';
                END IF;
            END IF;
            NEW.authorized_at := instant;
        ELSIF NEW.state = 'prepared' THEN
            IF NEW.base_config_version_id IS DISTINCT FROM NEW.preview_base_version_id OR NEW.apply_job_id IS NULL
                OR NEW.snapshot_collection_id IS NULL OR NEW.authorized_until <= instant THEN
                RAISE EXCEPTION 'a change is prepared over the base that was previewed, with a job, inside its window' USING ERRCODE = '42501';
            END IF;
        ELSIF NEW.state = 'started' THEN
            IF NEW.write_authorization IS NULL OR NEW.authorized_until <= instant OR OLD.cancel_requested_at IS NOT NULL THEN
                RAISE EXCEPTION 'a start needs the signed authorization, a window that has not ended and no cancellation' USING ERRCODE = '42501';
            END IF;
            NEW.started_at := instant;
        ELSIF NEW.state = 'verifying' THEN
            IF OLD.state = 'prepared' AND NOT OLD.offline_ok THEN
                RAISE EXCEPTION 'without offline authorization the SERVER must have seen the start' USING ERRCODE = '42501';
            END IF;
            IF OLD.state = 'uncertain' AND NEW.late_report_at IS NULL THEN
                RAISE EXCEPTION 'an uncertain change goes on only by the late report of its AGENT' USING ERRCODE = '42501';
            END IF;
            NEW.verification_started_at := instant;
        ELSIF NEW.state = 'completed' THEN
            IF OLD.state = 'verifying' AND NEW.result_version_id IS NULL THEN
                RAISE EXCEPTION 'a change is completed over the version its verification recorded' USING ERRCODE = '42501';
            END IF;
            IF OLD.state = 'uncertain' AND NOT NEW.reconciled AND NEW.resolved_by IS NULL THEN
                RAISE EXCEPTION 'an uncertain change is completed by a reconciliation or by a person' USING ERRCODE = '42501';
            END IF;
        ELSIF NEW.state = 'failed' THEN
            IF NEW.state_code IS NULL THEN
                RAISE EXCEPTION 'a failure has a code' USING ERRCODE = '42501';
            END IF;
            IF OLD.state = 'prepared' AND NEW.state_code = 'delivery_expired' AND OLD.offline_ok THEN
                RAISE EXCEPTION 'a delivered change that may run offline is not closed by a lease' USING ERRCODE = '42501';
            END IF;
            IF OLD.state = 'uncertain' AND NEW.resolved_by IS NULL AND NEW.late_report_at IS NULL THEN
                RAISE EXCEPTION 'an uncertain change is failed by its late report or by a person' USING ERRCODE = '42501';
            END IF;
        ELSIF NEW.state = 'uncertain' THEN
            IF NEW.state_code IS NULL OR (OLD.state = 'prepared' AND NOT OLD.offline_ok) THEN
                RAISE EXCEPTION 'only a change that may have run offline becomes uncertain without having started' USING ERRCODE = '42501';
            END IF;
        ELSIF NEW.state = 'cancelled' THEN
            IF OLD.state = 'prepared' THEN
                SELECT job.state INTO apply_state FROM tarantula.jobs job
                WHERE job.organization_id = OLD.organization_id AND job.id = OLD.apply_job_id;
                IF apply_state IS DISTINCT FROM 'accepted' AND NOT (
                    OLD.cancel_requested_at IS NOT NULL
                    AND (NEW.state_code = 'refused' OR (NEW.state_code = 'lease_expired' AND NOT OLD.offline_ok))) THEN
                    RAISE EXCEPTION 'a delivered change is cancelled only with proof that nothing was written' USING ERRCODE = '42501';
                END IF;
            END IF;
        END IF;
        IF NEW.state IN ('completed', 'failed') AND OLD.state = 'uncertain' THEN
            IF NEW.resolved_by IS NOT NULL AND (NEW.resolved_by IS DISTINCT FROM actor OR NEW.resolution_note IS NULL) THEN
                RAISE EXCEPTION 'a resolution is attributed to the person who makes it, with a note' USING ERRCODE = '42501';
            END IF;
        END IF;
    ELSE
        IF OLD.state = 'uncertain' AND (NEW.resolved_by IS DISTINCT FROM OLD.resolved_by) THEN
            RAISE EXCEPTION 'an uncertain change leaves that state only by a decision' USING ERRCODE = '42501';
        END IF;
    END IF;

    NEW.row_version := OLD.row_version + 1;
    NEW.updated_at := instant;
    RETURN NEW;
END
$$;
