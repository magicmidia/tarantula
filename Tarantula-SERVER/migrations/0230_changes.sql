-- 04-T5 (DEC-019/020/035/036/071/126 #4/129 P-42/P-47): changes to equipment. One change = one asset and
-- an ordered list of 1 to 20 steps (an action published in the model and literal parameter values); what
-- the person confirms is the command the model renders (the `digest` of the preview), never anything else.
--
--   * Two independent locks (index, rule 1): the `change.apply` grant of whoever confirms (the SERVER,
--     Rust, decides it and holds it until commit; the database only refuses a confirmation by someone
--     without an active vinculo) and the signed `WriteAuthorization` the AGENT verifies (04-T7, which
--     fills `changes.write_authorization`). A change is dispatched only with both.
--   * `changes_guard` is the state machine (the same table as `tarantula_contracts::change::
--     transition_allowed`, which a test compares): any other transition, a finished change that is
--     touched, a write-once field that is written twice, a system transition by a person and a person's
--     transition by the system are refused, for the runtime and for the schema owner alike.
--   * Every transition leaves an immutable row in `change_events` (trigger below; the runtime cannot
--     insert, update or delete it; the owner cannot update, delete or truncate it).
--   * `uncertain` leaves only by a person (`resolved_by`, a note), by the late report of the SAME AGENT
--     and fencing token (`late_report_at`) or by a reconciliation read (`reconciled`). The job of a change
--     (`kind = 'change.apply'`) is NEVER dispatched twice, never retried and, when the AGENT may have
--     started it without a `JobStart` (offline), never closed by a lease: the replaced `jobs_guard` below.
--   * Hashes of content (`change_evidence`) are readable by administrators only and never reach
--     `change_events`, the audit trail or the outbox (index, rule 12).
--   * The cycle of automatic corrections (P-47) is counted from `changes` themselves (non-manual changes
--     born in 24 running hours for the same asset, policy and rule, after the last release); the block is
--     a row (`change_cycle_blocks`) that only a person with `automation.manage` releases (Rust checks the
--     capability; the guard demands an acting person and a reason).
--   * `reauth_throttles`: the brute force of the TOTP code that confirms (index, rule 13): 5 failures in
--     15 minutes lock the user, in that organization, for 15 minutes (provisional).
--
-- Codes of the routines: PTA20 (organization context), 42501 (a guard refused), PTA61 (locked: wait).

-- ---------------------------------------------------------------------------------------------
-- Settings and the throttle of the TOTP that confirms
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.change_settings (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations (id),
    -- P-42: confirming a correction that writes needs a fresh TOTP; ON by default (no row = on).
    totp_required boolean NOT NULL DEFAULT true,
    updated_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0)
);

CREATE FUNCTION tarantula.change_settings_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.organization_id <> OLD.organization_id THEN
            RAISE EXCEPTION 'the organization of a setting never changes' USING ERRCODE = '42501';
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
CREATE TRIGGER change_settings_guard BEFORE INSERT OR UPDATE ON tarantula.change_settings
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_settings_guard();
ALTER TABLE tarantula.change_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY change_settings_scope ON tarantula.change_settings
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.change_settings FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.change_settings TO tarantula_runtime;
GRANT INSERT (organization_id, totp_required) ON tarantula.change_settings TO tarantula_runtime;
GRANT UPDATE (totp_required) ON tarantula.change_settings TO tarantula_runtime;

CREATE TABLE tarantula.reauth_throttles (
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    user_id text NOT NULL REFERENCES tarantula.users (id),
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    window_started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    locked_until timestamptz,
    PRIMARY KEY (organization_id, user_id)
);
ALTER TABLE tarantula.reauth_throttles ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.reauth_throttles FORCE ROW LEVEL SECURITY;
-- Only the routines below touch it (they run as the owner, for the person of the context).
CREATE POLICY reauth_throttles_scope ON tarantula.reauth_throttles
    USING (organization_id = tarantula.current_organization_id() AND user_id = tarantula.current_user_id())
    WITH CHECK (organization_id = tarantula.current_organization_id() AND user_id = tarantula.current_user_id());
REVOKE ALL ON tarantula.reauth_throttles FROM PUBLIC, tarantula_runtime;

-- Seconds the person of the context is still locked out in this organization (0: not locked).
CREATE FUNCTION tarantula.reauth_locked_seconds(p_org text) RETURNS integer
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_until timestamptz;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'the organization or the person of the context is not the requested one' USING ERRCODE = 'PTA20';
    END IF;
    SELECT locked_until INTO v_until FROM tarantula.reauth_throttles
    WHERE organization_id = p_org AND user_id = tarantula.current_user_id();
    RETURN CASE WHEN v_until IS NOT NULL AND v_until > clock_timestamp()
        THEN ceil(extract(epoch FROM v_until - clock_timestamp()))::integer ELSE 0 END;
END
$$;

-- A wrong or reused code: counts a failure; the fifth in the window locks. Returns the seconds locked.
CREATE FUNCTION tarantula.reauth_record_failure(p_org text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_row tarantula.reauth_throttles%ROWTYPE;
    v_now timestamptz := clock_timestamp();
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'the organization or the person of the context is not the requested one' USING ERRCODE = 'PTA20';
    END IF;
    INSERT INTO tarantula.reauth_throttles (organization_id, user_id, failures, window_started_at)
    VALUES (p_org, tarantula.current_user_id(), 0, v_now)
    ON CONFLICT (organization_id, user_id) DO NOTHING;
    SELECT * INTO v_row FROM tarantula.reauth_throttles
    WHERE organization_id = p_org AND user_id = tarantula.current_user_id() FOR UPDATE;
    IF v_row.window_started_at < v_now - interval '15 minutes' THEN
        v_row.failures := 0;
        v_row.window_started_at := v_now;
    END IF;
    v_row.failures := v_row.failures + 1;
    UPDATE tarantula.reauth_throttles
    SET failures = CASE WHEN v_row.failures >= 5 THEN 0 ELSE v_row.failures END,
        window_started_at = v_row.window_started_at,
        locked_until = CASE WHEN v_row.failures >= 5 THEN v_now + interval '15 minutes' ELSE locked_until END
    WHERE organization_id = p_org AND user_id = tarantula.current_user_id();
    RETURN tarantula.reauth_locked_seconds(p_org);
END
$$;

-- A code that was right: the failures are forgotten (a lock that has not ended is not lifted by it: the
-- caller checks `reauth_locked_seconds` first).
CREATE FUNCTION tarantula.reauth_clear(p_org text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() OR tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'the organization or the person of the context is not the requested one' USING ERRCODE = 'PTA20';
    END IF;
    UPDATE tarantula.reauth_throttles SET failures = 0, locked_until = NULL
    WHERE organization_id = p_org AND user_id = tarantula.current_user_id()
        AND (locked_until IS NULL OR locked_until <= clock_timestamp());
END
$$;
REVOKE ALL ON FUNCTION tarantula.reauth_locked_seconds(text), tarantula.reauth_record_failure(text),
    tarantula.reauth_clear(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.reauth_locked_seconds(text), tarantula.reauth_record_failure(text),
    tarantula.reauth_clear(text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Changes
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.changes (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    asset_id text NOT NULL,
    origin text NOT NULL CHECK (origin IN ('manual', 'approval', 'automatic')),
    state text NOT NULL DEFAULT 'requested' CHECK (state IN (
        'requested', 'authorized', 'prepared', 'started', 'verifying', 'completed', 'failed', 'uncertain', 'cancelled')),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    -- A person for a manual change; NULL when the SYSTEM asked (a policy evaluation).
    requested_by text REFERENCES tarantula.users (id),
    reason text CHECK (reason IS NULL OR (char_length(reason) BETWEEN 3 AND 300 AND reason !~ '[[:cntrl:]]')),
    -- The type of write ceiling (DEC-035, 04-T7) the change belongs to.
    action_type text NOT NULL CHECK (action_type IN ('manual', 'remediation', 'restore')),
    model_sha256 bytea NOT NULL CHECK (octet_length(model_sha256) = 32),
    -- What the person confirmed: the digest of the preview and the version it was computed over. Set at the
    -- confirmation (a change the system asked for is born without a preview) and never changed afterwards.
    preview_digest bytea CHECK (preview_digest IS NULL OR octet_length(preview_digest) = 32),
    preview_base_version_id bytea CHECK (preview_base_version_id IS NULL OR octet_length(preview_base_version_id) = 16),
    -- The confirmation (the ACCEPT, DEC-071): who, how, why and until when the accepted work is valid.
    authorization_kind text CHECK (authorization_kind IN ('user', 'automation')),
    authorized_by text REFERENCES tarantula.users (id),
    authorized_at timestamptz,
    authorized_until timestamptz,
    confirm_reason text CHECK (confirm_reason IS NULL OR (char_length(confirm_reason) BETWEEN 3 AND 300 AND confirm_reason !~ '[[:cntrl:]]')),
    totp_used boolean,
    -- DEC-020: writing while the SERVER is out of reach, only when the organization enabled it and the
    -- confirmation asked for it. Decided at the confirmation, never changed afterwards.
    offline_ok boolean NOT NULL DEFAULT false,
    -- The snapshot collection (a plain collection request of the asset) and the base it fixed.
    snapshot_collection_id text,
    base_config_version_id bytea CHECK (base_config_version_id IS NULL OR octet_length(base_config_version_id) = 16),
    -- The job the AGENT receives and the signed authorization it verifies (filled by 04-T7).
    apply_job_id text,
    write_authorization bytea CHECK (write_authorization IS NULL OR octet_length(write_authorization) BETWEEN 1 AND 8192),
    started_at timestamptz,
    cancel_requested_at timestamptz,
    -- The verification: the collection that follows the write and the version it recorded (what tells a
    -- change of Tarantula from an "external" one, 04-T12).
    verification_started_at timestamptz,
    verify_collection_id text,
    result_version_id bytea CHECK (result_version_id IS NULL OR octet_length(result_version_id) = 16),
    partial_effect boolean NOT NULL DEFAULT false,
    -- How `uncertain` ended or why a state was entered (a closed vocabulary of codes, never output).
    state_code text CHECK (state_code IS NULL OR state_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    late_report_at timestamptz,
    reconciled boolean NOT NULL DEFAULT false,
    resolved_by text REFERENCES tarantula.users (id),
    resolution_note text CHECK (resolution_note IS NULL OR (char_length(resolution_note) BETWEEN 3 AND 500 AND resolution_note !~ '[[:cntrl:]]')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    FOREIGN KEY (organization_id, apply_job_id) REFERENCES tarantula.jobs (organization_id, id),
    UNIQUE (organization_id, id),
    CONSTRAINT changes_origin_requester CHECK ((origin = 'manual') = (requested_by IS NOT NULL)),
    CONSTRAINT changes_authorized_shape CHECK (
        (authorization_kind IS NULL) = (authorized_at IS NULL)
        AND (authorization_kind IS NULL) = (authorized_until IS NULL)
        AND (authorization_kind IS NULL) = (confirm_reason IS NULL)),
    CONSTRAINT changes_state_by_progress CHECK (state IN ('requested', 'cancelled') OR authorization_kind IS NOT NULL),
    FOREIGN KEY (organization_id, snapshot_collection_id) REFERENCES tarantula.collection_requests (organization_id, id),
    FOREIGN KEY (organization_id, verify_collection_id) REFERENCES tarantula.collection_requests (organization_id, id)
);
-- A change per asset at a time (requested .. uncertain). `uncertain` keeps the lock until a decision.
CREATE UNIQUE INDEX changes_one_open_per_asset ON tarantula.changes (organization_id, asset_id)
    WHERE state IN ('requested', 'authorized', 'prepared', 'started', 'verifying', 'uncertain');
CREATE INDEX changes_by_organization ON tarantula.changes (organization_id, created_at DESC, id);
CREATE INDEX changes_by_asset ON tarantula.changes (organization_id, asset_id, created_at DESC);
CREATE INDEX changes_awaiting_work ON tarantula.changes (state, updated_at)
    WHERE state IN ('authorized', 'prepared', 'started', 'verifying');
CREATE INDEX changes_by_apply_job ON tarantula.changes (organization_id, apply_job_id) WHERE apply_job_id IS NOT NULL;

-- The steps, frozen with the change: the list that was previewed and confirmed is the list that runs.
CREATE TABLE tarantula.change_steps_def (
    organization_id text NOT NULL,
    change_id text NOT NULL,
    ord smallint NOT NULL CHECK (ord BETWEEN 1 AND 20),
    action text NOT NULL CHECK (action ~ '^[a-z][a-z0-9_]{0,63}$'),
    params jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(params) = 'object' AND octet_length(params::text) <= 4096),
    rule_id text CHECK (rule_id IS NULL OR rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    policy_id text,
    PRIMARY KEY (organization_id, change_id, ord),
    FOREIGN KEY (organization_id, change_id) REFERENCES tarantula.changes (organization_id, id),
    CONSTRAINT change_steps_rule_policy CHECK ((rule_id IS NULL) = (policy_id IS NULL))
);
CREATE INDEX change_steps_by_rule ON tarantula.change_steps_def (organization_id, policy_id, rule_id)
    WHERE rule_id IS NOT NULL;

-- The preview, so its digest can be RECOMPUTED at the confirmation with today's state (10 minutes).
CREATE TABLE tarantula.change_previews (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    -- Set when the preview is of an existing change (`POST changes/{id}/preview`).
    change_id text,
    created_by text NOT NULL REFERENCES tarantula.users (id),
    steps jsonb NOT NULL CHECK (jsonb_typeof(steps) = 'array' AND octet_length(steps::text) <= 32768),
    model_sha256 bytea NOT NULL CHECK (octet_length(model_sha256) = 32),
    base_version_id bytea NOT NULL CHECK (octet_length(base_version_id) = 16),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    FOREIGN KEY (organization_id, change_id) REFERENCES tarantula.changes (organization_id, id),
    UNIQUE (organization_id, id),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '1 hour')
);
CREATE INDEX change_previews_by_change ON tarantula.change_previews (organization_id, change_id, created_at DESC)
    WHERE change_id IS NOT NULL;

-- The immutable trail of transitions: ids, states and codes, never a command, a parameter or a hash.
CREATE TABLE tarantula.change_events (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    change_id text NOT NULL,
    seq bigint NOT NULL CHECK (seq > 0),
    from_state text,
    to_state text NOT NULL,
    actor_user_id text REFERENCES tarantula.users (id),
    code text CHECK (code IS NULL OR code ~ '^[a-z][a-z0-9_]{0,47}$'),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, change_id) REFERENCES tarantula.changes (organization_id, id),
    UNIQUE (organization_id, change_id, seq)
);

-- Hashes of content (the normalized configuration before and after the write): administrators only.
CREATE TABLE tarantula.change_evidence (
    organization_id text NOT NULL,
    change_id text NOT NULL,
    base_sha256 bytea CHECK (base_sha256 IS NULL OR octet_length(base_sha256) = 32),
    post_sha256 bytea CHECK (post_sha256 IS NULL OR octet_length(post_sha256) = 32),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, change_id),
    FOREIGN KEY (organization_id, change_id) REFERENCES tarantula.changes (organization_id, id)
);

-- The block of a rule on an asset after the cycle limit (P-47). Released by a person, once.
CREATE TABLE tarantula.change_cycle_blocks (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    policy_id text NOT NULL,
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    blocked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    released_by text REFERENCES tarantula.users (id),
    released_at timestamptz,
    release_reason text CHECK (release_reason IS NULL OR (char_length(release_reason) BETWEEN 3 AND 300 AND release_reason !~ '[[:cntrl:]]')),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    UNIQUE (organization_id, id),
    CONSTRAINT change_cycle_blocks_release_shape CHECK (
        (released_at IS NULL) = (released_by IS NULL) AND (released_at IS NULL) = (release_reason IS NULL))
);
CREATE UNIQUE INDEX change_cycle_blocks_one_open ON tarantula.change_cycle_blocks (organization_id, asset_id, policy_id, rule_id)
    WHERE released_at IS NULL;
CREATE INDEX change_cycle_blocks_by_pair ON tarantula.change_cycle_blocks (organization_id, asset_id, policy_id, rule_id, released_at DESC);

-- ---------------------------------------------------------------------------------------------
-- The guards
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.changes_guard_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.state <> 'requested' OR NEW.row_version <> 1 OR NEW.authorization_kind IS NOT NULL
        OR NEW.apply_job_id IS NOT NULL OR NEW.write_authorization IS NOT NULL OR NEW.offline_ok THEN
        RAISE EXCEPTION 'a change is born requested' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER changes_guard_insert BEFORE INSERT ON tarantula.changes
    FOR EACH ROW EXECUTE FUNCTION tarantula.changes_guard_insert();

CREATE FUNCTION tarantula.changes_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moved boolean := NEW.state <> OLD.state;
    instant timestamptz := clock_timestamp();
    actor text := tarantula.current_user_id();
    apply_state text;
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
                ('requested', 'authorized'), ('requested', 'cancelled'), ('authorized', 'cancelled'))
            OR (OLD.state = 'uncertain' AND NEW.resolved_by IS NOT NULL)) THEN
            RAISE EXCEPTION 'only a person confirms, cancels or resolves' USING ERRCODE = '42501';
        END IF;

        IF NEW.state = 'authorized' THEN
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
CREATE TRIGGER changes_guard BEFORE UPDATE ON tarantula.changes
    FOR EACH ROW EXECUTE FUNCTION tarantula.changes_guard();

-- The trail: one immutable row per birth, transition or cancellation request.
CREATE FUNCTION tarantula.changes_log() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO tarantula.change_events (organization_id, change_id, seq, from_state, to_state, actor_user_id, code)
        VALUES (NEW.organization_id, NEW.id, NEW.row_version, NULL, NEW.state, tarantula.current_user_id(), NULL);
    ELSIF NEW.state <> OLD.state OR NEW.cancel_requested_at IS DISTINCT FROM OLD.cancel_requested_at THEN
        INSERT INTO tarantula.change_events (organization_id, change_id, seq, from_state, to_state, actor_user_id, code)
        VALUES (NEW.organization_id, NEW.id, NEW.row_version, OLD.state, NEW.state, tarantula.current_user_id(),
            CASE WHEN NEW.state = OLD.state THEN 'cancel_requested' ELSE NEW.state_code END);
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION tarantula.changes_log() FROM PUBLIC;
CREATE TRIGGER changes_log AFTER INSERT OR UPDATE ON tarantula.changes
    FOR EACH ROW EXECUTE FUNCTION tarantula.changes_log();

CREATE FUNCTION tarantula.change_history_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the history of a change is never rewritten' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER change_events_frozen BEFORE UPDATE OR DELETE ON tarantula.change_events
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_history_frozen();
CREATE TRIGGER change_events_no_truncate BEFORE TRUNCATE ON tarantula.change_events
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.change_history_frozen();
CREATE TRIGGER change_steps_frozen BEFORE UPDATE OR DELETE ON tarantula.change_steps_def
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_history_frozen();
CREATE TRIGGER change_steps_no_truncate BEFORE TRUNCATE ON tarantula.change_steps_def
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.change_history_frozen();
CREATE TRIGGER change_previews_frozen BEFORE UPDATE ON tarantula.change_previews
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_history_frozen();

-- A step enters only while the change is still `requested`.
CREATE FUNCTION tarantula.change_steps_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tarantula.changes change
            WHERE change.organization_id = NEW.organization_id AND change.id = NEW.change_id AND change.state = 'requested') THEN
        RAISE EXCEPTION 'the steps are written with the change, while it is requested' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER change_steps_guard BEFORE INSERT ON tarantula.change_steps_def
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_steps_guard();

-- Evidence: written by the report path (organization context), never rewritten once complete.
CREATE FUNCTION tarantula.change_evidence_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' OR (TG_OP = 'UPDATE' AND (
            (OLD.base_sha256 IS NOT NULL AND NEW.base_sha256 IS DISTINCT FROM OLD.base_sha256)
            OR (OLD.post_sha256 IS NOT NULL AND NEW.post_sha256 IS DISTINCT FROM OLD.post_sha256)
            OR NEW.change_id <> OLD.change_id)) THEN
        RAISE EXCEPTION 'the evidence of a change is written once' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER change_evidence_guard BEFORE UPDATE OR DELETE ON tarantula.change_evidence
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_evidence_guard();

CREATE FUNCTION tarantula.change_cycle_blocks_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- Only the system (a policy evaluation) blocks; a person releases.
        IF tarantula.current_user_id() IS NOT NULL OR NEW.released_at IS NOT NULL THEN
            RAISE EXCEPTION 'a block is raised by the system, open' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.asset_id <> OLD.asset_id
        OR NEW.policy_id <> OLD.policy_id OR NEW.rule_id <> OLD.rule_id OR NEW.blocked_at <> OLD.blocked_at THEN
        RAISE EXCEPTION 'the identity of a block never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.released_at IS NOT NULL THEN
        RAISE EXCEPTION 'a released block is history' USING ERRCODE = '42501';
    END IF;
    IF NEW.released_by IS DISTINCT FROM tarantula.current_user_id() OR NEW.released_by IS NULL THEN
        RAISE EXCEPTION 'a block is released by the person who acts' USING ERRCODE = '42501';
    END IF;
    NEW.released_at := clock_timestamp();
    NEW.row_version := OLD.row_version + 1;
    RETURN NEW;
END
$$;
CREATE TRIGGER change_cycle_blocks_guard BEFORE INSERT OR UPDATE ON tarantula.change_cycle_blocks
    FOR EACH ROW EXECUTE FUNCTION tarantula.change_cycle_blocks_guard();

-- ---------------------------------------------------------------------------------------------
-- Row-level security and grants
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.changes FORCE ROW LEVEL SECURITY;
CREATE POLICY changes_scope ON tarantula.changes
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
-- Who asked: a person asks for a manual change in their own name; the system (no person in the context)
-- asks for the others.
CREATE POLICY changes_insert_requester ON tarantula.changes AS RESTRICTIVE FOR INSERT
    WITH CHECK (
        (origin = 'manual' AND requested_by = tarantula.current_user_id())
        OR (origin <> 'manual' AND requested_by IS NULL AND tarantula.current_user_id() IS NULL));
REVOKE ALL ON tarantula.changes FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.changes TO tarantula_runtime;
GRANT INSERT (organization_id, asset_id, origin, requested_by, reason, action_type, model_sha256)
    ON tarantula.changes TO tarantula_runtime;
GRANT UPDATE (state, state_code, preview_digest, preview_base_version_id, authorization_kind, authorized_by, authorized_until, confirm_reason, totp_used,
    offline_ok, snapshot_collection_id, base_config_version_id, apply_job_id, cancel_requested_at,
    verify_collection_id, result_version_id, partial_effect, late_report_at, reconciled, resolved_by,
    resolution_note) ON tarantula.changes TO tarantula_runtime;

ALTER TABLE tarantula.change_steps_def ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_steps_def FORCE ROW LEVEL SECURITY;
CREATE POLICY change_steps_scope ON tarantula.change_steps_def
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.change_steps_def FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.change_steps_def TO tarantula_runtime;
GRANT INSERT (organization_id, change_id, ord, action, params, rule_id, policy_id) ON tarantula.change_steps_def TO tarantula_runtime;

ALTER TABLE tarantula.change_previews ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_previews FORCE ROW LEVEL SECURITY;
CREATE POLICY change_previews_scope ON tarantula.change_previews
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY change_previews_insert_creator ON tarantula.change_previews AS RESTRICTIVE FOR INSERT
    WITH CHECK (created_by = tarantula.current_user_id());
REVOKE ALL ON tarantula.change_previews FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.change_previews TO tarantula_runtime;
GRANT INSERT (organization_id, asset_id, change_id, created_by, steps, model_sha256, base_version_id, digest, expires_at)
    ON tarantula.change_previews TO tarantula_runtime;

ALTER TABLE tarantula.change_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_events FORCE ROW LEVEL SECURITY;
CREATE POLICY change_events_read ON tarantula.change_events FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY change_events_insert ON tarantula.change_events FOR INSERT
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.change_events FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.change_events TO tarantula_runtime;

ALTER TABLE tarantula.change_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_evidence FORCE ROW LEVEL SECURITY;
-- Administrators read it; the system (no person in the context: the report of an AGENT, the worker) needs to see
-- the row it completes. A person who is not an administrator sees nothing.
CREATE POLICY change_evidence_read ON tarantula.change_evidence FOR SELECT
    USING (tarantula.is_organization_administrator(organization_id)
        OR (tarantula.current_user_id() IS NULL AND organization_id = tarantula.current_organization_id()));
CREATE POLICY change_evidence_write ON tarantula.change_evidence FOR INSERT
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY change_evidence_update ON tarantula.change_evidence FOR UPDATE
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.change_evidence FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.change_evidence TO tarantula_runtime;
GRANT INSERT (organization_id, change_id, base_sha256, post_sha256) ON tarantula.change_evidence TO tarantula_runtime;
GRANT UPDATE (post_sha256) ON tarantula.change_evidence TO tarantula_runtime;

ALTER TABLE tarantula.change_cycle_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.change_cycle_blocks FORCE ROW LEVEL SECURITY;
CREATE POLICY change_cycle_blocks_scope ON tarantula.change_cycle_blocks
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
    WITH CHECK (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
REVOKE ALL ON tarantula.change_cycle_blocks FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.change_cycle_blocks TO tarantula_runtime;
GRANT INSERT (organization_id, asset_id, policy_id, rule_id) ON tarantula.change_cycle_blocks TO tarantula_runtime;
GRANT UPDATE (released_by, release_reason) ON tarantula.change_cycle_blocks TO tarantula_runtime;

-- The actions the SYSTEM records (nobody acted): what happened at the equipment, as the AGENT reported it
-- or the supervisor found it, and the block of a cycle.
CREATE POLICY audit_events_insert_changes ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND action IN ('change.prepared', 'change.started', 'change.verifying', 'change.completed',
            'change.failed', 'change.uncertain', 'change.cancelled', 'change.late_report',
            'change.cycle_blocked', 'change.requested')
        AND outcome IN ('accepted', 'completed', 'failed'));

-- ---------------------------------------------------------------------------------------------
-- The job of a change (kind = 'change.apply'): what the dispatch and the supervisor do NOT do to it
-- ---------------------------------------------------------------------------------------------

-- A change job has an asset and a window but no collection request.
ALTER TABLE tarantula.jobs DROP CONSTRAINT jobs_collection_shape;
ALTER TABLE tarantula.jobs ADD CONSTRAINT jobs_collection_shape CHECK (
    (asset_id IS NULL) = (authorized_until IS NULL)
    AND (kind = 'change.apply' OR (collection_id IS NULL) = (asset_id IS NULL))
    AND (kind <> 'change.apply' OR (collection_id IS NULL AND asset_id IS NOT NULL)));

-- One open COLLECTION per asset, as before; the change has its own index (`changes_one_open_per_asset`) and
-- its job, which may stay handed out for as long as an offline report takes, must not block the reads.
DROP INDEX tarantula.jobs_one_open_collection_per_asset;
CREATE UNIQUE INDEX jobs_one_open_collection_per_asset ON tarantula.jobs (organization_id, asset_id)
    WHERE asset_id IS NOT NULL AND kind <> 'change.apply' AND state IN ('accepted', 'dispatched', 'running');

-- The state machine of 0161 with three additions for the job of a change: it may be closed (completed or
-- uncertain) from the dispatch, because an AGENT that wrote offline never sent a start; it is never
-- dispatched twice; an uncertain one is never retried.
CREATE OR REPLACE FUNCTION tarantula.jobs_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moved boolean := NEW.state <> OLD.state;
    instant timestamptz := clock_timestamp();
    late boolean := OLD.state = 'uncertain' AND NEW.state IN ('completed', 'failed')
        AND current_setting('tarantula.late_report', true) = OLD.id
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.jobs'::regclass);
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.kind <> OLD.kind
        OR NEW.payload <> OLD.payload OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
        OR NEW.accepted_at <> OLD.accepted_at THEN
        RAISE EXCEPTION 'the identity of a job is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'failed', 'cancelled') THEN
        RAISE EXCEPTION 'a finished job is frozen' USING ERRCODE = '42501';
    END IF;

    IF moved THEN
        IF (OLD.state, NEW.state) NOT IN (
            ('accepted', 'dispatched'), ('accepted', 'cancelled'),
            ('dispatched', 'running'), ('dispatched', 'failed'), ('dispatched', 'cancelled'),
            ('running', 'completed'), ('running', 'failed'), ('running', 'uncertain'), ('running', 'cancelled'),
            ('uncertain', 'completed'), ('uncertain', 'failed'), ('uncertain', 'cancelled'), ('uncertain', 'accepted'),
            -- 04-T5: a change job the AGENT ran offline never sent a start; its report closes it from here.
            ('dispatched', 'completed'), ('dispatched', 'uncertain')
        ) THEN
            RAISE EXCEPTION 'invalid job transition % -> %', OLD.state, NEW.state USING ERRCODE = '42501';
        END IF;
        IF OLD.state = 'dispatched' AND NEW.state IN ('completed', 'uncertain') AND NEW.kind <> 'change.apply' THEN
            RAISE EXCEPTION 'only the job of a change is closed from the dispatch without a start' USING ERRCODE = '42501';
        END IF;
    ELSIF OLD.state = 'uncertain' THEN
        RAISE EXCEPTION 'an uncertain job leaves that state only by an explicit resolution' USING ERRCODE = '42501';
    END IF;

    -- Fencing: only a dispatch moves the token, by exactly one, and takes over a lease only
    -- when the previous one is over.
    IF NEW.fencing_token <> OLD.fencing_token THEN
        -- 04-T5: a write authorization is of ONE use: the job of a change is handed out once, whatever the lease says.
        IF OLD.kind = 'change.apply' AND OLD.fencing_token > 0 THEN
            RAISE EXCEPTION 'the job of a change is never dispatched again' USING ERRCODE = '42501';
        END IF;
        IF NEW.state <> 'dispatched' OR NEW.fencing_token <> OLD.fencing_token + 1 THEN
            RAISE EXCEPTION 'only a dispatch advances the fencing token, by one' USING ERRCODE = '42501';
        END IF;
        IF NOT moved AND (OLD.lease_expires_at IS NULL OR OLD.lease_expires_at > instant) THEN
            RAISE EXCEPTION 'a live lease cannot be taken over' USING ERRCODE = '42501';
        END IF;
        IF NEW.lease_holder IS NULL OR NEW.lease_expires_at <= instant THEN
            RAISE EXCEPTION 'a dispatch needs a live lease' USING ERRCODE = '42501';
        END IF;
        IF NOT moved AND OLD.cancel_requested_at IS NOT NULL THEN
            RAISE EXCEPTION 'a job whose cancellation was requested is not dispatched again' USING ERRCODE = '42501';
        END IF;
        NEW.dispatched_at := instant;
    ELSIF moved AND NEW.state = 'dispatched' THEN
        RAISE EXCEPTION 'a dispatch advances the fencing token' USING ERRCODE = '42501';
    ELSIF NEW.lease_holder IS DISTINCT FROM OLD.lease_holder AND NEW.lease_holder IS NOT NULL THEN
        RAISE EXCEPTION 'the lease changes hands only with a new fencing token' USING ERRCODE = '42501';
    ELSIF NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at AND NEW.lease_expires_at IS NOT NULL THEN
        -- Same token, same holder: the only legitimate change is a renewal of a RUNNING job whose
        -- lease is still alive, by at most an hour from now.
        IF moved OR OLD.state <> 'running' OR OLD.lease_expires_at <= instant
            OR NEW.lease_expires_at > instant + interval '3600 seconds' THEN
            RAISE EXCEPTION 'a lease is renewed only while it is alive, for at most an hour' USING ERRCODE = '42501';
        END IF;
    END IF;

    -- Starting needs the dispatch lease still alive and no pending cancellation.
    IF moved AND NEW.state = 'running' THEN
        IF OLD.lease_expires_at <= instant THEN
            RAISE EXCEPTION 'the lease expired before the start' USING ERRCODE = '42501';
        END IF;
        IF OLD.cancel_requested_at IS NOT NULL THEN
            RAISE EXCEPTION 'a cancellation was requested before the start' USING ERRCODE = '42501';
        END IF;
        NEW.started_at := instant;
    END IF;

    IF moved AND NEW.state = 'cancelled' AND OLD.state <> 'accepted' AND OLD.state <> 'uncertain'
        AND OLD.cancel_requested_at IS NULL
        AND NOT (OLD.state = 'dispatched' AND OLD.lease_expires_at <= instant) THEN
        RAISE EXCEPTION 'a job that may be running is cancelled only after the request' USING ERRCODE = '42501';
    END IF;
    IF NEW.cancel_requested_at IS DISTINCT FROM OLD.cancel_requested_at AND NOT (
        OLD.cancel_requested_at IS NULL AND NEW.cancel_requested_at IS NOT NULL
        AND OLD.state IN ('dispatched', 'running') AND NEW.state = OLD.state) THEN
        RAISE EXCEPTION 'the cancellation request is made once, while a worker may hold the job' USING ERRCODE = '42501';
    END IF;

    -- Progress only moves forward, and only while running (completion closes it at 100).
    IF NEW.progress <> OLD.progress AND NOT (
        OLD.state = 'running' AND NEW.state IN ('running', 'completed') AND NEW.progress > OLD.progress) THEN
        IF NOT (OLD.state = 'uncertain' AND NEW.state = 'accepted' AND NEW.progress = 0) THEN
            RAISE EXCEPTION 'progress only moves forward while the job runs' USING ERRCODE = '42501';
        END IF;
    END IF;

    IF NEW.result_code IS DISTINCT FROM OLD.result_code AND NEW.state <> 'completed' THEN
        RAISE EXCEPTION 'a result code belongs to completion' USING ERRCODE = '42501';
    END IF;
    IF NEW.failure_code IS DISTINCT FROM OLD.failure_code AND NEW.state <> 'failed' THEN
        RAISE EXCEPTION 'a failure code belongs to failure' USING ERRCODE = '42501';
    END IF;

    IF late THEN
        -- The late report of the AGENT that ran it: no person decides, so no person is recorded, and
        -- nothing else about the job changes (the attempt stays the one it ran under).
        IF NEW.attempt <> OLD.attempt OR NEW.resolved_by IS NOT NULL OR NEW.resolution_note IS NOT NULL
            OR NEW.fencing_token <> OLD.fencing_token THEN
            RAISE EXCEPTION 'a late report only closes the job it ran' USING ERRCODE = '42501';
        END IF;
    ELSIF OLD.state = 'uncertain' THEN
        -- Resolution of uncertainty: explicit and attributed, then recorded.
        IF NEW.resolved_by IS NULL OR NEW.resolved_by IS DISTINCT FROM tarantula.current_user_id()
            OR NEW.resolution_note IS NULL OR btrim(NEW.resolution_note) = '' THEN
            RAISE EXCEPTION 'an uncertain job needs an explicit, attributed resolution' USING ERRCODE = '42501';
        END IF;
        NEW.resolved_at := instant;
        IF NEW.state = 'accepted' THEN
            IF OLD.kind = 'change.apply' THEN
                RAISE EXCEPTION 'an uncertain change is decided by a person, never repeated' USING ERRCODE = '42501';
            END IF;
            IF NEW.attempt <> OLD.attempt + 1 THEN
                RAISE EXCEPTION 'a retry is a new attempt' USING ERRCODE = '42501';
            END IF;
            IF OLD.cancel_requested_at IS NOT NULL THEN
                RAISE EXCEPTION 'a job whose cancellation was requested cannot be retried' USING ERRCODE = '42501';
            END IF;
            IF instant < OLD.retry_not_before THEN
                RAISE EXCEPTION 'the previous holder may still be acting: retry only after its lease' USING ERRCODE = '42501';
            END IF;
            NEW.progress := 0;
            NEW.dispatched_at := NULL;
            NEW.started_at := NULL;
            NEW.uncertain_since := NULL;
            NEW.retry_not_before := NULL;
            -- The decision stays in the audit trail; the row starts the new attempt clean.
            NEW.resolved_by := NULL;
            NEW.resolved_at := NULL;
            NEW.resolution_note := NULL;
        ELSIF NEW.attempt <> OLD.attempt THEN
            RAISE EXCEPTION 'only a retry changes the attempt' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF NEW.resolved_by IS DISTINCT FROM OLD.resolved_by OR NEW.resolved_at IS DISTINCT FROM OLD.resolved_at
            OR NEW.resolution_note IS DISTINCT FROM OLD.resolution_note OR NEW.attempt <> OLD.attempt THEN
            RAISE EXCEPTION 'only the resolution of an uncertain job changes these fields' USING ERRCODE = '42501';
        END IF;
        IF NEW.state = 'uncertain' THEN
            NEW.uncertain_since := instant;
            NEW.retry_not_before := GREATEST(instant, OLD.lease_expires_at);
            NEW.resolved_by := NULL;
            NEW.resolved_at := NULL;
            NEW.resolution_note := NULL;
        END IF;
    END IF;

    IF NEW.state IN ('completed', 'failed', 'cancelled') THEN
        NEW.finished_at := instant;
    END IF;
    NEW.updated_at := instant;
    NEW.revision := OLD.revision + 1;
    RETURN NEW;
END
$$;

-- The assignment query of 0161 with the job of a change handed out only once and only for a prepared change.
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
    -- The session, the identity and the binding are checked once for the whole poll.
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
                -- 04-T5: the job of a change is handed out ONCE (never again by a lease), only for a prepared change
                -- that has its signed authorization and no cancellation pending.
                OR (job.kind = 'change.apply' AND job.state = 'accepted' AND EXISTS (
                    SELECT 1 FROM tarantula.changes change
                    WHERE change.organization_id = job.organization_id AND change.apply_job_id = job.id
                        AND change.state = 'prepared' AND change.write_authorization IS NOT NULL
                        AND change.cancel_requested_at IS NULL)))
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

-- The generic supervisor leaves the jobs of changes alone: their lease, their cancellation and their
-- authorization are judged against the CHANGE (`changes_due` and `changes::advance`).
CREATE OR REPLACE FUNCTION tarantula.expired_collection_jobs(p_limit integer)
RETURNS TABLE (organization_id text, job_id text, reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT job.organization_id, job.id,
           CASE
               WHEN job.state = 'running' AND job.lease_expires_at <= clock_timestamp() THEN 'lease_expired'
               WHEN job.state = 'running' THEN 'max_duration'
               WHEN job.cancel_requested_at IS NOT NULL THEN 'cancel_unanswered'
               ELSE 'authorization_expired' END
    FROM tarantula.jobs job
    WHERE job.asset_id IS NOT NULL AND job.kind <> 'change.apply'
        AND ((job.state = 'running'
                AND (job.lease_expires_at <= clock_timestamp()
                    OR job.started_at <= clock_timestamp() - make_interval(secs => tarantula.max_collection_job_seconds())))
            OR (job.state = 'dispatched' AND job.cancel_requested_at IS NOT NULL
                AND job.lease_expires_at <= clock_timestamp())
            OR (job.state IN ('accepted', 'dispatched') AND job.authorized_until <= clock_timestamp()
                AND (job.state = 'accepted' OR job.lease_expires_at <= clock_timestamp())))
    ORDER BY job.updated_at, job.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- The changes that need attention now: the ones that wait for a snapshot or a verification, and the ones whose
-- job ran past a lease or a window. Ids only; `changes::advance` decides what to do, again, under the lock.
CREATE FUNCTION tarantula.changes_due(p_limit integer)
RETURNS TABLE (organization_id text, change_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    -- The list crosses organizations: only the system asks for it, never a person's session.
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'a person does not list the work of the system' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT change.organization_id, change.id
    FROM tarantula.changes change
    LEFT JOIN tarantula.jobs job ON job.organization_id = change.organization_id AND job.id = change.apply_job_id
    WHERE change.state IN ('authorized', 'verifying')
        OR (change.state IN ('prepared', 'started') AND job.id IS NOT NULL AND (
            (job.state = 'accepted' AND job.authorized_until <= clock_timestamp())
            OR (job.state = 'dispatched' AND job.lease_expires_at <= clock_timestamp())
            OR (job.state = 'running' AND (job.lease_expires_at <= clock_timestamp()
                OR job.started_at <= clock_timestamp() - make_interval(secs => tarantula.max_collection_job_seconds())))))
    ORDER BY change.updated_at, change.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.changes_due(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.changes_due(integer) TO tarantula_runtime;
