-- 07-T18 (DEC-019/020/035/036/071/074/126 #4/129 P-47/130 #2): automatic correction.
--
--   * `automation_settings`: the organization's master switch (OFF by default; P-47 "por organizacao"). Turning it ON
--     needs a TOTP code (the API); the database only keeps the row.
--   * `automation_authorizations` + `automation_authorization_revisions`: the standing permission an ORGANIZATION
--     ADMINISTRATOR gives to the correction of one rule on a scope of assets (DEC-130 #2: no grant of another
--     administrator). One immutable revision per act, in the mould of `schedule_revisions` (0180): the next revision
--     exactly, a tombstone (`removed`) is final, nothing is rewritten, not even by the owner. Validity is mandatory,
--     in the future and within the ceiling of the type `remediation` of the organization (DEC-035).
--   * `automation_runs`: what the engine decided for one episode of violation under one revision (`applied` with the
--     change, or `skipped` with the code): the visible signal. Immutable.
--   * `changes` gets the authorization that confirmed it (`automation_authorization_id/_revision`). `changes_guard`
--     (REPLACED here from its only definition, 0230) lets the SYSTEM confirm `requested -> authorized`, and only with
--     `authorization_kind = 'automation'`, origin `automatic`, one step and `automation_authorization_check` true:
--     the authorization is in force NOW (latest revision, active, valid, covers rule and asset, the organization is
--     active and has automation ON, the authorizer is still an administrator of it). That holds for the owner too.
--   * `write_authorization_issue` (REPLACED from its last definition, 0251) also serves that system confirmation.
--   * Routines: `SECURITY DEFINER`, fixed `search_path`, `REVOKE ... FROM PUBLIC`, `PTA20`.

-- ---------------------------------------------------------------------------------------------
-- The organization's switch
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.automation_settings (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations (id),
    enabled boolean NOT NULL DEFAULT false,
    updated_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0)
);

CREATE FUNCTION tarantula.automation_settings_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.organization_id <> OLD.organization_id THEN
            RAISE EXCEPTION 'the organization of the settings never changes' USING ERRCODE = '42501';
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
CREATE TRIGGER automation_settings_guard BEFORE INSERT OR UPDATE ON tarantula.automation_settings
    FOR EACH ROW EXECUTE FUNCTION tarantula.automation_settings_guard();
ALTER TABLE tarantula.automation_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.automation_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY automation_settings_read ON tarantula.automation_settings FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY automation_settings_write ON tarantula.automation_settings FOR INSERT
    WITH CHECK (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id));
CREATE POLICY automation_settings_update ON tarantula.automation_settings FOR UPDATE
    USING (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id))
    WITH CHECK (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.automation_settings FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.automation_settings TO tarantula_runtime;
GRANT INSERT (organization_id, enabled) ON tarantula.automation_settings TO tarantula_runtime;
GRANT UPDATE (enabled) ON tarantula.automation_settings TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Who is an administrator of the organization NOW (the authorizer must stay one)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.automation_owner_active(p_org text, p_user text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_ok boolean;
BEGIN
    IF p_org IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (
        SELECT 1 FROM tarantula.users person
        JOIN tarantula.memberships membership ON membership.user_id = person.id
        WHERE person.id = p_user AND person.status = 'active'
            AND membership.organization_id = p_org AND membership.status = 'active'
            AND membership.role = 'organization_administrator') INTO v_ok;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_ok;
END
$$;
REVOKE ALL ON FUNCTION tarantula.automation_owner_active(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.automation_owner_active(text, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The authorizations (identity) and their revisions (history)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.automation_authorizations (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    created_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id)
);
CREATE INDEX automation_authorizations_by_organization ON tarantula.automation_authorizations (organization_id, created_at DESC, id DESC);

CREATE TABLE tarantula.automation_authorization_revisions (
    organization_id text NOT NULL,
    authorization_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    state text NOT NULL CHECK (state IN ('active', 'removed')),
    policy_id text NOT NULL,
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    action text NOT NULL CHECK (char_length(action) BETWEEN 1 AND 64 AND action !~ '[[:cntrl:]]'),
    scope_kind text NOT NULL CHECK (scope_kind IN ('organization', 'site', 'tag', 'asset')),
    scope_site_id text CHECK (scope_site_id IS NULL OR char_length(scope_site_id) BETWEEN 1 AND 64),
    scope_tag text CHECK (scope_tag IS NULL OR (char_length(scope_tag) BETWEEN 1 AND 64 AND scope_tag !~ '[[:cntrl:]]')),
    scope_asset_id text CHECK (scope_asset_id IS NULL OR char_length(scope_asset_id) BETWEEN 1 AND 64),
    allow_offline boolean NOT NULL,
    authorized_by text NOT NULL REFERENCES tarantula.users (id),
    authorized_at timestamptz NOT NULL,
    -- First second WITHOUT the permission.
    valid_until timestamptz NOT NULL,
    changed_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (authorization_id, revision),
    FOREIGN KEY (organization_id, authorization_id) REFERENCES tarantula.automation_authorizations (organization_id, id),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    CONSTRAINT automation_revisions_scope CHECK (
        (scope_kind = 'organization' AND scope_site_id IS NULL AND scope_tag IS NULL AND scope_asset_id IS NULL)
        OR (scope_kind = 'site' AND scope_site_id IS NOT NULL AND scope_tag IS NULL AND scope_asset_id IS NULL)
        OR (scope_kind = 'tag' AND scope_site_id IS NULL AND scope_tag IS NOT NULL AND scope_asset_id IS NULL)
        OR (scope_kind = 'asset' AND scope_site_id IS NULL AND scope_tag IS NULL AND scope_asset_id IS NOT NULL)),
    CONSTRAINT automation_revisions_window CHECK (valid_until > authorized_at)
);
CREATE INDEX automation_revisions_by_rule ON tarantula.automation_authorization_revisions (organization_id, policy_id, rule_id);

CREATE FUNCTION tarantula.automation_revisions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    previous tarantula.automation_authorization_revisions%ROWTYPE;
    had_previous boolean;
    identity_org text;
    instant timestamptz := clock_timestamp();
    actor text := tarantula.current_user_id();
    v_ceiling integer;
    v_max bigint;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'an authorization revision is history and is never rewritten' USING ERRCODE = '42501';
    END IF;
    -- Serializes the revisions of one authorization with the engine that decides on it (the same lock).
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:automation:' || NEW.authorization_id, 0));
    SELECT organization_id INTO identity_org FROM tarantula.automation_authorizations WHERE id = NEW.authorization_id;
    IF identity_org IS DISTINCT FROM NEW.organization_id THEN
        RAISE EXCEPTION 'the authorization is not of this organization' USING ERRCODE = '23503';
    END IF;
    SELECT * INTO previous FROM tarantula.automation_authorization_revisions
    WHERE authorization_id = NEW.authorization_id ORDER BY revision DESC LIMIT 1;
    had_previous := FOUND;
    IF NOT had_previous THEN
        IF NEW.revision <> 1 OR NEW.state <> 'active' THEN
            RAISE EXCEPTION 'the first revision is 1 and active' USING ERRCODE = '42501';
        END IF;
    ELSE
        IF NEW.revision <> previous.revision + 1 THEN
            RAISE EXCEPTION 'a revision is exactly the next one (no regression, no gap)' USING ERRCODE = '42501';
        END IF;
        IF previous.state = 'removed' THEN
            RAISE EXCEPTION 'a removed authorization is final' USING ERRCODE = '42501';
        END IF;
    END IF;
    -- The act is a person's, and that person is an administrator of the organization (DEC-130 #2), not a global one
    -- by that title alone.
    IF actor IS NULL OR NEW.changed_by IS DISTINCT FROM actor THEN
        RAISE EXCEPTION 'a revision names the person who made it' USING ERRCODE = '42501';
    END IF;
    IF NOT tarantula.automation_owner_active(NEW.organization_id, actor) THEN
        RAISE EXCEPTION 'automation: administrator' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'active' THEN
        IF NOT EXISTS (SELECT 1 FROM tarantula.organizations organization
                WHERE organization.id = NEW.organization_id AND organization.status = 'active') THEN
            RAISE EXCEPTION 'automation: organization' USING ERRCODE = '42501';
        END IF;
        -- A new act: authorized NOW by the person who makes the revision, for a future instant within the ceiling of
        -- the type `remediation` (the provisional default when none is set or the type has no offline writing).
        IF NEW.authorized_by IS DISTINCT FROM actor THEN
            RAISE EXCEPTION 'an authorization is given by the person who gives it now' USING ERRCODE = '42501';
        END IF;
        NEW.authorized_at := instant;
        v_ceiling := tarantula.write_ceiling_seconds(NEW.organization_id, 'remediation');
        v_max := LEAST(604800, CASE WHEN COALESCE(v_ceiling, 0) = 0 THEN 86400 ELSE v_ceiling END);
        IF NEW.valid_until <= instant OR NEW.valid_until > instant + make_interval(secs => v_max::double precision) THEN
            RAISE EXCEPTION 'automation: window' USING ERRCODE = '42501';
        END IF;
        IF NEW.allow_offline AND COALESCE(v_ceiling, 0) = 0 THEN
            RAISE EXCEPTION 'automation: offline_ceiling' USING ERRCODE = '42501';
        END IF;
    ELSE
        -- The tombstone carries the last definition unchanged.
        IF NEW.policy_id <> previous.policy_id OR NEW.rule_id <> previous.rule_id OR NEW.action <> previous.action
            OR NEW.scope_kind <> previous.scope_kind OR NEW.scope_site_id IS DISTINCT FROM previous.scope_site_id
            OR NEW.scope_tag IS DISTINCT FROM previous.scope_tag OR NEW.scope_asset_id IS DISTINCT FROM previous.scope_asset_id
            OR NEW.allow_offline <> previous.allow_offline OR NEW.authorized_by <> previous.authorized_by
            OR NEW.authorized_at <> previous.authorized_at OR NEW.valid_until <> previous.valid_until THEN
            RAISE EXCEPTION 'a tombstone carries the last definition' USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.created_at := instant;
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_revisions_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.automation_authorization_revisions
    FOR EACH ROW EXECUTE FUNCTION tarantula.automation_revisions_guard();

CREATE FUNCTION tarantula.automation_refuse_truncate() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the history of automation is never truncated' USING ERRCODE = '42501';
END
$$;
REVOKE ALL ON FUNCTION tarantula.automation_refuse_truncate() FROM PUBLIC;
CREATE TRIGGER automation_authorizations_no_truncate BEFORE TRUNCATE ON tarantula.automation_authorizations
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.automation_refuse_truncate();
CREATE TRIGGER automation_revisions_no_truncate BEFORE TRUNCATE ON tarantula.automation_authorization_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.automation_refuse_truncate();

CREATE FUNCTION tarantula.automation_authorizations_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'an authorization identity is never rewritten' USING ERRCODE = '42501';
    END IF;
    IF NEW.created_by IS DISTINCT FROM tarantula.current_user_id() THEN
        RAISE EXCEPTION 'an authorization names the person who creates it' USING ERRCODE = '42501';
    END IF;
    NEW.created_at := clock_timestamp();
    RETURN NEW;
END
$$;
CREATE TRIGGER automation_authorizations_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.automation_authorizations
    FOR EACH ROW EXECUTE FUNCTION tarantula.automation_authorizations_guard();

ALTER TABLE tarantula.automation_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.automation_authorizations FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.automation_authorization_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.automation_authorization_revisions FORCE ROW LEVEL SECURITY;
-- Read: the administrators of the organization (and the global one for the audit of its reads).
CREATE POLICY automation_authorizations_read ON tarantula.automation_authorizations FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id)));
CREATE POLICY automation_authorizations_insert ON tarantula.automation_authorizations FOR INSERT
    WITH CHECK (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id));
CREATE POLICY automation_revisions_read ON tarantula.automation_authorization_revisions FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id)));
CREATE POLICY automation_revisions_insert ON tarantula.automation_authorization_revisions FOR INSERT
    WITH CHECK (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.automation_authorizations, tarantula.automation_authorization_revisions FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.automation_authorizations, tarantula.automation_authorization_revisions TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- What the engine decided (the visible signal), one row per episode and revision
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.automation_runs (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    -- No foreign key to the asset or the change on purpose: the purge of an asset (retention) must not be blocked by
    -- history that only names them.
    asset_id text NOT NULL CHECK (char_length(asset_id) BETWEEN 1 AND 64),
    policy_id text NOT NULL,
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    violation_since timestamptz NOT NULL,
    authorization_id text NOT NULL,
    authorization_revision bigint NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('applied', 'skipped')),
    code text NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{0,47}$'),
    change_id text,
    outside_window boolean,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (authorization_id, authorization_revision) REFERENCES tarantula.automation_authorization_revisions (authorization_id, revision),
    UNIQUE (organization_id, asset_id, policy_id, rule_id, violation_since, authorization_id, authorization_revision),
    CONSTRAINT automation_runs_shape CHECK ((outcome = 'applied') = (change_id IS NOT NULL))
);
CREATE INDEX automation_runs_by_authorization ON tarantula.automation_runs (organization_id, authorization_id, at DESC);

CREATE FUNCTION tarantula.automation_runs_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the history of the engine is never rewritten' USING ERRCODE = '42501';
END
$$;
REVOKE ALL ON FUNCTION tarantula.automation_runs_frozen() FROM PUBLIC;
CREATE TRIGGER automation_runs_frozen BEFORE UPDATE OR DELETE ON tarantula.automation_runs
    FOR EACH ROW EXECUTE FUNCTION tarantula.automation_runs_frozen();
CREATE TRIGGER automation_runs_no_truncate BEFORE TRUNCATE ON tarantula.automation_runs
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.automation_runs_frozen();
ALTER TABLE tarantula.automation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.automation_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY automation_runs_read ON tarantula.automation_runs FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (organization_id = tarantula.current_organization_id() AND tarantula.is_organization_administrator(organization_id)));
-- Only the system writes it: a context with an organization and NO person.
CREATE POLICY automation_runs_insert ON tarantula.automation_runs FOR INSERT
    WITH CHECK (organization_id = tarantula.current_organization_id() AND tarantula.current_user_id() IS NULL);
REVOKE ALL ON tarantula.automation_runs FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.automation_runs TO tarantula_runtime;
GRANT INSERT (organization_id, asset_id, policy_id, rule_id, violation_since, authorization_id, authorization_revision,
    outcome, code, change_id, outside_window) ON tarantula.automation_runs TO tarantula_runtime;

-- The actions the SYSTEM records about automation (nobody acted).
CREATE POLICY audit_events_insert_automation ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND organization_id = tarantula.current_organization_id()
        AND action IN ('automation.applied', 'automation.skipped', 'change.confirmed', 'write_authorization.issued')
        AND outcome IN ('accepted', 'completed', 'failed'));

-- ---------------------------------------------------------------------------------------------
-- Is the authorization in force for THIS change now? (the guard and the engine ask the same question)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.automation_authorization_check(p_org text, p_authorization text, p_revision bigint,
    p_asset text, p_policy text, p_rule text, p_action text, p_authorized_by text, p_until timestamptz,
    p_offline boolean) RETURNS boolean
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
        JOIN tarantula.assets asset ON asset.organization_id = revision.organization_id AND asset.id = p_asset AND asset.deleted_at IS NULL
        WHERE revision.organization_id = p_org AND revision.authorization_id = p_authorization AND revision.revision = p_revision
            AND revision.state = 'active'
            AND revision.revision = (SELECT max(latest.revision) FROM tarantula.automation_authorization_revisions latest
                                     WHERE latest.authorization_id = revision.authorization_id)
            AND revision.policy_id = p_policy AND revision.rule_id = p_rule AND revision.action = p_action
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
REVOKE ALL ON FUNCTION tarantula.automation_authorization_check(text, text, bigint, text, text, text, text, text, timestamptz, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.automation_authorization_check(text, text, bigint, text, text, text, text, text, timestamptz, boolean) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The candidates of the engine: system only, by key, no ceiling on the number of assets
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.automation_candidates(p_limit integer, p_org text, p_after_org text, p_after_asset text,
    p_after_policy text, p_after_rule text)
RETURNS TABLE (c_organization_id text, c_asset_id text, c_policy_id text, c_policy_revision bigint, c_rule_id text,
    c_since_micros bigint, c_config_version_id bytea, c_authorization_id text, c_authorization_revision bigint,
    c_authorized_by text, c_allow_offline boolean, c_valid_until bigint)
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
    SELECT DISTINCT ON (result.organization_id, result.asset_id, result.policy_id, result.rule_id)
        result.organization_id, result.asset_id, result.policy_id, result.policy_revision, result.rule_id,
        (extract(epoch FROM result.since) * 1000000)::bigint, result.config_version_id, revision.authorization_id, revision.revision, revision.authorized_by,
        revision.allow_offline, floor(extract(epoch FROM revision.valid_until))::bigint
    FROM tarantula.automation_settings settings
    JOIN tarantula.organizations organization ON organization.id = settings.organization_id AND organization.status = 'active'
    JOIN tarantula.automation_authorization_revisions revision ON revision.organization_id = settings.organization_id
        AND revision.state = 'active' AND revision.valid_until > clock_timestamp()
        AND revision.revision = (SELECT max(latest.revision) FROM tarantula.automation_authorization_revisions latest
                                 WHERE latest.authorization_id = revision.authorization_id)
    JOIN tarantula.compliance_results result ON result.organization_id = revision.organization_id
        AND result.policy_id = revision.policy_id AND result.rule_id = revision.rule_id AND result.outcome = 'violation'
    JOIN tarantula.assets asset ON asset.organization_id = result.organization_id AND asset.id = result.asset_id
        AND asset.deleted_at IS NULL AND asset.status <> 'decommissioned'
    JOIN tarantula.policy_state state ON state.policy_id = result.policy_id AND state.status = 'active'
        AND state.current_revision = result.policy_revision
    JOIN tarantula.policy_revisions policy_revision ON policy_revision.policy_id = state.policy_id
        AND policy_revision.revision = state.current_revision AND policy_revision.mode = 'fix_automatically'
    JOIN tarantula.asset_configuration_state configuration ON configuration.organization_id = result.organization_id
        AND configuration.asset_id = result.asset_id AND configuration.current_version_id = result.config_version_id
    WHERE settings.enabled
        AND (p_org IS NULL OR settings.organization_id = p_org)
        AND (p_after_org IS NULL OR (result.organization_id, result.asset_id, result.policy_id, result.rule_id)
                > (p_after_org, p_after_asset, p_after_policy, p_after_rule))
        AND (revision.scope_kind = 'organization'
             OR (revision.scope_kind = 'site' AND revision.scope_site_id = asset.site_id)
             OR (revision.scope_kind = 'tag' AND asset.tags ? revision.scope_tag)
             OR (revision.scope_kind = 'asset' AND revision.scope_asset_id = asset.id))
        AND EXISTS (SELECT 1 FROM tarantula.users person
                    JOIN tarantula.memberships membership ON membership.user_id = person.id
                    WHERE person.id = revision.authorized_by AND person.status = 'active'
                        AND membership.organization_id = revision.organization_id AND membership.status = 'active'
                        AND membership.role = 'organization_administrator')
        AND NOT EXISTS (SELECT 1 FROM tarantula.changes change
                        WHERE change.organization_id = result.organization_id AND change.asset_id = result.asset_id
                            AND change.state IN ('requested', 'authorized', 'prepared', 'started', 'verifying', 'uncertain'))
        AND NOT EXISTS (SELECT 1 FROM tarantula.automation_runs run
                        WHERE run.organization_id = result.organization_id AND run.asset_id = result.asset_id
                            AND run.policy_id = result.policy_id AND run.rule_id = result.rule_id
                            AND run.violation_since = result.since
                            AND (run.outcome = 'applied'
                                 OR (run.authorization_id = revision.authorization_id
                                     AND run.authorization_revision = revision.revision)))
    ORDER BY result.organization_id, result.asset_id, result.policy_id, result.rule_id, revision.authorization_id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.automation_candidates(integer, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.automation_candidates(integer, text, text, text, text, text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The change remembers the authorization that confirmed it
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.changes
    ADD COLUMN automation_authorization_id text,
    ADD COLUMN automation_authorization_revision bigint,
    ADD CONSTRAINT changes_automation_reference CHECK (
        COALESCE(authorization_kind = 'automation', false) = (automation_authorization_id IS NOT NULL)
        AND (automation_authorization_id IS NULL) = (automation_authorization_revision IS NULL)),
    ADD CONSTRAINT changes_automation_origin CHECK (authorization_kind IS DISTINCT FROM 'automation' OR origin = 'automatic'),
    ADD CONSTRAINT changes_automation_authorization_fk FOREIGN KEY (automation_authorization_id, automation_authorization_revision)
        REFERENCES tarantula.automation_authorization_revisions (authorization_id, revision);
GRANT UPDATE (automation_authorization_id, automation_authorization_revision) ON tarantula.changes TO tarantula_runtime;
CREATE INDEX changes_by_automation_authorization ON tarantula.changes (organization_id, automation_authorization_id)
    WHERE automation_authorization_id IS NOT NULL;


-- ---------------------------------------------------------------------------------------------
-- The guard of the change: 0230 plus the accept of the system under an authorization of automation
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
            IF NEW.authorization_kind = 'automation' THEN
                -- 07-T18: the accept of the SYSTEM, only under an authorization of automation that is in force now.
                SELECT count(*), min(step.policy_id), min(step.rule_id), min(step.action)
                INTO v_steps, v_policy, v_rule, v_action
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

-- ---------------------------------------------------------------------------------------------
-- The issuance: 0251 (the last definition) plus the system confirmation
-- ---------------------------------------------------------------------------------------------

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
    -- A person's confirmation is issued by that person; the accept of the system (07-T18) by the system, and only for a
    -- change the authorization of automation confirmed.
    IF NOT FOUND OR NOT (
        (v_change.authorization_kind = 'user' AND tarantula.current_user_id() IS NOT DISTINCT FROM v_change.authorized_by)
        OR (v_change.authorization_kind = 'automation' AND tarantula.current_user_id() IS NULL)) THEN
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
