-- 04-T8 (DEC-025/026/036/074/129 P-45/P-46, CONTRATO-OND-04): alerts, their immutable trail and their settings.
--
--   * `alerts` is the CURRENT instance of a condition. At most ONE instance per fingerprint is not `resolved`
--     (partial unique index): the same condition raised again only counts (`occurrences`, `last_seen_at`); a
--     condition that came back after being resolved opens a NEW instance (`recurrence_of`). States are
--     `open -> acknowledged -> resolved`; the silence is an ATTRIBUTE (`silenced_until`) of an open or
--     acknowledged alert, never a state: it hides notifications, never the record nor the automatic resolution.
--   * `alert_events` is the IMMUTABLE trail of transitions of an alert. Neither the application role nor the
--     owner can change or remove a row (trigger), or truncate the table; only the retention routine
--     `alerts_purge` (365 d after the alert was resolved, P-46) removes them, with the alert.
--   * `alert_settings` holds what an organization adjusted (type on/off, threshold). The CATALOG of types
--     (severity, how it resolves, which types can never be turned off, the provisional limits and the min/max
--     of each threshold, and whether the SERVER has a source for it today) is `alert_catalog()`: code, not
--     data of an organization. A type without a source is shown as such, never as "ok".
--   * Sources never write an alert in their own transaction. Each one only emits an outbox event (or is read
--     by the sweeper); the consumer of 04-T8 calls `alert_raise` / `alert_clear` / `alert_reconcile` in its OWN
--     transaction, so a failure of the alert never undoes an ingestion, a dispatch or an evaluation.
--   * `asset_configuration_state.consecutive_failures` (P-45, `collection_failing`) is kept by a trigger, so the
--     ingestion routine of 0150/0151 is not replaced: it counts only when `last_attempt_at` ADVANCES (a late
--     report changes neither the attempt nor the counter) and a successful attempt zeroes it.
--
-- The application role only READS these tables (alerts and trail: every active member; settings:
-- administrators). Every write is a SECURITY DEFINER routine with a fixed search_path and PTA20 (the
-- organization context of the transaction). The routines of the system (raise, clear, reconcile) refuse a
-- context that carries a user (42501); the routines of a person (acknowledge, silence, resolve, settings)
-- require one.
--
-- Error codes of the routines: PTA20 context, PTA30 the organization is not active, PTA50 unknown alert type,
-- PTA51 no such alert in the organization, PTA52 the transition is not allowed from the state the alert is in,
-- PTA53 the revision is no longer the one the caller saw, PTA54 the silence is in the past or above the ceiling
-- of the role, PTA55 the alert resolves the other way (automatic x manual), PTA56 a type that is never turned
-- off, PTA57 the threshold is outside the limits of the type; 22023 malformed arguments.

-- ---------------------------------------------------------------------------------------------
-- The failure counter of P-45
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.asset_configuration_state
    ADD COLUMN consecutive_failures integer NOT NULL DEFAULT 0
        CONSTRAINT config_state_consecutive_failures CHECK (consecutive_failures >= 0);
CREATE INDEX asset_configuration_state_failing
    ON tarantula.asset_configuration_state (organization_id) WHERE last_attempt_ok IS FALSE;

CREATE FUNCTION tarantula.asset_configuration_failures() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.consecutive_failures := CASE WHEN NEW.last_attempt_ok IS FALSE THEN 1 ELSE 0 END;
        RETURN NEW;
    END IF;
    IF NEW.last_attempt_at IS NOT NULL AND (OLD.last_attempt_at IS NULL OR NEW.last_attempt_at > OLD.last_attempt_at) THEN
        NEW.consecutive_failures := CASE
            WHEN NEW.last_attempt_ok IS TRUE THEN 0
            ELSE LEAST(OLD.consecutive_failures + 1, 1000000) END;
    ELSE
        NEW.consecutive_failures := OLD.consecutive_failures;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_configuration_failures BEFORE INSERT OR UPDATE ON tarantula.asset_configuration_state
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_configuration_failures();
REVOKE ALL ON FUNCTION tarantula.asset_configuration_failures() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- The catalog (code, not data of an organization)
-- ---------------------------------------------------------------------------------------------

-- `c_resolution`: `auto` = the condition decides (a person cannot resolve it); `manual` = a person resolves it.
-- `c_required` (the star of the contract): never turned off. A NULL default means the type has no threshold.
-- `c_source`: the SERVER has a real source for it today; `c_gap` says what is missing when it does not. The
-- thresholds are PROVISIONAL (DEC-129 P-45) and the limits are bounds, not measured capacity (DEC-015).
CREATE FUNCTION tarantula.alert_catalog()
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
        ('change_failed', 'critical', 'manual', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t5'),
        ('change_uncertain', 'critical', 'auto', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t5'),
        ('remediation_cycle_exhausted', 'critical', 'auto', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t5'),
        ('change_offline_unverified', 'medium', 'manual', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t7')
    ) AS catalog (c_type, c_severity, c_resolution, c_required, c_unit, c_default, c_min, c_max, c_source, c_gap)
$$;

CREATE FUNCTION tarantula.alert_type_known(p_type text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (SELECT 1 FROM tarantula.alert_catalog() c WHERE c.c_type = p_type)
$$;

-- On/off and threshold inside the limits of the type; a type that is never turned off stays on.
CREATE FUNCTION tarantula.alert_setting_valid(p_type text, p_enabled boolean, p_threshold integer) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1 FROM tarantula.alert_catalog() c
        WHERE c.c_type = p_type
            AND (p_enabled OR NOT c.c_required)
            AND (p_threshold IS NULL OR (c.c_default IS NOT NULL AND p_threshold BETWEEN c.c_min AND c.c_max)))
$$;

CREATE FUNCTION tarantula.alert_rank(p_severity text) RETURNS integer
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT CASE p_severity WHEN 'critical' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
$$;

-- SHA-256 of the identity of a condition, each part with its length in front so that no two different
-- conditions share the text that is hashed.
CREATE FUNCTION tarantula.alert_fingerprint(p_org text, p_type text, p_kind text, p_subject text, p_discriminator text)
RETURNS bytea
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT sha256(convert_to(
        'tarantula/alert/v1|' || length(p_org)::text || ':' || p_org
        || '|' || length(p_type)::text || ':' || p_type
        || '|' || length(p_kind)::text || ':' || p_kind
        || ':' || length(p_subject)::text || ':' || p_subject
        || '|' || length(p_discriminator)::text || ':' || p_discriminator, 'UTF8'))
$$;

-- ---------------------------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.alerts (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    alert_type text NOT NULL CONSTRAINT alerts_type_known CHECK (tarantula.alert_type_known(alert_type)),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    severity text NOT NULL CHECK (severity IN ('critical', 'medium', 'low')),
    state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'resolved')),
    -- What the alert is about. No foreign key: the alert outlives a purged asset (within its retention).
    subject_kind text NOT NULL CHECK (subject_kind IN ('asset', 'agent', 'credential', 'destination', 'organization', 'change')),
    subject_id text NOT NULL CHECK (char_length(subject_id) BETWEEN 1 AND 128 AND subject_id !~ '[[:cntrl:]]'),
    discriminator text NOT NULL DEFAULT '' CHECK (char_length(discriminator) <= 128 AND discriminator !~ '[[:cntrl:]]'),
    -- Codes and numbers only (never text from a device, never a secret).
    detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object' AND octet_length(detail::text) <= 2048),
    first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    occurrences integer NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    acknowledged_by text REFERENCES tarantula.users (id),
    acknowledged_at timestamptz,
    silenced_until timestamptz,
    silenced_by text REFERENCES tarantula.users (id),
    resolved_at timestamptz,
    resolution text CHECK (resolution IN ('auto', 'manual')),
    resolved_by text REFERENCES tarantula.users (id),
    -- The resolved instance this one is the return of (no foreign key: the old one may be purged first).
    recurrence_of text,
    -- Moves on every change a person can see or act on (acknowledge, silence, escalation, resolution), not on
    -- the mere repetition of the condition: it is the ETag, and a repetition must not make it stale.
    revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    UNIQUE (organization_id, id),
    CONSTRAINT alerts_resolved_shape CHECK ((state = 'resolved') = (resolved_at IS NOT NULL) AND (state = 'resolved') = (resolution IS NOT NULL)),
    CONSTRAINT alerts_acknowledged_shape CHECK ((acknowledged_at IS NULL) = (acknowledged_by IS NULL) AND (state <> 'acknowledged' OR acknowledged_at IS NOT NULL)),
    CONSTRAINT alerts_silence_pair CHECK ((silenced_until IS NULL) = (silenced_by IS NULL)),
    CONSTRAINT alerts_manual_by_person CHECK (resolution IS DISTINCT FROM 'manual' OR resolved_by IS NOT NULL),
    CONSTRAINT alerts_seen_order CHECK (last_seen_at >= first_seen_at)
);
-- THE deduplication: one instance that is not resolved per condition.
CREATE UNIQUE INDEX alerts_one_unresolved_per_fingerprint
    ON tarantula.alerts (organization_id, fingerprint) WHERE state <> 'resolved';
CREATE INDEX alerts_by_organization ON tarantula.alerts (organization_id, first_seen_at DESC, id DESC);
CREATE INDEX alerts_unresolved_by_type ON tarantula.alerts (organization_id, alert_type, subject_id) WHERE state <> 'resolved';
CREATE INDEX alerts_resolved_at ON tarantula.alerts (resolved_at) WHERE state = 'resolved';
CREATE INDEX alerts_silence_due ON tarantula.alerts (silenced_until) WHERE silenced_until IS NOT NULL AND state <> 'resolved';

CREATE TABLE tarantula.alert_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL,
    alert_id text NOT NULL,
    event text NOT NULL CHECK (event IN ('opened', 'recurred', 'escalated', 'acknowledged', 'silenced', 'silence_expired', 'resolved_auto', 'resolved_manual')),
    actor_user_id text REFERENCES tarantula.users (id),
    detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object' AND octet_length(detail::text) <= 1024),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, alert_id) REFERENCES tarantula.alerts (organization_id, id)
);
CREATE INDEX alert_events_by_alert ON tarantula.alert_events (organization_id, alert_id, id);

CREATE TABLE tarantula.alert_settings (
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    alert_type text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    -- NULL = the provisional default of the catalog.
    threshold integer,
    -- The settings of an organization are ONE document for If-Match: its revision is the largest one here.
    revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    updated_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, alert_type),
    CONSTRAINT alert_settings_valid CHECK (tarantula.alert_setting_valid(alert_type, enabled, threshold))
);

-- ---------------------------------------------------------------------------------------------
-- Guards (they hold for the owner too)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.alert_truncate_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'alerts, their trail and their settings are never truncated' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER alerts_no_truncate BEFORE TRUNCATE ON tarantula.alerts
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.alert_truncate_guard();
CREATE TRIGGER alert_events_no_truncate BEFORE TRUNCATE ON tarantula.alert_events
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.alert_truncate_guard();
CREATE TRIGGER alert_settings_no_truncate BEFORE TRUNCATE ON tarantula.alert_settings
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.alert_truncate_guard();

-- The trail is history: only the purge (flag set by `alerts_purge` for the transaction) removes a row.
CREATE FUNCTION tarantula.alert_events_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('tarantula.alert_purge', true) IS NOT DISTINCT FROM 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'the trail of an alert is immutable' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER alert_events_guard BEFORE UPDATE OR DELETE ON tarantula.alert_events
    FOR EACH ROW EXECUTE FUNCTION tarantula.alert_events_guard();

-- What an alert may become. A resolved alert is final; an acknowledged one never goes back to open; the
-- severity only grows and the counters only move forward; the identity never changes. Only the purge removes
-- a row, and only a resolved one.
CREATE FUNCTION tarantula.alerts_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.state <> 'resolved' OR current_setting('tarantula.alert_purge', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION 'an alert is removed only by the retention, and only when resolved' USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.alert_type <> OLD.alert_type
        OR NEW.fingerprint <> OLD.fingerprint OR NEW.subject_kind <> OLD.subject_kind
        OR NEW.subject_id <> OLD.subject_id OR NEW.discriminator <> OLD.discriminator
        OR NEW.first_seen_at <> OLD.first_seen_at OR NEW.recurrence_of IS DISTINCT FROM OLD.recurrence_of THEN
        RAISE EXCEPTION 'the identity of an alert never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.state = 'resolved' THEN
        RAISE EXCEPTION 'a resolved alert is final' USING ERRCODE = '42501';
    END IF;
    IF OLD.state = 'acknowledged' AND NEW.state = 'open' THEN
        RAISE EXCEPTION 'an acknowledged alert does not go back to open' USING ERRCODE = '42501';
    END IF;
    IF OLD.acknowledged_at IS NOT NULL AND (NEW.acknowledged_at IS DISTINCT FROM OLD.acknowledged_at
        OR NEW.acknowledged_by IS DISTINCT FROM OLD.acknowledged_by) THEN
        RAISE EXCEPTION 'the acknowledgement is written once' USING ERRCODE = '42501';
    END IF;
    IF tarantula.alert_rank(NEW.severity) < tarantula.alert_rank(OLD.severity)
        OR NEW.occurrences < OLD.occurrences OR NEW.last_seen_at < OLD.last_seen_at OR NEW.revision < OLD.revision THEN
        RAISE EXCEPTION 'an alert only moves forward' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER alerts_guard BEFORE UPDATE OR DELETE ON tarantula.alerts
    FOR EACH ROW EXECUTE FUNCTION tarantula.alerts_guard();

CREATE FUNCTION tarantula.alert_settings_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'the settings of an organization are changed, not removed' USING ERRCODE = '42501';
    END IF;
    IF NEW.organization_id <> OLD.organization_id OR NEW.alert_type <> OLD.alert_type OR NEW.revision < OLD.revision THEN
        RAISE EXCEPTION 'the identity of a setting never changes and its revision only grows' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER alert_settings_guard BEFORE UPDATE OR DELETE ON tarantula.alert_settings
    FOR EACH ROW EXECUTE FUNCTION tarantula.alert_settings_guard();

REVOKE ALL ON FUNCTION tarantula.alert_catalog() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_type_known(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_setting_valid(text, boolean, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_rank(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_fingerprint(text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_truncate_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_events_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alerts_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_settings_guard() FROM PUBLIC;
-- The application reads the catalog (the settings view) and the helpers its own constraints use.
GRANT EXECUTE ON FUNCTION tarantula.alert_catalog() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_type_known(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_setting_valid(text, boolean, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_rank(text) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Row security (FORCE everywhere): reading as the policies; writing only the owner (the routines)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.alerts FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.alert_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.alert_events FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.alert_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.alert_settings FORCE ROW LEVEL SECURITY;

-- Every active member of an active organization, or the global administrator (the policy of 0200).
CREATE POLICY alerts_read ON tarantula.alerts FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY alert_events_read ON tarantula.alert_events FOR SELECT USING (tarantula.policy_readable(organization_id));
-- The settings are the administrators' (`alert_config.manage`).
CREATE POLICY alert_settings_read ON tarantula.alert_settings FOR SELECT USING (tarantula.is_organization_administrator(organization_id));

CREATE POLICY alerts_owner_role ON tarantula.alerts
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.alerts'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.alerts'::regclass));
CREATE POLICY alert_events_owner_role ON tarantula.alert_events
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.alert_events'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.alert_events'::regclass));
CREATE POLICY alert_settings_owner_role ON tarantula.alert_settings
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.alert_settings'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.alert_settings'::regclass));

REVOKE ALL ON tarantula.alerts, tarantula.alert_events, tarantula.alert_settings FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.alerts, tarantula.alert_events, tarantula.alert_settings TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Internal helpers (the owner calls them; the application role does not)
-- ---------------------------------------------------------------------------------------------

-- The effective setting of a type for an organization (the default when it adjusted nothing).
CREATE FUNCTION tarantula.alert_effective(p_org text, p_type text)
RETURNS TABLE (e_enabled boolean, e_threshold integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT COALESCE(s.enabled, true), COALESCE(s.threshold, c.c_default)
    FROM tarantula.alert_catalog() c
    LEFT JOIN tarantula.alert_settings s ON s.organization_id = p_org AND s.alert_type = c.c_type
    WHERE c.c_type = p_type
$$;

-- One row of the trail and (for the events that notify) one outbox event, in the transaction of the change.
-- The payload carries identifiers and state only: never `detail`, never a secret.
CREATE FUNCTION tarantula.alert_log(p_alert tarantula.alerts, p_event text, p_actor text, p_detail jsonb, p_notify text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    INSERT INTO tarantula.alert_events (organization_id, alert_id, event, actor_user_id, detail)
    VALUES (p_alert.organization_id, p_alert.id, p_event, p_actor, COALESCE(p_detail, '{}'::jsonb));
    IF p_notify IS NOT NULL THEN
        INSERT INTO tarantula.outbox (organization_id, aggregate_type, aggregate_id, event_type, dedupe_key, payload)
        VALUES (p_alert.organization_id, 'alert', p_alert.id, 'alert.' || p_notify,
            'alert:' || p_alert.id || ':' || p_notify || ':' || p_alert.revision::text,
            jsonb_build_object('alert_id', p_alert.id, 'alert_type', p_alert.alert_type, 'severity', p_alert.severity,
                'state', p_alert.state, 'subject_kind', p_alert.subject_kind, 'subject_id', p_alert.subject_id,
                'revision', p_alert.revision, 'recurrence', p_alert.recurrence_of IS NOT NULL))
        ON CONFLICT (organization_id, dedupe_key) DO NOTHING;
    END IF;
END
$$;

-- Resolves an alert that is not resolved yet (the caller holds its row).
CREATE FUNCTION tarantula.alert_resolve_core(p_id text, p_mode text, p_actor text, p_reason text DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    resolved tarantula.alerts%ROWTYPE;
BEGIN
    UPDATE tarantula.alerts
    SET state = 'resolved', resolved_at = clock_timestamp(), resolution = p_mode, resolved_by = p_actor,
        silenced_until = NULL, silenced_by = NULL, revision = revision + 1
    WHERE id = p_id AND state <> 'resolved'
    RETURNING * INTO resolved;
    IF FOUND THEN
        PERFORM tarantula.alert_log(resolved, CASE p_mode WHEN 'auto' THEN 'resolved_auto' ELSE 'resolved_manual' END,
            p_actor, CASE WHEN p_reason IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('reason', p_reason) END, 'resolved');
    END IF;
END
$$;

-- Raises a condition under the lock of its fingerprint. `p_touch`: an explicit raise (an event, a person's
-- call) counts the repetition; the sweeper does not, so that a condition that lasts is not rewritten every
-- minute. Returns the action: opened, recurred, escalated, touched, unchanged, suspended (a NEW alert is not
-- opened in a suspended organization, DEC-067), disabled (the organization turned the type off).
CREATE FUNCTION tarantula.alert_raise_core(
    p_org text, p_type text, p_kind text, p_subject text, p_discriminator text,
    p_severity text, p_detail jsonb, p_touch boolean
) RETURNS TABLE (r_id text, r_action text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    info record;
    v_severity text;
    v_detail jsonb := COALESCE(p_detail, '{}'::jsonb);
    v_overflow boolean := false;
    v_print bytea;
    v_existing tarantula.alerts%ROWTYPE;
    v_changed tarantula.alerts%ROWTYPE;
    v_previous text;
    v_created tarantula.alerts%ROWTYPE;
    v_prior_global text;
    v_suspended boolean;
BEGIN
    SELECT * INTO info FROM tarantula.alert_catalog() c WHERE c.c_type = p_type;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown alert type' USING ERRCODE = 'PTA50';
    END IF;
    v_severity := COALESCE(p_severity, info.c_severity);
    IF v_severity NOT IN ('critical', 'medium', 'low')
        OR p_kind IS NULL OR p_kind NOT IN ('asset', 'agent', 'credential', 'destination', 'organization', 'change')
        OR p_subject IS NULL OR char_length(p_subject) NOT BETWEEN 1 AND 128 OR p_subject ~ '[[:cntrl:]]'
        OR p_discriminator IS NULL OR char_length(p_discriminator) > 128 OR p_discriminator ~ '[[:cntrl:]]'
        OR jsonb_typeof(v_detail) <> 'object' THEN
        RAISE EXCEPTION 'invalid alert' USING ERRCODE = '22023';
    END IF;
    -- A detail above the limit never drops the alert: it is raised with a code that says so, and the trail
    -- records it (a limit that discards in silence is forbidden).
    IF octet_length(v_detail::text) > 2048 THEN
        v_detail := '{"detail_overflow":true}'::jsonb;
        v_overflow := true;
    END IF;
    v_print := tarantula.alert_fingerprint(p_org, p_type, p_kind, p_subject, p_discriminator);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:alert:' || p_org || ':' || encode(v_print, 'hex'), 0));
    SELECT * INTO v_existing FROM tarantula.alerts a
    WHERE a.organization_id = p_org AND a.fingerprint = v_print AND a.state <> 'resolved' FOR UPDATE;
    IF FOUND THEN
        IF tarantula.alert_rank(v_severity) > tarantula.alert_rank(v_existing.severity) THEN
            UPDATE tarantula.alerts
            SET severity = v_severity, detail = v_detail, last_seen_at = clock_timestamp(),
                occurrences = occurrences + CASE WHEN p_touch THEN 1 ELSE 0 END, revision = revision + 1
            WHERE id = v_existing.id RETURNING * INTO v_changed;
            PERFORM tarantula.alert_log(v_changed, 'escalated', NULL,
                jsonb_build_object('from', v_existing.severity, 'to', v_severity), 'escalated');
            RETURN QUERY SELECT v_existing.id, 'escalated'::text;
        ELSIF p_touch THEN
            UPDATE tarantula.alerts SET last_seen_at = clock_timestamp(), occurrences = occurrences + 1, detail = v_detail
            WHERE id = v_existing.id;
            RETURN QUERY SELECT v_existing.id, 'touched'::text;
        ELSE
            IF v_existing.detail IS DISTINCT FROM v_detail THEN
                UPDATE tarantula.alerts SET detail = v_detail WHERE id = v_existing.id;
            END IF;
            RETURN QUERY SELECT v_existing.id, 'unchanged'::text;
        END IF;
        RETURN;
    END IF;
    -- The consumer has no user, so the organization is read with the elevation of the ingestion (0150).
    v_prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT o.status <> 'active' INTO v_suspended FROM tarantula.organizations o WHERE o.id = p_org;
    PERFORM set_config('tarantula.global_administrator', COALESCE(v_prior_global, ''), true);
    IF v_suspended IS DISTINCT FROM false THEN
        RETURN QUERY SELECT NULL::text, 'suspended'::text;
        RETURN;
    END IF;
    IF NOT (SELECT e.e_enabled FROM tarantula.alert_effective(p_org, p_type) e) THEN
        RETURN QUERY SELECT NULL::text, 'disabled'::text;
        RETURN;
    END IF;
    SELECT a.id INTO v_previous FROM tarantula.alerts a
    WHERE a.organization_id = p_org AND a.fingerprint = v_print AND a.state = 'resolved'
    ORDER BY a.resolved_at DESC LIMIT 1;
    INSERT INTO tarantula.alerts (organization_id, alert_type, fingerprint, severity, subject_kind, subject_id,
        discriminator, detail, recurrence_of)
    VALUES (p_org, p_type, v_print, v_severity, p_kind, p_subject, p_discriminator, v_detail, v_previous)
    RETURNING * INTO v_created;
    PERFORM tarantula.alert_log(v_created, CASE WHEN v_previous IS NULL THEN 'opened' ELSE 'recurred' END, NULL,
        CASE WHEN v_overflow THEN '{"detail_overflow":true}'::jsonb ELSE '{}'::jsonb END, 'opened');
    RETURN QUERY SELECT v_created.id, CASE WHEN v_previous IS NULL THEN 'opened' ELSE 'recurred' END;
END
$$;

-- Makes the unresolved alerts of a type (inside the scope) say what is true NOW: raises the conditions in
-- `p_present` ([{kind, id, discr, severity, detail}]) and resolves, by condition, every other one of the scope.
-- A type the organization turned off holds no condition, so its alerts close. The scope narrows what may be
-- resolved: `p_scope_subject` (one subject) and `p_scope_prefix` (the discriminator starts with it).
CREATE FUNCTION tarantula.alert_apply(p_org text, p_type text, p_present jsonb, p_scope_subject text, p_scope_prefix text)
RETURNS TABLE (r_opened integer, r_resolved integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    v_present jsonb := COALESCE(p_present, '[]'::jsonb);
    item jsonb;
    prints bytea[] := ARRAY[]::bytea[];
    outcome record;
    stale tarantula.alerts%ROWTYPE;
    opened integer := 0;
    resolved integer := 0;
BEGIN
    IF NOT (SELECT e.e_enabled FROM tarantula.alert_effective(p_org, p_type) e) THEN
        v_present := '[]'::jsonb;
    END IF;
    FOR item IN SELECT value FROM jsonb_array_elements(v_present) LOOP
        prints := prints || tarantula.alert_fingerprint(p_org, p_type, item ->> 'kind', item ->> 'id', COALESCE(item ->> 'discr', ''));
        SELECT * INTO outcome FROM tarantula.alert_raise_core(p_org, p_type, item ->> 'kind', item ->> 'id',
            COALESCE(item ->> 'discr', ''), item ->> 'severity', COALESCE(item -> 'detail', '{}'::jsonb), false);
        IF outcome.r_action IN ('opened', 'recurred') THEN
            opened := opened + 1;
        END IF;
    END LOOP;
    FOR stale IN
        SELECT * FROM tarantula.alerts a
        WHERE a.organization_id = p_org AND a.alert_type = p_type AND a.state <> 'resolved'
            AND (p_scope_subject IS NULL OR a.subject_id = p_scope_subject)
            AND (p_scope_prefix IS NULL OR starts_with(a.discriminator, p_scope_prefix))
            AND NOT (a.fingerprint = ANY (prints))
        ORDER BY a.id FOR UPDATE
    LOOP
        PERFORM tarantula.alert_resolve_core(stale.id, 'auto', NULL);
        resolved := resolved + 1;
    END LOOP;
    RETURN QUERY SELECT opened, resolved;
END
$$;

-- The gate of a person's routine. Returns true for an administrator (global, or of the organization).
-- An operator passes only when `p_administrator_only` is false. A member needs an ACTIVE organization
-- (PTA30); the global administrator keeps administrative access to a suspended one (DEC-060/067).
CREATE FUNCTION tarantula.alert_authorize(p_org text, p_administrator_only boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    administrator boolean;
    operator boolean;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_org THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'only a person acknowledges, silences or resolves an alert' USING ERRCODE = '42501';
    END IF;
    administrator := tarantula.is_global_administrator() OR EXISTS (
        SELECT 1 FROM tarantula.memberships m JOIN tarantula.organizations o ON o.id = m.organization_id
        WHERE m.organization_id = p_org AND m.user_id = tarantula.current_user_id() AND m.status = 'active'
            AND m.role = 'organization_administrator' AND o.status = 'active');
    operator := EXISTS (
        SELECT 1 FROM tarantula.memberships m JOIN tarantula.organizations o ON o.id = m.organization_id
        WHERE m.organization_id = p_org AND m.user_id = tarantula.current_user_id() AND m.status = 'active'
            AND m.role = 'operator' AND o.status = 'active');
    IF NOT administrator AND (p_administrator_only OR NOT operator) THEN
        RAISE EXCEPTION 'this role may not do that to an alert' USING ERRCODE = '42501';
    END IF;
    IF NOT tarantula.is_global_administrator()
        AND NOT EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = p_org AND o.status = 'active') THEN
        RAISE EXCEPTION 'the organization is not active' USING ERRCODE = 'PTA30';
    END IF;
    RETURN administrator;
END
$$;

-- The gate of the routines of the system (the consumer and the sweeper): the organization of the
-- transaction, and no person.
CREATE FUNCTION tarantula.alert_system_gate(p_org text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_org THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'alerts are raised and cleared by the system, not by a session' USING ERRCODE = '42501';
    END IF;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The routines of the system
-- ---------------------------------------------------------------------------------------------

-- A condition holds (an event told the consumer). Returns the alert and what happened to it.
CREATE FUNCTION tarantula.alert_raise(
    p_org text, p_type text, p_kind text, p_subject text, p_discriminator text, p_severity text, p_detail jsonb
) RETURNS TABLE (r_id text, r_action text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM tarantula.alert_system_gate(p_org);
    RETURN QUERY SELECT * FROM tarantula.alert_raise_core(p_org, p_type, p_kind, p_subject,
        COALESCE(p_discriminator, ''), p_severity, p_detail, true);
END
$$;

-- The condition no longer holds. Only the types the condition resolves (`auto`): a manual one is resolved by a
-- person. True when an alert was resolved.
CREATE FUNCTION tarantula.alert_clear(p_org text, p_type text, p_kind text, p_subject text, p_discriminator text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    info record;
    found_alert tarantula.alerts%ROWTYPE;
BEGIN
    PERFORM tarantula.alert_system_gate(p_org);
    SELECT * INTO info FROM tarantula.alert_catalog() c WHERE c.c_type = p_type;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown alert type' USING ERRCODE = 'PTA50';
    END IF;
    IF info.c_resolution <> 'auto' THEN
        RAISE EXCEPTION 'this alert is resolved by a person' USING ERRCODE = 'PTA55';
    END IF;
    SELECT * INTO found_alert FROM tarantula.alerts a
    WHERE a.organization_id = p_org AND a.state <> 'resolved'
        AND a.fingerprint = tarantula.alert_fingerprint(p_org, p_type, p_kind, p_subject, COALESCE(p_discriminator, ''))
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM tarantula.alert_resolve_core(found_alert.id, 'auto', NULL);
    RETURN true;
END
$$;

-- What the SERVER can see of the sources today, said as alerts. `p_source` names ONE source, so that a source
-- that fails never stops the others (the sweeper calls them one by one); `p_asset` / `p_policy` narrow what
-- is raised and resolved to what an event is about. The reads are the OWNER's, with the elevation of the
-- ingestion (0150) restored before returning, because the tables belong to the administrators' policies.
CREATE FUNCTION tarantula.alert_reconcile(p_org text, p_source text, p_asset text DEFAULT NULL, p_policy text DEFAULT NULL)
RETURNS TABLE (r_opened integer, r_resolved integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    threshold integer;
    present jsonb;
    opened integer := 0;
    resolved integer := 0;
    step record;
    silence tarantula.alerts%ROWTYPE;
    renewed tarantula.alerts%ROWTYPE;
    stale tarantula.alerts%ROWTYPE;
BEGIN
    PERFORM tarantula.alert_system_gate(p_org);
    IF p_source NOT IN ('agents', 'certificates', 'credentials', 'packages', 'git', 'collections', 'compliance', 'host_keys', 'silences') THEN
        RAISE EXCEPTION 'unknown alert source' USING ERRCODE = '22023';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);

    IF p_source = 'agents' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'agent_offline') e;
        -- Never heard is counted from the binding, so a new AGENT that never came is offline too.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(b.agent_instance_id, 'hex'),
            'detail', jsonb_build_object('threshold_minutes', threshold))), '[]'::jsonb) INTO present
        FROM tarantula.agent_organization_bindings b
        JOIN tarantula.agent_identities i ON i.agent_instance_id = b.agent_instance_id
        WHERE b.organization_id = p_org AND b.status = 'active' AND i.status = 'active'
            AND COALESCE(i.last_seen_at, b.created_at) < clock_timestamp() - make_interval(mins => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'agent_offline', present, NULL, NULL);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'certificates' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'agent_certificate_expiring') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(c.agent_instance_id, 'hex'),
            'severity', CASE WHEN c.not_after <= clock_timestamp() THEN 'critical' ELSE 'medium' END,
            'detail', jsonb_build_object('threshold_days', threshold, 'expired', c.not_after <= clock_timestamp()))), '[]'::jsonb) INTO present
        FROM (
            -- The newest certificate of each AGENT: a renewal puts a later one in its place.
            SELECT cert.agent_instance_id, max(cert.not_after) AS not_after
            FROM tarantula.agent_certificates cert
            JOIN tarantula.agent_organization_bindings b ON b.agent_instance_id = cert.agent_instance_id
                AND b.organization_id = p_org AND b.status = 'active'
            WHERE cert.status = 'active' AND cert.not_after IS NOT NULL
            GROUP BY cert.agent_instance_id
        ) c
        WHERE c.not_after < clock_timestamp() + make_interval(days => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'agent_certificate_expiring', present, NULL, NULL);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'credentials' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'credential_expiring') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'credential', 'id', p.id,
            'severity', CASE WHEN p.expires_at <= clock_timestamp() THEN 'critical' ELSE 'medium' END,
            'detail', jsonb_build_object('threshold_days', threshold, 'expired', p.expires_at <= clock_timestamp()))), '[]'::jsonb) INTO present
        FROM tarantula.credential_profiles p
        WHERE p.organization_id = p_org AND p.deleted_at IS NULL AND p.expires_at IS NOT NULL
            AND p.expires_at < clock_timestamp() + make_interval(days => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'credential_expiring', present, NULL, NULL);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'packages' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'package_expiring') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'agent', 'id', encode(k.agent_instance_id, 'hex'),
            'detail', jsonb_build_object('threshold_days', threshold, 'expired', k.valid_until <= clock_timestamp()))), '[]'::jsonb) INTO present
        FROM tarantula.operation_packages k
        JOIN tarantula.agent_organization_bindings b ON b.agent_instance_id = k.agent_instance_id
            AND b.organization_id = k.organization_id AND b.status = 'active'
        WHERE k.organization_id = p_org AND k.valid_until < clock_timestamp() + make_interval(days => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'package_expiring', present, NULL, NULL);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'git' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'git_export_failed') e;
        -- The same reading as the `stalled` of the destination: on, holding versions it cannot export, for
        -- longer than the threshold.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'destination', 'id', d.id,
            'detail', jsonb_build_object('state', s.state, 'threshold_minutes', threshold))), '[]'::jsonb) INTO present
        FROM tarantula.git_destinations d
        JOIN tarantula.git_destination_status s ON s.destination_id = d.id
        WHERE d.organization_id = p_org AND d.enabled AND s.state IN ('retrying', 'diverged', 'git_unavailable')
            AND (SELECT min(i.created_at) FROM tarantula.git_export_items i
                 WHERE i.destination_id = d.id AND i.state = 'pending') < clock_timestamp() - make_interval(mins => threshold);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'git_export_failed', present, NULL, NULL);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'collections' THEN
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'collection_failing') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'asset', 'id', s.asset_id,
            'detail', jsonb_build_object('failures', s.consecutive_failures, 'error_code', s.last_error_code))), '[]'::jsonb) INTO present
        FROM tarantula.asset_configuration_state s
        JOIN tarantula.assets a ON a.organization_id = s.organization_id AND a.id = s.asset_id AND a.deleted_at IS NULL
        WHERE s.organization_id = p_org AND s.last_attempt_ok IS FALSE AND s.consecutive_failures >= threshold
            AND (p_asset IS NULL OR s.asset_id = p_asset);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'collection_failing', present, p_asset, NULL);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;
        SELECT e.e_threshold INTO threshold FROM tarantula.alert_effective(p_org, 'auth_failure') e;
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'asset', 'id', s.asset_id,
            'detail', jsonb_build_object('failures', s.consecutive_failures, 'error_code', s.last_error_code))), '[]'::jsonb) INTO present
        FROM tarantula.asset_configuration_state s
        JOIN tarantula.assets a ON a.organization_id = s.organization_id AND a.id = s.asset_id AND a.deleted_at IS NULL
        WHERE s.organization_id = p_org AND s.last_attempt_ok IS FALSE AND s.last_error_code = 'authentication_failed'
            AND s.consecutive_failures >= threshold AND (p_asset IS NULL OR s.asset_id = p_asset);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'auth_failure', present, p_asset, NULL);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'compliance' THEN
        -- A pair that has NO current state any more (the rule left the revision, the asset left the scope or was
        -- purged: the purge announces nothing, DEC of the Gerente) closes its alert with its own reason, so the
        -- trail tells "it went away" from "it was fixed". This runs for the whole organization every minute, so
        -- it does not depend on an event that the purge never sends.
        FOR stale IN
            SELECT * FROM tarantula.alerts a
            WHERE a.organization_id = p_org AND a.alert_type = 'critical_violation' AND a.state <> 'resolved'
                AND (p_asset IS NULL OR a.subject_id = p_asset)
                AND (p_policy IS NULL OR split_part(a.discriminator, ':', 1) = p_policy)
                AND NOT EXISTS (SELECT 1 FROM tarantula.compliance_results r
                    WHERE r.organization_id = a.organization_id AND r.asset_id = a.subject_id
                        AND r.policy_id = split_part(a.discriminator, ':', 1)
                        AND r.rule_id = split_part(a.discriminator, ':', 2))
            ORDER BY a.id FOR UPDATE
        LOOP
            PERFORM tarantula.alert_resolve_core(stale.id, 'auto', NULL, 'resolved_removed');
            resolved := resolved + 1;
        END LOOP;
        -- Only the CURRENT revision of an ACTIVE policy on a live asset counts: a retired policy, an older
        -- revision and a deleted asset hold no violation.
        SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', 'asset', 'id', r.asset_id,
            'discr', r.policy_id || ':' || r.rule_id,
            'detail', jsonb_build_object('rule_id', r.rule_id, 'policy_revision', r.policy_revision))), '[]'::jsonb) INTO present
        FROM tarantula.compliance_results r
        JOIN tarantula.policy_state s ON s.organization_id = r.organization_id AND s.policy_id = r.policy_id
            AND s.status = 'active' AND s.current_revision = r.policy_revision
        JOIN tarantula.assets a ON a.organization_id = r.organization_id AND a.id = r.asset_id AND a.deleted_at IS NULL
        WHERE r.organization_id = p_org AND r.outcome = 'violation' AND r.severity = 'critical'
            AND (p_asset IS NULL OR r.asset_id = p_asset) AND (p_policy IS NULL OR r.policy_id = p_policy);
        SELECT * INTO step FROM tarantula.alert_apply(p_org, 'critical_violation', present, p_asset,
            CASE WHEN p_policy IS NULL THEN NULL ELSE p_policy || ':' END);
        opened := opened + step.r_opened; resolved := resolved + step.r_resolved;

    ELSIF p_source = 'host_keys' THEN
        -- Resolution only: a key that is no longer a candidate was decided by an administrator (approved or
        -- revoked), and an asset that is gone has nothing to decide. It never resolves by time.
        FOR stale IN
            SELECT * FROM tarantula.alerts a
            WHERE a.organization_id = p_org AND a.alert_type = 'host_key_changed' AND a.state <> 'resolved'
                AND (p_asset IS NULL OR a.subject_id = p_asset)
                AND NOT EXISTS (SELECT 1 FROM tarantula.asset_host_keys k
                    JOIN tarantula.assets x ON x.organization_id = k.organization_id AND x.id = k.asset_id AND x.deleted_at IS NULL
                    WHERE k.organization_id = a.organization_id AND k.asset_id = a.subject_id
                        AND k.fingerprint = a.discriminator AND k.state = 'candidate')
            ORDER BY a.id FOR UPDATE
        LOOP
            PERFORM tarantula.alert_resolve_core(stale.id, 'auto', NULL);
            resolved := resolved + 1;
        END LOOP;

    ELSE
        -- The end of a silence: the attribute goes; an alert that is still OPEN (nobody acknowledged it)
        -- notifies once more. The silence hides notifications, never the alert nor its resolution.
        FOR silence IN
            SELECT * FROM tarantula.alerts a
            WHERE a.organization_id = p_org AND a.state <> 'resolved' AND a.silenced_until IS NOT NULL
                AND a.silenced_until <= clock_timestamp()
            ORDER BY a.id FOR UPDATE
        LOOP
            UPDATE tarantula.alerts SET silenced_until = NULL, silenced_by = NULL, revision = revision + 1
            WHERE id = silence.id RETURNING * INTO renewed;
            PERFORM tarantula.alert_log(renewed, 'silence_expired', NULL, '{}'::jsonb,
                CASE WHEN renewed.state = 'open' THEN 'silence_expired' END);
            resolved := resolved + 1;
        END LOOP;
    END IF;

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN QUERY SELECT opened, resolved;
END
$$;

-- The organizations the sweeper visits: the active ones (a suspended organization keeps its alerts as they are).
CREATE FUNCTION tarantula.alert_active_organizations()
RETURNS TABLE (r_organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT o.id FROM tarantula.organizations o WHERE o.status = 'active' ORDER BY o.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Retention (P-46): a RESOLVED alert and its trail 365 days after it was resolved, item by item (an item that
-- fails is counted and the others go on). An alert that is not resolved is never touched, and the guards
-- refuse it anyway.
CREATE FUNCTION tarantula.alerts_purge() RETURNS TABLE (r_purged integer, r_failed integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    due record;
    purged integer := 0;
    failed integer := 0;
BEGIN
    PERFORM set_config('tarantula.alert_purge', 'on', true);
    FOR due IN
        SELECT a.id, a.organization_id FROM tarantula.alerts a
        WHERE a.state = 'resolved' AND a.resolved_at < clock_timestamp() - interval '365 days'
        ORDER BY a.resolved_at, a.id LIMIT 1000
    LOOP
        BEGIN
            DELETE FROM tarantula.alert_events WHERE organization_id = due.organization_id AND alert_id = due.id;
            DELETE FROM tarantula.alerts WHERE organization_id = due.organization_id AND id = due.id;
            purged := purged + 1;
        EXCEPTION WHEN OTHERS THEN
            failed := failed + 1;
        END;
    END LOOP;
    PERFORM set_config('tarantula.alert_purge', 'off', true);
    RETURN QUERY SELECT purged, failed;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The routines of a person
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.alert_acknowledge(p_org text, p_id text, p_expected bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_alert tarantula.alerts%ROWTYPE;
    changed tarantula.alerts%ROWTYPE;
BEGIN
    PERFORM tarantula.alert_authorize(p_org, false);
    SELECT * INTO current_alert FROM tarantula.alerts a WHERE a.organization_id = p_org AND a.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such alert' USING ERRCODE = 'PTA51';
    END IF;
    IF current_alert.revision IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'the alert changed since it was read' USING ERRCODE = 'PTA53';
    END IF;
    IF current_alert.state <> 'open' THEN
        RAISE EXCEPTION 'only an open alert is acknowledged' USING ERRCODE = 'PTA52';
    END IF;
    UPDATE tarantula.alerts
    SET state = 'acknowledged', acknowledged_by = tarantula.current_user_id(), acknowledged_at = clock_timestamp(),
        revision = revision + 1
    WHERE id = current_alert.id RETURNING * INTO changed;
    PERFORM tarantula.alert_log(changed, 'acknowledged', tarantula.current_user_id(), '{}'::jsonb, 'acknowledged');
    RETURN changed.revision;
END
$$;

-- The silence of an alert that is not resolved: in the future, at most 7 days for an operator and 30 for an
-- administrator (counted by the central clock). Silencing again replaces the end; it never touches the state.
CREATE FUNCTION tarantula.alert_silence(p_org text, p_id text, p_expected bigint, p_until timestamptz) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    administrator boolean;
    current_alert tarantula.alerts%ROWTYPE;
    changed tarantula.alerts%ROWTYPE;
    instant timestamptz := clock_timestamp();
    ceiling timestamptz;
BEGIN
    administrator := tarantula.alert_authorize(p_org, false);
    SELECT * INTO current_alert FROM tarantula.alerts a WHERE a.organization_id = p_org AND a.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such alert' USING ERRCODE = 'PTA51';
    END IF;
    IF current_alert.revision IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'the alert changed since it was read' USING ERRCODE = 'PTA53';
    END IF;
    IF current_alert.state = 'resolved' THEN
        RAISE EXCEPTION 'a resolved alert is not silenced' USING ERRCODE = 'PTA52';
    END IF;
    ceiling := instant + (CASE WHEN administrator THEN interval '30 days' ELSE interval '7 days' END);
    IF p_until IS NULL OR p_until <= instant OR p_until > ceiling THEN
        RAISE EXCEPTION 'the silence is in the past or above the ceiling of the role' USING ERRCODE = 'PTA54';
    END IF;
    UPDATE tarantula.alerts
    SET silenced_until = p_until, silenced_by = tarantula.current_user_id(), revision = revision + 1
    WHERE id = current_alert.id RETURNING * INTO changed;
    PERFORM tarantula.alert_log(changed, 'silenced', tarantula.current_user_id(),
        jsonb_build_object('until_unix_seconds', floor(extract(epoch FROM p_until))::bigint), NULL);
    RETURN changed.revision;
END
$$;

-- A person resolves ONLY a type that resolves by hand; the others are resolved by their condition
-- (`PTA55`: acknowledging, silencing or resolving never clears, for instance, a blocked remediation cycle).
CREATE FUNCTION tarantula.alert_resolve(p_org text, p_id text, p_expected bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_alert tarantula.alerts%ROWTYPE;
    mode text;
    revised bigint;
BEGIN
    PERFORM tarantula.alert_authorize(p_org, false);
    SELECT * INTO current_alert FROM tarantula.alerts a WHERE a.organization_id = p_org AND a.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such alert' USING ERRCODE = 'PTA51';
    END IF;
    IF current_alert.revision IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'the alert changed since it was read' USING ERRCODE = 'PTA53';
    END IF;
    IF current_alert.state = 'resolved' THEN
        RAISE EXCEPTION 'the alert is already resolved' USING ERRCODE = 'PTA52';
    END IF;
    SELECT c.c_resolution INTO mode FROM tarantula.alert_catalog() c WHERE c.c_type = current_alert.alert_type;
    IF mode IS DISTINCT FROM 'manual' THEN
        RAISE EXCEPTION 'this alert is resolved by its condition' USING ERRCODE = 'PTA55';
    END IF;
    PERFORM tarantula.alert_resolve_core(current_alert.id, 'manual', tarantula.current_user_id());
    SELECT a.revision INTO revised FROM tarantula.alerts a WHERE a.id = current_alert.id;
    RETURN revised;
END
$$;

-- Changes the settings of the organization: `p_changes` is [{type, enabled?, threshold?}] (a null threshold goes
-- back to the default). The settings are ONE document: `p_expected` is its revision (the largest one, 1 while the
-- organization adjusted nothing), and the change takes the next. A type that is never turned off is PTA56; a threshold outside the limits is PTA57.
CREATE FUNCTION tarantula.alert_settings_update(p_org text, p_expected bigint, p_changes jsonb) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    item jsonb;
    info record;
    held bigint;
    next_revision bigint;
    want_enabled boolean;
    want_threshold integer;
    previous tarantula.alert_settings%ROWTYPE;
BEGIN
    PERFORM tarantula.alert_authorize(p_org, true);
    IF p_changes IS NULL OR jsonb_typeof(p_changes) <> 'array' OR jsonb_array_length(p_changes) NOT BETWEEN 1 AND 64 THEN
        RAISE EXCEPTION 'invalid settings' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:alert_settings:' || p_org, 0));
    SELECT COALESCE(max(s.revision), 1) INTO held FROM tarantula.alert_settings s WHERE s.organization_id = p_org;
    IF held IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'the settings changed since they were read' USING ERRCODE = 'PTA53';
    END IF;
    next_revision := held + 1;
    FOR item IN SELECT value FROM jsonb_array_elements(p_changes) LOOP
        SELECT * INTO info FROM tarantula.alert_catalog() c WHERE c.c_type = item ->> 'type';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'unknown alert type' USING ERRCODE = 'PTA50';
        END IF;
        SELECT * INTO previous FROM tarantula.alert_settings s WHERE s.organization_id = p_org AND s.alert_type = info.c_type;
        want_enabled := CASE WHEN item ? 'enabled' THEN (item ->> 'enabled')::boolean ELSE COALESCE(previous.enabled, true) END;
        want_threshold := CASE WHEN item ? 'threshold' THEN (item ->> 'threshold')::integer ELSE previous.threshold END;
        IF NOT want_enabled AND info.c_required THEN
            RAISE EXCEPTION 'this alert type is never turned off' USING ERRCODE = 'PTA56';
        END IF;
        IF want_threshold IS NOT NULL AND (info.c_default IS NULL OR want_threshold NOT BETWEEN info.c_min AND info.c_max) THEN
            RAISE EXCEPTION 'the threshold is outside the limits of the type' USING ERRCODE = 'PTA57';
        END IF;
        INSERT INTO tarantula.alert_settings (organization_id, alert_type, enabled, threshold, revision, updated_by)
        VALUES (p_org, info.c_type, want_enabled, want_threshold, next_revision, tarantula.current_user_id())
        ON CONFLICT (organization_id, alert_type) DO UPDATE
        SET enabled = EXCLUDED.enabled, threshold = EXCLUDED.threshold, revision = EXCLUDED.revision,
            updated_by = EXCLUDED.updated_by, updated_at = clock_timestamp();
    END LOOP;
    RETURN next_revision;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Who may call what: the application role calls the routines; the helpers are the owner's only
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON FUNCTION tarantula.alert_effective(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_log(tarantula.alerts, text, text, jsonb, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_resolve_core(text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_raise_core(text, text, text, text, text, text, jsonb, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_apply(text, text, jsonb, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_authorize(text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_system_gate(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_raise(text, text, text, text, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_clear(text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_reconcile(text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_active_organizations() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alerts_purge() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_acknowledge(text, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_silence(text, text, bigint, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_resolve(text, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.alert_settings_update(text, bigint, jsonb) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION tarantula.alert_raise(text, text, text, text, text, text, jsonb) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_clear(text, text, text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_reconcile(text, text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_active_organizations() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alerts_purge() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_acknowledge(text, text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_silence(text, text, bigint, timestamptz) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_resolve(text, text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.alert_settings_update(text, bigint, jsonb) TO tarantula_runtime;
