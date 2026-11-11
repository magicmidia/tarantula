-- 04-T10 (roadmap 3.4, DEC-071/105, CONTRATO-OND-04): the in-app notifications, the bell. One row PER USER, made from
-- the outbox events of the alerts (`alert.opened|escalated|silence_expired|resolved`) and from the dead-letter of
-- an external notification (`notification.dead_letter`, 04-T9).
--
--   * Who receives (provisional, Pergunta 8): the members with an ACTIVE membership of the role organization
--     administrator or operator (a reader never receives a row); a dead letter goes to the administrators only (the
--     ones who can resend it). The recipients are resolved when the event is consumed; a person who was suspended or
--     whose membership was revoked gets nothing. The end of an alert goes only to who got its beginning.
--   * What a row says: a code, a severity, the subject (kind, id, short label), the codes of the alert (numbers and
--     short codes only) and the instants. Never text of a device, never a secret, never a hash of content.
--   * Privacy between people is the ROW LEVEL SECURITY, not a filter of the API: the runtime sees a row only in the
--     organization of the context, for the user of the context, while that user's membership is active. The global
--     administrator and the administrator of the organization see only their own rows. The runtime cannot insert or
--     delete; it may only mark ITS OWN row read (`UPDATE (read_at)`), once, and the instant is the database's.
--   * Retention (provisional, Pergunta 15): 90 days after the row was made, read or not, and the rows of a person who
--     is no longer an active member, one by one. Cap: 500 rows per person and organization; the oldest READ row goes
--     first, and when all 500 are unread the oldest unread one is dropped and COUNTED in `overflow`, which the bell
--     shows (never a silent loss).
--
-- Error codes: PTA20 context, 42501 role or person missing, 22023 malformed event.

CREATE TABLE tarantula.user_notifications (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    user_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('alert.opened', 'alert.escalated', 'alert.silence_expired', 'alert.resolved', 'notification.dead_letter')),
    -- The alert type (`agent_offline`) or `delivery_dead`: a code the WEB turns into words.
    code text NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{0,63}$'),
    severity text NOT NULL CHECK (severity IN ('critical', 'medium', 'low')),
    -- A reference, not a foreign key: the alert may be purged (365 d) after this row (90 d) and must not be blocked by it.
    alert_id text CHECK (alert_id IS NULL OR char_length(alert_id) BETWEEN 1 AND 64),
    subject_kind text NOT NULL CHECK (subject_kind ~ '^[a-z][a-z0-9_]{0,31}$'),
    subject_id text NOT NULL CHECK (char_length(subject_id) BETWEEN 1 AND 64),
    subject_label text CHECK (subject_label IS NULL OR (char_length(subject_label) <= 80 AND subject_label !~ '[[:cntrl:]]')),
    codes jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(codes) = 'object' AND octet_length(codes::text) <= 512),
    dedupe_key text NOT NULL CHECK (char_length(dedupe_key) BETWEEN 1 AND 200),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    read_at timestamptz,
    UNIQUE (user_id, dedupe_key),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, user_id) REFERENCES tarantula.memberships (organization_id, user_id),
    CHECK (read_at IS NULL OR read_at >= created_at)
);
-- The page of a person (newest first) and the counters of the bell (the unread ones only).
CREATE INDEX user_notifications_by_user ON tarantula.user_notifications (organization_id, user_id, created_at DESC, id DESC);
CREATE INDEX user_notifications_unread ON tarantula.user_notifications (organization_id, user_id, severity) WHERE read_at IS NULL;
CREATE INDEX user_notifications_by_alert ON tarantula.user_notifications (organization_id, alert_id, user_id) WHERE alert_id IS NOT NULL;
CREATE INDEX user_notifications_by_age ON tarantula.user_notifications (created_at);

-- One row per person and organization: the lock that keeps the cap exact (a ROW lock, so no entry in the shared
-- table of locks however many people one event reaches) and the counter of the unread rows that the cap dropped.
CREATE TABLE tarantula.user_notification_state (
    organization_id text NOT NULL,
    user_id text NOT NULL,
    overflow bigint NOT NULL DEFAULT 0 CHECK (overflow >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, user_id),
    FOREIGN KEY (organization_id, user_id) REFERENCES tarantula.memberships (organization_id, user_id)
);

-- ---------------------------------------------------------------------------------------------
-- The guard of a row (it holds for the owner too): what a row says never changes; it is read once, at the
-- database's own instant, and never goes back to unread.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.user_notifications_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF (NEW.id, NEW.organization_id, NEW.user_id, NEW.kind, NEW.code, NEW.severity, NEW.alert_id, NEW.subject_kind,
            NEW.subject_id, NEW.subject_label, NEW.codes, NEW.dedupe_key, NEW.created_at)
        IS DISTINCT FROM (OLD.id, OLD.organization_id, OLD.user_id, OLD.kind, OLD.code, OLD.severity, OLD.alert_id,
            OLD.subject_kind, OLD.subject_id, OLD.subject_label, OLD.codes, OLD.dedupe_key, OLD.created_at) THEN
        RAISE EXCEPTION 'what a notification says never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.read_at IS NOT NULL AND NEW.read_at IS DISTINCT FROM OLD.read_at THEN
        RAISE EXCEPTION 'a read notification is final: it does not go back to unread' USING ERRCODE = '42501';
    END IF;
    IF OLD.read_at IS NULL AND NEW.read_at IS NOT NULL THEN
        NEW.read_at := clock_timestamp();
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER user_notifications_guard BEFORE UPDATE ON tarantula.user_notifications
    FOR EACH ROW EXECUTE FUNCTION tarantula.user_notifications_guard();
REVOKE ALL ON FUNCTION tarantula.user_notifications_guard() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Row security: TWO conditions (the organization of the context AND the person of the context) plus an active
-- membership. The owner keeps its own policy so that the routines below can write.
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.user_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.user_notifications FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.user_notification_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.user_notification_state FORCE ROW LEVEL SECURITY;

CREATE POLICY user_notifications_own ON tarantula.user_notifications
    USING (
        organization_id = tarantula.current_organization_id()
        AND user_id = tarantula.current_user_id()
        AND EXISTS (SELECT 1 FROM tarantula.memberships m
            WHERE m.organization_id = user_notifications.organization_id AND m.user_id = user_notifications.user_id AND m.status = 'active'))
    WITH CHECK (
        organization_id = tarantula.current_organization_id()
        AND user_id = tarantula.current_user_id()
        AND EXISTS (SELECT 1 FROM tarantula.memberships m
            WHERE m.organization_id = user_notifications.organization_id AND m.user_id = user_notifications.user_id AND m.status = 'active'));
CREATE POLICY user_notification_state_own ON tarantula.user_notification_state FOR SELECT
    USING (
        organization_id = tarantula.current_organization_id()
        AND user_id = tarantula.current_user_id()
        AND EXISTS (SELECT 1 FROM tarantula.memberships m
            WHERE m.organization_id = user_notification_state.organization_id AND m.user_id = user_notification_state.user_id AND m.status = 'active'));
CREATE POLICY user_notifications_owner_role ON tarantula.user_notifications
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.user_notifications'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.user_notifications'::regclass));
CREATE POLICY user_notification_state_owner_role ON tarantula.user_notification_state
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.user_notification_state'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.user_notification_state'::regclass));

REVOKE ALL ON tarantula.user_notifications, tarantula.user_notification_state FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.user_notifications, tarantula.user_notification_state TO tarantula_runtime;
-- The one thing a person changes: its own row, `read_at`.
GRANT UPDATE (read_at) ON tarantula.user_notifications TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- The consumer: an event becomes one row per recipient (the organization is the broker's subject)
-- ---------------------------------------------------------------------------------------------

-- `p_kind` is the type of the event; `p_ref` the alert (or, for a dead letter, the delivery); `p_revision` the
-- revision the event carries (0 for a dead letter). Returns how many rows were made (a redelivered event makes none).
CREATE FUNCTION tarantula.user_notification_create(p_org text, p_kind text, p_ref text, p_revision bigint)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    organization_active boolean;
    found_alert tarantula.alerts%ROWTYPE;
    delivery tarantula.notification_deliveries%ROWTYPE;
    row_code text;
    row_severity text;
    row_subject_kind text;
    row_subject_id text;
    row_label text;
    row_codes jsonb;
    row_alert text;
    row_dedupe text;
    administrators_only boolean := false;
    recipient record;
    created integer := 0;
    inserted integer;
    kept integer;
BEGIN
    PERFORM tarantula.notification_system_gate(p_org);
    IF p_kind NOT IN ('alert.opened', 'alert.escalated', 'alert.silence_expired', 'alert.resolved', 'notification.dead_letter')
        OR p_ref IS NULL OR char_length(p_ref) NOT BETWEEN 1 AND 64 OR p_revision IS NULL OR p_revision < 0 THEN
        RAISE EXCEPTION 'malformed notification event' USING ERRCODE = '22023';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT o.status = 'active' INTO organization_active FROM tarantula.organizations o WHERE o.id = p_org;
    -- A suspended organization makes no new row (DEC-067): the alert stays, the bell is quiet.
    IF NOT COALESCE(organization_active, false) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 0;
    END IF;
    IF p_kind = 'notification.dead_letter' THEN
        SELECT * INTO delivery FROM tarantula.notification_deliveries d WHERE d.organization_id = p_org AND d.id = p_ref;
        IF NOT FOUND THEN
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            RETURN 0;
        END IF;
        row_code := 'delivery_dead';
        row_severity := 'medium';
        row_subject_kind := 'notification_channel';
        row_subject_id := delivery.channel_id;
        row_label := (SELECT left(regexp_replace(c.name, '[[:cntrl:]]', '', 'g'), 80)
            FROM tarantula.notification_channels c WHERE c.organization_id = p_org AND c.id = delivery.channel_id);
        row_codes := jsonb_strip_nulls(jsonb_build_object('attempts', delivery.attempts, 'reason', delivery.last_error));
        row_alert := delivery.alert_id;
        row_dedupe := 'dead:' || delivery.id;
        administrators_only := true;
    ELSE
        SELECT * INTO found_alert FROM tarantula.alerts a WHERE a.organization_id = p_org AND a.id = p_ref;
        IF NOT FOUND
            -- An alert that came and went before this event was consumed tells nobody anything (nor its end).
            OR (found_alert.state = 'resolved' AND p_kind <> 'alert.resolved')
            -- A silenced alert does not notify (T8: the silence suppresses the notification, never the record); the end
            -- of the silence makes its own event.
            OR (p_kind IN ('alert.opened', 'alert.escalated') AND found_alert.silenced_until IS NOT NULL
                AND found_alert.silenced_until > clock_timestamp()) THEN
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            RETURN 0;
        END IF;
        row_code := found_alert.alert_type;
        row_severity := found_alert.severity;
        row_subject_kind := found_alert.subject_kind;
        row_subject_id := found_alert.subject_id;
        row_label := CASE WHEN found_alert.subject_kind = 'asset' THEN
            (SELECT left(regexp_replace(x.hostname, '[[:cntrl:]]', '', 'g'), 80)
             FROM tarantula.assets x WHERE x.organization_id = p_org AND x.id = found_alert.subject_id) END;
        row_codes := tarantula.notification_codes(found_alert.detail);
        row_alert := found_alert.id;
        row_dedupe := 'alert:' || p_ref || ':' || p_kind || ':' || p_revision::text;
    END IF;
    -- A code too big is never cut in silence: the row says so.
    IF octet_length(row_codes::text) > 512 THEN
        row_codes := jsonb_build_object('codes_overflow', true);
    END IF;
    FOR recipient IN
        SELECT m.user_id
        FROM tarantula.memberships m JOIN tarantula.users u ON u.id = m.user_id
        WHERE m.organization_id = p_org AND m.status = 'active' AND u.status = 'active'
            AND (m.role = 'organization_administrator' OR (m.role = 'operator' AND NOT administrators_only))
            -- The end of an alert only to who got its beginning.
            AND (p_kind <> 'alert.resolved' OR EXISTS (
                SELECT 1 FROM tarantula.user_notifications n
                WHERE n.organization_id = p_org AND n.user_id = m.user_id AND n.alert_id = p_ref
                    AND n.kind IN ('alert.opened', 'alert.escalated', 'alert.silence_expired')))
        ORDER BY m.user_id
    LOOP
        INSERT INTO tarantula.user_notification_state (organization_id, user_id) VALUES (p_org, recipient.user_id)
        ON CONFLICT (organization_id, user_id) DO NOTHING;
        PERFORM 1 FROM tarantula.user_notification_state s
        WHERE s.organization_id = p_org AND s.user_id = recipient.user_id FOR UPDATE;
        INSERT INTO tarantula.user_notifications
            (organization_id, user_id, kind, code, severity, alert_id, subject_kind, subject_id, subject_label, codes, dedupe_key)
        VALUES (p_org, recipient.user_id, p_kind, row_code, row_severity, row_alert, row_subject_kind, row_subject_id,
            row_label, row_codes, row_dedupe)
        ON CONFLICT (user_id, dedupe_key) DO NOTHING;
        GET DIAGNOSTICS inserted = ROW_COUNT;
        IF inserted > 0 THEN
            created := created + 1;
            -- The cap of 500 rows: the oldest read one goes first; with all of them unread, the oldest unread one goes
            -- and the counter that the bell shows grows.
            LOOP
                SELECT count(*) INTO kept FROM tarantula.user_notifications n
                WHERE n.organization_id = p_org AND n.user_id = recipient.user_id;
                EXIT WHEN kept <= 500;
                DELETE FROM tarantula.user_notifications
                WHERE id = (SELECT n.id FROM tarantula.user_notifications n
                    WHERE n.organization_id = p_org AND n.user_id = recipient.user_id AND n.read_at IS NOT NULL
                    ORDER BY n.created_at, n.id LIMIT 1);
                IF NOT FOUND THEN
                    DELETE FROM tarantula.user_notifications
                    WHERE id = (SELECT n.id FROM tarantula.user_notifications n
                        WHERE n.organization_id = p_org AND n.user_id = recipient.user_id
                        ORDER BY n.created_at, n.id LIMIT 1);
                    UPDATE tarantula.user_notification_state SET overflow = overflow + 1, updated_at = clock_timestamp()
                    WHERE organization_id = p_org AND user_id = recipient.user_id;
                END IF;
            END LOOP;
        END IF;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN created;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- "Mark all read" (a person): every unread row of the person in the organization, or only the ones made up to
-- `p_before`. Without a limit it also clears the counter of what the cap dropped (the person saw the bell).
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.user_notification_read_all(p_org text, p_before timestamptz DEFAULT NULL) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    actor text := tarantula.current_user_id();
    marked integer;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_org THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF actor IS NULL THEN
        RAISE EXCEPTION 'only a person reads its own notifications' USING ERRCODE = '42501';
    END IF;
    -- A person with no active membership (a global administrator acting from outside) has no rows: nothing to mark.
    UPDATE tarantula.user_notifications SET read_at = clock_timestamp()
    WHERE organization_id = p_org AND user_id = actor AND read_at IS NULL AND (p_before IS NULL OR created_at <= p_before)
        AND EXISTS (SELECT 1 FROM tarantula.memberships m WHERE m.organization_id = p_org AND m.user_id = actor AND m.status = 'active');
    GET DIAGNOSTICS marked = ROW_COUNT;
    IF p_before IS NULL THEN
        UPDATE tarantula.user_notification_state SET overflow = 0, updated_at = clock_timestamp()
        WHERE organization_id = p_org AND user_id = actor AND overflow <> 0;
    END IF;
    RETURN marked;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Retention (provisional, Pergunta 15): 90 days, and the rows of who is no longer an active member; item by item (an
-- item that fails is counted and the others go on).
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.user_notification_purge() RETURNS TABLE (r_purged integer, r_failed integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    due record;
    purged integer := 0;
    failed integer := 0;
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'the retention is run by the system, not by a session' USING ERRCODE = '42501';
    END IF;
    -- The memberships are read across organizations: without the elevation the row security hides them and EVERY row
    -- would look like the row of a person who left.
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR due IN
        SELECT n.id FROM tarantula.user_notifications n
        WHERE n.created_at < clock_timestamp() - interval '90 days'
            OR NOT EXISTS (SELECT 1 FROM tarantula.memberships m
                WHERE m.organization_id = n.organization_id AND m.user_id = n.user_id AND m.status = 'active')
        ORDER BY n.created_at, n.id LIMIT 1000
    LOOP
        BEGIN
            DELETE FROM tarantula.user_notifications WHERE id = due.id;
            purged := purged + 1;
        EXCEPTION WHEN OTHERS THEN
            failed := failed + 1;
        END;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN QUERY SELECT purged, failed;
END
$$;

REVOKE ALL ON FUNCTION tarantula.user_notification_create(text, text, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.user_notification_read_all(text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.user_notification_purge() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.user_notification_create(text, text, text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.user_notification_read_all(text, timestamptz) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.user_notification_purge() TO tarantula_runtime;
