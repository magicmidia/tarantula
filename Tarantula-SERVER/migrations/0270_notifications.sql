-- 04-T9 (DEC-023/071/082/105/127/129 P-43/P-44, DEC-130 #10, CONTRATO-OND-04): external notifications, e-mail and a
-- generic webhook, consumed from the outbox events of the alerts (04-T8).
--
--   * `notification_destinations` is the INSTALLATION's list of hosts a webhook may reach (P-43). Only the global
--     administrator writes it (RLS, with the live session); an organization cannot see or change it. An empty
--     list means NOTHING leaves (closed by default). The worker reads it through `notification_destination_list`.
--   * `notification_channels` (e-mail recipients, or a webhook URL and the credential profile that holds the
--     secret), `notification_rules` and `notification_rule_channels` are the organization administrators'.
--     The channel holds NO secret: the webhook secret (the HMAC key of `generic`, the path with the token of
--     `slack_text`) is a credential profile of the new purpose `notification`, one layer in the API and one
--     here (trigger), and the routine that hands its ciphertext to the sender answers only for that purpose.
--   * `notification_deliveries` is the queue and its history: ONE row per (channel, alert, event, revision)
--     (`UNIQUE (channel_id, dedupe_key)`: a redelivered event or a retry never duplicates). The runtime role only
--     reads it; every change is a routine. A delivered, dead or suppressed row is final.
--   * The consumer of the events (`notification_enqueue`) and the worker (`notification_claim`/`_mark`) run as the
--     system: the first in the organization of the broker's subject, the second across organizations and
--     without a person. The silence is judged when the delivery is CLAIMED (`silenced_until` of the alert at that
--     instant), and an older revision never goes out after a newer one (ordering by the revision of the payload,
--     never by arrival).
--
-- Error codes of the routines: PTA20 context, PTA30 organization not active, PTA60 test rate limit, PTA61 the
-- delivery is not dead, PTA62 no such row in the organization; 42501 role or person missing.

-- ---------------------------------------------------------------------------------------------
-- Purpose `notification` of a credential profile (the guards of 0191 already refuse it as an asset
-- credential and as a Git credential; the routine that hands the Git ciphertext asks for `git_export`)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.credential_profiles DROP CONSTRAINT credential_profiles_purpose_known;
ALTER TABLE tarantula.credential_profiles
    ADD CONSTRAINT credential_profiles_purpose_known CHECK (purpose IN ('asset', 'git_export', 'notification'));

-- ---------------------------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.notification_destinations (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    kind text NOT NULL DEFAULT 'webhook' CHECK (kind = 'webhook'),
    -- A name, `*.suffix` or a canonical IPv4 literal (the application checks the rest of the grammar).
    host text NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253 AND host ~ '^(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'),
    port integer NOT NULL DEFAULT 443 CHECK (port BETWEEN 1 AND 65535),
    -- Frees loopback, link-local and private ranges for THIS entry. Never frees metadata or translation ranges.
    allow_private boolean NOT NULL DEFAULT false,
    note text NOT NULL DEFAULT '' CHECK (char_length(note) <= 200 AND note !~ '[[:cntrl:]]'),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by text REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (host, port)
);

CREATE TABLE tarantula.notification_channels (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    enabled boolean NOT NULL DEFAULT true,
    kind text NOT NULL CHECK (kind IN ('webhook', 'email')),
    -- Webhook: {url, format}; e-mail: {to[], subject_prefix}. Never a secret (the profile holds it).
    config jsonb NOT NULL CHECK (jsonb_typeof(config) = 'object' AND octet_length(config::text) <= 4096),
    credential_profile_id text,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by text REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, credential_profile_id) REFERENCES tarantula.credential_profiles (organization_id, id),
    CONSTRAINT notification_channels_shape CHECK (
        (kind = 'webhook' AND credential_profile_id IS NOT NULL AND jsonb_typeof(config -> 'url') = 'string')
        OR (kind = 'email' AND credential_profile_id IS NULL AND jsonb_typeof(config -> 'to') = 'array'
            AND jsonb_array_length(config -> 'to') BETWEEN 1 AND 20))
);
CREATE UNIQUE INDEX notification_channels_name_per_organization ON tarantula.notification_channels (organization_id, lower(name));
CREATE INDEX notification_channels_by_profile ON tarantula.notification_channels (organization_id, credential_profile_id)
    WHERE credential_profile_id IS NOT NULL;

CREATE FUNCTION tarantula.notification_types_valid(p_types text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT p_types IS NULL OR (cardinality(p_types) BETWEEN 1 AND 32
        AND NOT EXISTS (SELECT 1 FROM unnest(p_types) t WHERE t IS NULL OR NOT tarantula.alert_type_known(t)))
$$;

CREATE TABLE tarantula.notification_rules (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    -- NULL = every type.
    alert_types text[] CHECK (tarantula.notification_types_valid(alert_types)),
    min_severity text NOT NULL DEFAULT 'low' CHECK (min_severity IN ('critical', 'medium', 'low')),
    mode text NOT NULL DEFAULT 'immediate' CHECK (mode IN ('immediate', 'daily_digest')),
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by text REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id)
);
CREATE UNIQUE INDEX notification_rules_name_per_organization ON tarantula.notification_rules (organization_id, lower(name));

-- A channel that a rule uses cannot be deleted (RESTRICT: the API answers 409).
CREATE TABLE tarantula.notification_rule_channels (
    organization_id text NOT NULL,
    rule_id text NOT NULL,
    channel_id text NOT NULL,
    PRIMARY KEY (rule_id, channel_id),
    FOREIGN KEY (organization_id, rule_id) REFERENCES tarantula.notification_rules (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, channel_id) REFERENCES tarantula.notification_channels (organization_id, id)
);

CREATE TABLE tarantula.notification_deliveries (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    channel_id text NOT NULL,
    rule_id text,
    alert_id text,
    -- The revision of the alert's event: the order of two deliveries of one alert is this, never the arrival.
    alert_revision bigint NOT NULL DEFAULT 0 CHECK (alert_revision >= 0),
    event text NOT NULL CHECK (event IN ('opened', 'escalated', 'silence_expired', 'resolved', 'digest')),
    dedupe_key text NOT NULL CHECK (char_length(dedupe_key) BETWEEN 1 AND 200),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sending', 'retry', 'delivered', 'dead', 'suppressed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 8),
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_until timestamptz,
    -- A code, never text of the remote.
    last_error text CHECK (last_error IS NULL OR last_error ~ '^[a-z0-9_]{1,64}$'),
    -- What is sent, sanitized by construction (codes, type, severity, subject label, instants): never a line of
    -- configuration, evidence, command, free `detail` or secret.
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object' AND octet_length(payload::text) <= 16384),
    manual_of text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    delivered_at timestamptz,
    UNIQUE (channel_id, dedupe_key),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, channel_id) REFERENCES tarantula.notification_channels (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT notification_deliveries_delivered_shape CHECK ((state = 'delivered') = (delivered_at IS NOT NULL))
);
CREATE INDEX notification_deliveries_due ON tarantula.notification_deliveries (next_attempt_at) WHERE state IN ('pending', 'retry', 'sending');
CREATE INDEX notification_deliveries_by_organization ON tarantula.notification_deliveries (organization_id, created_at DESC, id DESC);
CREATE INDEX notification_deliveries_by_alert ON tarantula.notification_deliveries (organization_id, alert_id, channel_id) WHERE alert_id IS NOT NULL;

-- One row per test of a channel: only to hold the limit (6 a minute per organization).
CREATE TABLE tarantula.notification_test_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    channel_id text NOT NULL,
    at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX notification_test_log_recent ON tarantula.notification_test_log (organization_id, at DESC);

-- ---------------------------------------------------------------------------------------------
-- Guards (they hold for the owner too)
-- ---------------------------------------------------------------------------------------------

-- At most 20 channels per organization (provisional) and 5 channels per rule.
CREATE FUNCTION tarantula.notification_channels_limit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula/notification_channels/' || NEW.organization_id, 0));
    IF (SELECT count(*) FROM tarantula.notification_channels WHERE organization_id = NEW.organization_id) >= 20 THEN
        RAISE EXCEPTION 'an organization has at most 20 notification channels' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER notification_channels_limit BEFORE INSERT ON tarantula.notification_channels
    FOR EACH ROW EXECUTE FUNCTION tarantula.notification_channels_limit();

CREATE FUNCTION tarantula.notification_rule_channels_limit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF (SELECT count(*) FROM tarantula.notification_rule_channels WHERE rule_id = NEW.rule_id) >= 5 THEN
        RAISE EXCEPTION 'a rule has at most 5 channels' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER notification_rule_channels_limit BEFORE INSERT ON tarantula.notification_rule_channels
    FOR EACH ROW EXECUTE FUNCTION tarantula.notification_rule_channels_limit();

-- A webhook channel takes only a profile made for notifications, of the token type, not deleted. The profile is
-- read by the owner (the table of profiles is the administrators'; the channel is also written by fixtures).
CREATE FUNCTION tarantula.notification_channels_purpose_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    fits boolean;
BEGIN
    IF NEW.credential_profile_id IS NULL THEN
        RETURN NEW;
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (
        SELECT 1 FROM tarantula.credential_profiles profile
        WHERE profile.organization_id = NEW.organization_id AND profile.id = NEW.credential_profile_id
            AND profile.purpose = 'notification' AND profile.kind = 'https_token' AND profile.deleted_at IS NULL
    ) INTO fits;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF NOT fits THEN
        RAISE EXCEPTION 'a notification channel takes only a credential profile made for notifications' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER notification_channels_purpose_guard BEFORE INSERT OR UPDATE OF credential_profile_id ON tarantula.notification_channels
    FOR EACH ROW EXECUTE FUNCTION tarantula.notification_channels_purpose_guard();

-- A credential profile that a channel uses cannot be deleted (same code as an asset or a Git destination).
CREATE FUNCTION tarantula.credential_profiles_notification_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL AND EXISTS (
        SELECT 1 FROM tarantula.notification_channels c
        WHERE c.organization_id = OLD.organization_id AND c.credential_profile_id = OLD.id
    ) THEN
        RAISE EXCEPTION 'the credential profile is used by a notification channel' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER credential_profiles_notification_guard BEFORE UPDATE ON tarantula.credential_profiles
    FOR EACH ROW EXECUTE FUNCTION tarantula.credential_profiles_notification_guard();

-- A delivery only moves forward; delivered, dead and suppressed are final; what is sent never changes.
CREATE FUNCTION tarantula.notification_deliveries_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.channel_id <> OLD.channel_id
        OR NEW.dedupe_key <> OLD.dedupe_key OR NEW.payload <> OLD.payload OR NEW.event <> OLD.event
        OR NEW.alert_id IS DISTINCT FROM OLD.alert_id OR NEW.alert_revision <> OLD.alert_revision
        OR NEW.created_at <> OLD.created_at OR NEW.manual_of IS DISTINCT FROM OLD.manual_of THEN
        RAISE EXCEPTION 'what a notification delivery sends never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('delivered', 'dead', 'suppressed') THEN
        RAISE EXCEPTION 'a delivered, dead or suppressed notification is final' USING ERRCODE = '42501';
    END IF;
    IF NEW.attempts < OLD.attempts THEN
        RAISE EXCEPTION 'the attempts of a delivery only grow' USING ERRCODE = '42501';
    END IF;
    IF NOT (
        (OLD.state = 'pending' AND NEW.state IN ('pending', 'sending', 'suppressed', 'dead'))
        OR (OLD.state = 'sending' AND NEW.state IN ('sending', 'delivered', 'retry', 'dead', 'suppressed'))
        OR (OLD.state = 'retry' AND NEW.state IN ('retry', 'sending', 'suppressed', 'dead'))
    ) THEN
        RAISE EXCEPTION 'this notification state change is not allowed' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER notification_deliveries_guard BEFORE UPDATE ON tarantula.notification_deliveries
    FOR EACH ROW EXECUTE FUNCTION tarantula.notification_deliveries_guard();

REVOKE ALL ON FUNCTION tarantula.notification_channels_limit() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_rule_channels_limit() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_channels_purpose_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.credential_profiles_notification_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_deliveries_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_types_valid(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.notification_types_valid(text[]) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Row security (FORCE everywhere)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.notification_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_destinations FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_channels FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_rule_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_rule_channels FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_test_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.notification_test_log FORCE ROW LEVEL SECURITY;

-- The list of the installation: the global administrator, with the live session (the policy of 0026).
CREATE POLICY notification_destinations_global ON tarantula.notification_destinations
    USING (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator())
    WITH CHECK (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator());
-- Channels, rules and their links: the administrators of the organization (and the global administrator).
CREATE POLICY notification_channels_administrators ON tarantula.notification_channels
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY notification_rules_administrators ON tarantula.notification_rules
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY notification_rule_channels_administrators ON tarantula.notification_rule_channels
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY notification_deliveries_read ON tarantula.notification_deliveries FOR SELECT
    USING (tarantula.is_organization_administrator(organization_id));

CREATE POLICY notification_destinations_owner_role ON tarantula.notification_destinations
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_destinations'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_destinations'::regclass));
CREATE POLICY notification_channels_owner_role ON tarantula.notification_channels
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_channels'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_channels'::regclass));
CREATE POLICY notification_rules_owner_role ON tarantula.notification_rules
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_rules'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_rules'::regclass));
CREATE POLICY notification_rule_channels_owner_role ON tarantula.notification_rule_channels
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_rule_channels'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_rule_channels'::regclass));
CREATE POLICY notification_deliveries_owner_role ON tarantula.notification_deliveries
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_deliveries'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_deliveries'::regclass));
CREATE POLICY notification_test_log_owner_role ON tarantula.notification_test_log
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_test_log'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.notification_test_log'::regclass));

REVOKE ALL ON tarantula.notification_destinations, tarantula.notification_channels, tarantula.notification_rules,
    tarantula.notification_rule_channels, tarantula.notification_deliveries, tarantula.notification_test_log
    FROM PUBLIC, tarantula_runtime;
GRANT SELECT, DELETE ON tarantula.notification_destinations, tarantula.notification_channels, tarantula.notification_rules TO tarantula_runtime;
GRANT INSERT (host, port, allow_private, note, created_by) ON tarantula.notification_destinations TO tarantula_runtime;
GRANT UPDATE (host, port, allow_private, note, revision, updated_at) ON tarantula.notification_destinations TO tarantula_runtime;
GRANT INSERT (organization_id, name, enabled, kind, config, credential_profile_id, created_by) ON tarantula.notification_channels TO tarantula_runtime;
GRANT UPDATE (name, enabled, config, credential_profile_id, revision, updated_at) ON tarantula.notification_channels TO tarantula_runtime;
GRANT INSERT (organization_id, name, alert_types, min_severity, mode, enabled, created_by) ON tarantula.notification_rules TO tarantula_runtime;
GRANT UPDATE (name, alert_types, min_severity, mode, enabled, revision, updated_at) ON tarantula.notification_rules TO tarantula_runtime;
GRANT SELECT, INSERT, DELETE ON tarantula.notification_rule_channels TO tarantula_runtime;
-- Deliveries: read only. Every change is a routine.
GRANT SELECT ON tarantula.notification_deliveries TO tarantula_runtime;

-- Audit of the system (no human actor): a delivery that died.
CREATE POLICY audit_events_notifications_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND action = 'notification_delivery.dead' AND outcome = 'failed'
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

-- ---------------------------------------------------------------------------------------------
-- Gates
-- ---------------------------------------------------------------------------------------------

-- The gate of the routines of a person: the organization of the transaction, a person who administers it.
CREATE FUNCTION tarantula.notification_authorize(p_org text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_org THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL THEN
        RAISE EXCEPTION 'only a person administers the notifications' USING ERRCODE = '42501';
    END IF;
    IF NOT (tarantula.is_global_administrator() OR EXISTS (
        SELECT 1 FROM tarantula.memberships m JOIN tarantula.organizations o ON o.id = m.organization_id
        WHERE m.organization_id = p_org AND m.user_id = tarantula.current_user_id() AND m.status = 'active'
            AND m.role = 'organization_administrator' AND o.status = 'active')) THEN
        RAISE EXCEPTION 'this role may not administer the notifications' USING ERRCODE = '42501';
    END IF;
END
$$;

CREATE FUNCTION tarantula.notification_system_gate(p_org text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_org THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'notifications are produced by the system, not by a session' USING ERRCODE = '42501';
    END IF;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Reads for the sender
-- ---------------------------------------------------------------------------------------------

-- The installation's list, for the worker (no secret in it; the table itself is the global administrator's).
CREATE FUNCTION tarantula.notification_destination_list()
RETURNS TABLE (r_host text, r_port integer, r_allow_private boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    -- The routine runs as the owner: the owner policy of the table admits it, no session is needed.
    RETURN QUERY SELECT d.host, d.port, d.allow_private FROM tarantula.notification_destinations d ORDER BY d.id;
END
$$;

-- The ciphertext of the secret of a webhook channel, only for a profile of the purpose `notification` and only
-- inside the organization of the context.
CREATE FUNCTION tarantula.notification_channel_secret(p_org text, p_channel text)
RETURNS TABLE (r_profile_id text, r_expired boolean, r_secret_revision bigint, r_nonce bytea, r_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_org THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT p.id, (p.expires_at IS NOT NULL AND p.expires_at <= clock_timestamp()), p.secret_revision, s.nonce, s.ciphertext
    FROM tarantula.notification_channels c
    JOIN tarantula.credential_profiles p ON p.organization_id = c.organization_id AND p.id = c.credential_profile_id
    JOIN tarantula.credential_secrets s ON s.organization_id = p.organization_id AND s.credential_id = p.id
    WHERE c.id = p_channel AND c.organization_id = p_org AND p.deleted_at IS NULL
        AND p.purpose = 'notification' AND p.kind = 'https_token';
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The consumer: an event of an alert becomes deliveries (the organization is the broker's subject)
-- ---------------------------------------------------------------------------------------------

-- Only what is safe to send out of the `detail` of an alert: numbers, booleans and short codes
-- (lower-case letters, digits, underscore). Never free text.
CREATE FUNCTION tarantula.notification_codes(p_detail jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT COALESCE(jsonb_object_agg(e.key, e.value), '{}'::jsonb)
    FROM jsonb_each(CASE WHEN jsonb_typeof(p_detail) = 'object' THEN p_detail ELSE '{}'::jsonb END) e
    WHERE e.key ~ '^[a-z][a-z0-9_]{0,63}$'
        AND (jsonb_typeof(e.value) IN ('number', 'boolean')
            OR (jsonb_typeof(e.value) = 'string' AND (e.value #>> '{}') ~ '^[a-z][a-z0-9_]{0,63}$'))
$$;

-- The deliveries of one event of one alert. `p_event` is the suffix of `alert.*`; `p_revision` the revision
-- carried by the event. Returns how many deliveries were created (a redelivered event creates none).
CREATE FUNCTION tarantula.notification_enqueue(p_org text, p_alert text, p_event text, p_revision bigint)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    found_alert tarantula.alerts%ROWTYPE;
    organization_active boolean;
    label text;
    body jsonb;
    target record;
    created integer := 0;
    recent integer;
    state_to_use text;
    inserted integer;
BEGIN
    PERFORM tarantula.notification_system_gate(p_org);
    IF p_event NOT IN ('opened', 'escalated', 'silence_expired', 'resolved') OR p_revision IS NULL OR p_revision < 0
        OR p_alert IS NULL OR char_length(p_alert) > 64 THEN
        RAISE EXCEPTION 'malformed notification event' USING ERRCODE = '22023';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT o.status = 'active' INTO organization_active FROM tarantula.organizations o WHERE o.id = p_org;
    -- A suspended organization does not notify (DEC-067): the alert stays, nothing goes out.
    IF NOT COALESCE(organization_active, false) THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 0;
    END IF;
    SELECT * INTO found_alert FROM tarantula.alerts a WHERE a.organization_id = p_org AND a.id = p_alert;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 0;
    END IF;
    label := CASE WHEN found_alert.subject_kind = 'asset' THEN
        (SELECT left(regexp_replace(x.hostname, '[[:cntrl:]]', '', 'g'), 80)
         FROM tarantula.assets x WHERE x.organization_id = p_org AND x.id = found_alert.subject_id) END;
    body := jsonb_build_object(
        'event', 'alert.' || p_event,
        'alert', jsonb_build_object(
            'id', found_alert.id, 'type', found_alert.alert_type, 'severity', found_alert.severity,
            'state', found_alert.state, 'revision', p_revision,
            'subject', jsonb_build_object('kind', found_alert.subject_kind, 'id', found_alert.subject_id, 'label', label),
            'occurrences', found_alert.occurrences,
            'opened_at_unix_seconds', floor(extract(epoch FROM found_alert.first_seen_at))::bigint,
            'codes', tarantula.notification_codes(found_alert.detail)));
    FOR target IN
        SELECT r.id AS rule_id, c.id AS channel_id, c.kind AS channel_kind
        FROM tarantula.notification_rules r
        JOIN tarantula.notification_rule_channels rc ON rc.organization_id = r.organization_id AND rc.rule_id = r.id
        JOIN tarantula.notification_channels c ON c.organization_id = rc.organization_id AND c.id = rc.channel_id
        WHERE r.organization_id = p_org AND r.enabled AND c.enabled AND r.mode = 'immediate'
            AND (r.alert_types IS NULL OR found_alert.alert_type = ANY (r.alert_types))
            AND tarantula.alert_rank(found_alert.severity) >= tarantula.alert_rank(r.min_severity)
        ORDER BY c.id, r.id
    LOOP
        -- The end of an alert is told only to the channel that was told it began (and got it).
        IF p_event = 'resolved' AND NOT EXISTS (
            SELECT 1 FROM tarantula.notification_deliveries d
            WHERE d.organization_id = p_org AND d.channel_id = target.channel_id AND d.alert_id = p_alert
                AND d.event IN ('opened', 'escalated', 'silence_expired') AND d.state = 'delivered') THEN
            CONTINUE;
        END IF;
        -- Anti-spam (provisional): e-mail 60 an hour per organization, webhook 120 an hour per channel. The
        -- excess is KEPT as `suppressed` / `rate_limited` (a visible counter), never dropped silently.
        SELECT count(*) INTO recent FROM tarantula.notification_deliveries d
        WHERE d.organization_id = p_org AND d.created_at > clock_timestamp() - interval '1 hour'
            AND d.state <> 'suppressed'
            AND CASE WHEN target.channel_kind = 'email'
                THEN d.channel_id IN (SELECT id FROM tarantula.notification_channels WHERE organization_id = p_org AND kind = 'email')
                ELSE d.channel_id = target.channel_id END;
        state_to_use := CASE WHEN recent >= CASE WHEN target.channel_kind = 'email' THEN 60 ELSE 120 END
            THEN 'suppressed' ELSE 'pending' END;
        INSERT INTO tarantula.notification_deliveries
            (organization_id, channel_id, rule_id, alert_id, alert_revision, event, dedupe_key, state, last_error, payload)
        VALUES (p_org, target.channel_id, target.rule_id, p_alert, p_revision, p_event,
            p_alert || ':' || p_event || ':' || p_revision::text, state_to_use,
            CASE WHEN state_to_use = 'suppressed' THEN 'rate_limited' END, body)
        ON CONFLICT (channel_id, dedupe_key) DO NOTHING;
        GET DIAGNOSTICS inserted = ROW_COUNT;
        created := created + inserted;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN created;
END
$$;

-- The daily digest (08:00 UTC): for every active organization and every enabled digest rule, one delivery per
-- channel and day with the counts by severity and the alerts opened in the last 24 h. A day with no open alert and
-- no new one sends nothing.
CREATE FUNCTION tarantula.notification_digest_due(p_at timestamptz DEFAULT NULL) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    -- `p_at` is the clock the caller says it is (the tests' injected clock); never later than the real one, so a
    -- caller cannot spend a future day's digest.
    moment timestamptz := LEAST(COALESCE(p_at, clock_timestamp()), clock_timestamp());
    today date := (LEAST(COALESCE(p_at, clock_timestamp()), clock_timestamp()) AT TIME ZONE 'UTC')::date;
    target record;
    counts jsonb;
    opened_now integer;
    new_24h integer;
    created integer := 0;
    inserted integer;
BEGIN
    IF (moment AT TIME ZONE 'UTC')::time < time '08:00' THEN
        RETURN 0;
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR target IN
        SELECT r.organization_id, r.id AS rule_id, r.alert_types, r.min_severity, c.id AS channel_id
        FROM tarantula.notification_rules r
        JOIN tarantula.organizations o ON o.id = r.organization_id AND o.status = 'active'
        JOIN tarantula.notification_rule_channels rc ON rc.organization_id = r.organization_id AND rc.rule_id = r.id
        JOIN tarantula.notification_channels c ON c.organization_id = rc.organization_id AND c.id = rc.channel_id AND c.enabled
        WHERE r.enabled AND r.mode = 'daily_digest'
            AND NOT EXISTS (SELECT 1 FROM tarantula.notification_deliveries d
                WHERE d.channel_id = c.id AND d.dedupe_key = 'digest:' || r.id || ':' || today::text)
        ORDER BY r.organization_id, r.id, c.id
    LOOP
        BEGIN
            SELECT COALESCE(jsonb_object_agg(a.severity, a.n), '{}'::jsonb), COALESCE(sum(a.n), 0)::integer
            INTO counts, opened_now
            FROM (SELECT x.severity, count(*) AS n FROM tarantula.alerts x
                  WHERE x.organization_id = target.organization_id AND x.state <> 'resolved'
                      AND (target.alert_types IS NULL OR x.alert_type = ANY (target.alert_types))
                      AND tarantula.alert_rank(x.severity) >= tarantula.alert_rank(target.min_severity)
                  GROUP BY x.severity) a;
            SELECT count(*)::integer INTO new_24h FROM tarantula.alerts x
            WHERE x.organization_id = target.organization_id AND x.first_seen_at > moment - interval '24 hours'
                AND (target.alert_types IS NULL OR x.alert_type = ANY (target.alert_types))
                AND tarantula.alert_rank(x.severity) >= tarantula.alert_rank(target.min_severity);
            IF opened_now > 0 OR new_24h > 0 THEN
                INSERT INTO tarantula.notification_deliveries
                    (organization_id, channel_id, rule_id, event, dedupe_key, payload)
                VALUES (target.organization_id, target.channel_id, target.rule_id, 'digest',
                    'digest:' || target.rule_id || ':' || today::text,
                    jsonb_build_object('event', 'digest', 'digest', jsonb_build_object(
                        'date', today::text, 'open_by_severity', counts, 'open_total', opened_now, 'new_24h', new_24h)))
                ON CONFLICT (channel_id, dedupe_key) DO NOTHING;
                GET DIAGNOSTICS inserted = ROW_COUNT;
                created := created + inserted;
            END IF;
        EXCEPTION WHEN OTHERS THEN
            NULL; -- one rule that fails never stops the others
        END;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN created;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The worker: claim, send (outside the database), mark
-- ---------------------------------------------------------------------------------------------

-- A delivery that ran out of attempts (8) or time (24 h): final. The administrators are told in-app (04-T10 reads
-- `notification.dead_letter` from the outbox) and the system leaves one audit row; never another external send,
-- so the failure of a channel cannot start a loop.
CREATE FUNCTION tarantula.notification_die(p_id text, p_code text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    dead tarantula.notification_deliveries%ROWTYPE;
BEGIN
    UPDATE tarantula.notification_deliveries SET state = 'dead', last_error = p_code, lease_until = NULL
    WHERE id = p_id AND state IN ('sending', 'retry', 'pending') RETURNING * INTO dead;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, dead.organization_id, 'notification_delivery.dead', 'failed', gen_random_uuid()::text,
        jsonb_build_object('delivery_id', dead.id, 'channel_id', dead.channel_id, 'attempts', dead.attempts));
    INSERT INTO tarantula.outbox (organization_id, aggregate_type, aggregate_id, event_type, dedupe_key, payload)
    VALUES (dead.organization_id, 'notification_delivery', dead.id, 'notification.dead_letter', 'dead:' || dead.id,
        jsonb_build_object('delivery_id', dead.id, 'channel_id', dead.channel_id, 'alert_id', dead.alert_id))
    ON CONFLICT (organization_id, dedupe_key) DO NOTHING;
END
$$;

-- Claims up to `p_limit` due deliveries across the active organizations. What must not go out is closed here, as
-- `suppressed`, and not returned: an organization that is suspended, a channel turned off, an alert silenced at
-- THIS instant, an alert already resolved (for an event that says it is open), a delivery that a NEWER revision of
-- the same alert already replaced. A delivery with no attempts or no time left dies. Everything else becomes
-- `sending` with a lease (a worker that died is covered when the lease ends) and one more attempt. `p_org` narrows
-- the claim to one organization (the tests, which share a database with other suites; production passes NULL).
CREATE FUNCTION tarantula.notification_claim(p_limit integer, p_lease_seconds integer, p_org text DEFAULT NULL)
RETURNS TABLE (r_organization_id text, r_delivery_id text, r_channel_id text, r_kind text, r_config jsonb,
    r_payload jsonb, r_attempts integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    due record;
    why text;
    claimed integer := 0;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 10 AND 600 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'notifications are sent by the system, not by a session' USING ERRCODE = '42501';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    FOR due IN
        SELECT d.id, d.organization_id, d.channel_id, d.alert_id, d.alert_revision, d.event, d.attempts, d.payload, d.created_at,
            c.kind AS channel_kind, c.config AS channel_config, c.enabled AS channel_enabled, o.status AS organization_status
        FROM tarantula.notification_deliveries d
        JOIN tarantula.notification_channels c ON c.organization_id = d.organization_id AND c.id = d.channel_id
        JOIN tarantula.organizations o ON o.id = d.organization_id
        WHERE ((d.state IN ('pending', 'retry') AND d.next_attempt_at <= clock_timestamp())
                OR (d.state = 'sending' AND d.lease_until < clock_timestamp()))
            AND (p_org IS NULL OR d.organization_id = p_org)
        ORDER BY d.next_attempt_at, d.id
        LIMIT p_limit * 4
        FOR UPDATE OF d SKIP LOCKED
    LOOP
        EXIT WHEN claimed >= p_limit;
        why := NULL;
        IF due.organization_status <> 'active' THEN
            why := 'organization_suspended';
        ELSIF NOT due.channel_enabled THEN
            why := 'channel_disabled';
        ELSIF due.alert_id IS NOT NULL THEN
            IF EXISTS (SELECT 1 FROM tarantula.notification_deliveries n
                WHERE n.organization_id = due.organization_id AND n.channel_id = due.channel_id AND n.alert_id = due.alert_id
                    AND n.alert_revision > due.alert_revision AND n.state <> 'suppressed') THEN
                why := 'superseded';
            ELSIF due.event <> 'resolved' THEN
                SELECT CASE WHEN a.state = 'resolved' THEN 'alert_resolved'
                            WHEN a.silenced_until IS NOT NULL AND a.silenced_until > clock_timestamp() THEN 'silenced' END
                INTO why FROM tarantula.alerts a WHERE a.organization_id = due.organization_id AND a.id = due.alert_id;
            END IF;
        END IF;
        IF why IS NOT NULL THEN
            UPDATE tarantula.notification_deliveries SET state = 'suppressed', last_error = why, lease_until = NULL WHERE id = due.id;
            CONTINUE;
        END IF;
        IF due.attempts >= 8 OR due.created_at < clock_timestamp() - interval '24 hours' THEN
            PERFORM tarantula.notification_die(due.id, 'attempts_exhausted');
            CONTINUE;
        END IF;
        UPDATE tarantula.notification_deliveries
        SET state = 'sending', attempts = attempts + 1, lease_until = clock_timestamp() + make_interval(secs => p_lease_seconds)
        WHERE id = due.id;
        claimed := claimed + 1;
        r_organization_id := due.organization_id;
        r_delivery_id := due.id;
        r_channel_id := due.channel_id;
        r_kind := due.channel_kind;
        r_config := due.channel_config;
        r_payload := due.payload;
        r_attempts := due.attempts + 1;
        RETURN NEXT;
    END LOOP;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN;
END
$$;

-- The outcome of one attempt. Success: `delivered`. Failure: `retry` after 30 s, 2 min, 10 min, 30 min, then 1 h
-- (50 to 100 % of it, so deliveries that failed together do not retry together; a `Retry-After` is respected up to
-- 1 h), or `dead` when this was the 8th attempt or the delivery is 24 h old. A mark for a delivery that is not
-- `sending` any more (its lease ended and another worker has it) changes nothing. Returns the state.
CREATE FUNCTION tarantula.notification_mark(p_org text, p_id text, p_ok boolean, p_code text, p_retry_after integer)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    row_now tarantula.notification_deliveries%ROWTYPE;
    base integer;
    delay double precision;
    code text := CASE WHEN p_code ~ '^[a-z0-9_]{1,64}$' THEN p_code ELSE 'failed' END;
BEGIN
    PERFORM tarantula.notification_system_gate(p_org);
    SELECT * INTO row_now FROM tarantula.notification_deliveries d WHERE d.organization_id = p_org AND d.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such delivery' USING ERRCODE = 'PTA62';
    END IF;
    IF row_now.state <> 'sending' THEN
        RETURN row_now.state;
    END IF;
    IF p_ok THEN
        UPDATE tarantula.notification_deliveries SET state = 'delivered', delivered_at = clock_timestamp(), last_error = NULL, lease_until = NULL
        WHERE id = p_id;
        RETURN 'delivered';
    END IF;
    IF row_now.attempts >= 8 OR row_now.created_at < clock_timestamp() - interval '24 hours' THEN
        PERFORM tarantula.notification_die(p_id, code);
        RETURN 'dead';
    END IF;
    base := CASE row_now.attempts WHEN 1 THEN 30 WHEN 2 THEN 120 WHEN 3 THEN 600 WHEN 4 THEN 1800 ELSE 3600 END;
    delay := least(3600, greatest(base * (0.5 + 0.5 * random()), COALESCE(p_retry_after, 0)));
    UPDATE tarantula.notification_deliveries
    SET state = 'retry', last_error = code, lease_until = NULL, next_attempt_at = clock_timestamp() + make_interval(secs => delay)
    WHERE id = p_id;
    RETURN 'retry';
END
$$;

-- Manual resend of a DEAD delivery by an administrator: a NEW delivery (new id, `manual_of`), never a reopened
-- one. One resend at a time for the same dead delivery.
CREATE FUNCTION tarantula.notification_retry(p_org text, p_id text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    old tarantula.notification_deliveries%ROWTYPE;
    new_id text;
BEGIN
    PERFORM tarantula.notification_authorize(p_org);
    SELECT * INTO old FROM tarantula.notification_deliveries d WHERE d.organization_id = p_org AND d.id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such delivery' USING ERRCODE = 'PTA62';
    END IF;
    IF old.state <> 'dead' OR EXISTS (SELECT 1 FROM tarantula.notification_deliveries n
        WHERE n.organization_id = p_org AND n.manual_of = p_id AND n.state IN ('pending', 'sending', 'retry')) THEN
        RAISE EXCEPTION 'only a dead delivery that is not already being resent can be resent' USING ERRCODE = 'PTA61';
    END IF;
    INSERT INTO tarantula.notification_deliveries
        (organization_id, channel_id, rule_id, alert_id, alert_revision, event, dedupe_key, payload, manual_of)
    VALUES (p_org, old.channel_id, old.rule_id, old.alert_id, old.alert_revision, old.event,
        left(old.dedupe_key, 150) || ':manual:' || gen_random_uuid()::text, old.payload, old.id)
    RETURNING id INTO new_id;
    RETURN new_id;
END
$$;

-- The limit of the test of a channel: 6 a minute per organization.
CREATE FUNCTION tarantula.notification_test_begin(p_org text, p_channel text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM tarantula.notification_authorize(p_org);
    IF NOT EXISTS (SELECT 1 FROM tarantula.notification_channels c WHERE c.organization_id = p_org AND c.id = p_channel) THEN
        RAISE EXCEPTION 'no such channel' USING ERRCODE = 'PTA62';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula/notification_test/' || p_org, 0));
    DELETE FROM tarantula.notification_test_log WHERE organization_id = p_org AND at < clock_timestamp() - interval '1 day';
    IF (SELECT count(*) FROM tarantula.notification_test_log WHERE organization_id = p_org AND at > clock_timestamp() - interval '1 minute') >= 6 THEN
        RAISE EXCEPTION 'too many tests of notification channels' USING ERRCODE = 'PTA60';
    END IF;
    INSERT INTO tarantula.notification_test_log (organization_id, channel_id) VALUES (p_org, p_channel);
END
$$;

-- Retention (provisional, Pergunta 15): a final delivery 90 days after it was created, item by item (an item that
-- fails is counted and the others go on). A pending, retrying or sending delivery is never touched.
CREATE FUNCTION tarantula.notification_purge() RETURNS TABLE (r_purged integer, r_failed integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    due record;
    purged integer := 0;
    failed integer := 0;
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'the retention is run by the system, not by a session' USING ERRCODE = '42501';
    END IF;
    FOR due IN
        SELECT d.id FROM tarantula.notification_deliveries d
        WHERE d.state IN ('delivered', 'dead', 'suppressed') AND d.created_at < clock_timestamp() - interval '90 days'
        ORDER BY d.created_at, d.id LIMIT 1000
    LOOP
        BEGIN
            DELETE FROM tarantula.notification_deliveries WHERE id = due.id AND state IN ('delivered', 'dead', 'suppressed');
            purged := purged + 1;
        EXCEPTION WHEN OTHERS THEN
            failed := failed + 1;
        END;
    END LOOP;
    RETURN QUERY SELECT purged, failed;
END
$$;

REVOKE ALL ON FUNCTION tarantula.notification_authorize(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_system_gate(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_destination_list() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_channel_secret(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_codes(jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_enqueue(text, text, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_digest_due(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_die(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_claim(integer, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_mark(text, text, boolean, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_retry(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_test_begin(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_purge() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.notification_destination_list() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_channel_secret(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_enqueue(text, text, text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_digest_due(timestamptz) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_claim(integer, integer, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_mark(text, text, boolean, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_retry(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_test_begin(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_purge() TO tarantula_runtime;
