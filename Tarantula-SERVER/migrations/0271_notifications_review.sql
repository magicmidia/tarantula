-- 04-T9, review of the Analyst (0270 is integrated and immutable; every change is here).
--
--   R1  Throughput and the noisy neighbour: `notification_claim` hands out at most TWO deliveries of one
--       organization per call, and chooses its candidates per organization (a window over the due rows), so an
--       organization with a thousand due deliveries cannot fill the batch. Its second argument is now a LIST of
--       organizations (the tests' hook; production passes NULL).
--   R2  `notification_mark` takes the attempt the worker was given and changes nothing when the row is on another
--       attempt (a late report of a worker whose lease ended must not close the attempt of the worker that has it).
--   R4  `notification_channel_secret`, `notification_destination_list` and `notification_digest_due` refuse a
--       session with a user (42501), like the other routines of the system.
--   R5  The daily digest is evaluated only in the hour that starts at 08:00 UTC (grace of one hour, provisional), and
--       the evaluation of the day is RECORDED even when nothing is sent (a `suppressed` row, `nothing_to_report`), so
--       "one a day at 08:00" holds: an alert that opens at 15:00 does not produce a digest at 15:00, and a worker
--       that was down for the whole hour does not catch up.
--   R6  The end of an alert (`resolved`) is also created when the beginning is still in flight (`pending`, `retry`,
--       `sending`), not only when it was already delivered, and it is JUDGED when it is claimed: it waits while the
--       beginning is being sent, goes out only if the beginning was delivered, and is closed as
--       `start_not_delivered` otherwise (the order by revision already makes a pending beginning `superseded`).

-- ---------------------------------------------------------------------------------------------
-- R4: the reads of the sender refuse a session
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.notification_destination_list()
RETURNS TABLE (r_host text, r_port integer, r_allow_private boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'the list of destinations is read by the sender, not by a session' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT d.host, d.port, d.allow_private FROM tarantula.notification_destinations d ORDER BY d.id;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.notification_channel_secret(p_org text, p_channel text)
RETURNS TABLE (r_profile_id text, r_expired boolean, r_secret_revision bigint, r_nonce bytea, r_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_org THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'the secret of a channel is read by the sender, not by a session' USING ERRCODE = '42501';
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
-- R6 (enqueue): the end of an alert is created when the beginning was delivered OR is still in flight
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.notification_enqueue(p_org text, p_alert text, p_event text, p_revision bigint)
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
        -- The end of an alert is told only to a channel whose beginning was delivered or is still being delivered
        -- (a beginning that was suppressed or died is not "told"). Whether it goes out is decided when it is claimed.
        IF p_event = 'resolved' AND NOT EXISTS (
            SELECT 1 FROM tarantula.notification_deliveries d
            WHERE d.organization_id = p_org AND d.channel_id = target.channel_id AND d.alert_id = p_alert
                AND d.event IN ('opened', 'escalated', 'silence_expired')
                AND d.state IN ('delivered', 'sending', 'retry', 'pending')) THEN
            CONTINUE;
        END IF;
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

-- ---------------------------------------------------------------------------------------------
-- R5: the daily digest, one evaluation a day in the hour that starts at 08:00 UTC
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.notification_digest_due(p_at timestamptz DEFAULT NULL) RETURNS integer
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
    IF tarantula.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'the digest is written by the system, not by a session' USING ERRCODE = '42501';
    END IF;
    -- One evaluation a day: only from 08:00 to 08:59 UTC. Outside it nothing is evaluated, so a day that was missed
    -- (the SERVER was down) is not made up for hours later and an alert that opens at 15:00 waits for tomorrow.
    IF (moment AT TIME ZONE 'UTC')::time < time '08:00' OR (moment AT TIME ZONE 'UTC')::time >= time '09:00' THEN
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
            -- A day with nothing to tell is still RECORDED (a final `suppressed` row), which is what stops a later
            -- pass of the same day from sending it.
            INSERT INTO tarantula.notification_deliveries
                (organization_id, channel_id, rule_id, event, dedupe_key, state, last_error, payload)
            VALUES (target.organization_id, target.channel_id, target.rule_id, 'digest',
                'digest:' || target.rule_id || ':' || today::text,
                CASE WHEN opened_now > 0 OR new_24h > 0 THEN 'pending' ELSE 'suppressed' END,
                CASE WHEN opened_now > 0 OR new_24h > 0 THEN NULL ELSE 'nothing_to_report' END,
                jsonb_build_object('event', 'digest', 'digest', jsonb_build_object(
                    'date', today::text, 'open_by_severity', counts, 'open_total', opened_now, 'new_24h', new_24h)))
            ON CONFLICT (channel_id, dedupe_key) DO NOTHING;
            GET DIAGNOSTICS inserted = ROW_COUNT;
            IF opened_now > 0 OR new_24h > 0 THEN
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
-- R1 + R6 (claim): at most two deliveries of an organization per call; the end of an alert is judged here
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.notification_claim(integer, integer, text);

-- Claims up to `p_limit` due deliveries across the active organizations, at most TWO per organization, so one
-- organization with a long queue (a destination that times out) never takes the whole batch. The candidates are
-- chosen per organization (the first four due rows of each: the two it may claim and two that may be closed below),
-- then locked. What must not go out is closed as `suppressed` and not returned (see 0270; the end of an alert is
-- also judged here: it waits while its beginning is being sent, goes out only when the beginning was delivered and is
-- closed as `start_not_delivered` otherwise). `p_orgs` narrows the claim to some organizations (the tests, which
-- share a database with other suites; production passes NULL).
CREATE FUNCTION tarantula.notification_claim(p_limit integer, p_lease_seconds integer, p_orgs text[] DEFAULT NULL)
RETURNS TABLE (r_organization_id text, r_delivery_id text, r_channel_id text, r_kind text, r_config jsonb,
    r_payload jsonb, r_attempts integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    due record;
    why text;
    waiting boolean;
    claimed integer := 0;
    per_organization jsonb := '{}'::jsonb;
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
        WHERE d.id IN (
                SELECT ranked.id FROM (
                    SELECT x.id, x.next_attempt_at,
                        row_number() OVER (PARTITION BY x.organization_id ORDER BY x.next_attempt_at, x.id) AS rank_in_org
                    FROM tarantula.notification_deliveries x
                    WHERE ((x.state IN ('pending', 'retry') AND x.next_attempt_at <= clock_timestamp())
                            OR (x.state = 'sending' AND x.lease_until < clock_timestamp()))
                        AND (p_orgs IS NULL OR x.organization_id = ANY (p_orgs))
                ) ranked
                WHERE ranked.rank_in_org <= 4
                ORDER BY ranked.next_attempt_at, ranked.id
                LIMIT p_limit * 4)
            AND ((d.state IN ('pending', 'retry') AND d.next_attempt_at <= clock_timestamp())
                OR (d.state = 'sending' AND d.lease_until < clock_timestamp()))
        ORDER BY d.next_attempt_at, d.id
        FOR UPDATE OF d SKIP LOCKED
    LOOP
        EXIT WHEN claimed >= p_limit;
        why := NULL;
        waiting := false;
        IF due.organization_status <> 'active' THEN
            why := 'organization_suspended';
        ELSIF NOT due.channel_enabled THEN
            why := 'channel_disabled';
        ELSIF due.alert_id IS NOT NULL THEN
            IF EXISTS (SELECT 1 FROM tarantula.notification_deliveries n
                WHERE n.organization_id = due.organization_id AND n.channel_id = due.channel_id AND n.alert_id = due.alert_id
                    AND n.alert_revision > due.alert_revision AND n.state <> 'suppressed') THEN
                why := 'superseded';
            ELSIF due.event = 'resolved' THEN
                IF EXISTS (SELECT 1 FROM tarantula.notification_deliveries s
                    WHERE s.organization_id = due.organization_id AND s.channel_id = due.channel_id AND s.alert_id = due.alert_id
                        AND s.event IN ('opened', 'escalated', 'silence_expired') AND s.state = 'sending'
                        AND s.lease_until >= clock_timestamp()) THEN
                    waiting := true;
                ELSIF NOT EXISTS (SELECT 1 FROM tarantula.notification_deliveries s
                    WHERE s.organization_id = due.organization_id AND s.channel_id = due.channel_id AND s.alert_id = due.alert_id
                        AND s.event IN ('opened', 'escalated', 'silence_expired') AND s.state = 'delivered') THEN
                    why := 'start_not_delivered';
                END IF;
            ELSE
                SELECT CASE WHEN a.state = 'resolved' THEN 'alert_resolved'
                            WHEN a.silenced_until IS NOT NULL AND a.silenced_until > clock_timestamp() THEN 'silenced' END
                INTO why FROM tarantula.alerts a WHERE a.organization_id = due.organization_id AND a.id = due.alert_id;
            END IF;
        END IF;
        IF waiting THEN
            CONTINUE;
        END IF;
        IF why IS NOT NULL THEN
            UPDATE tarantula.notification_deliveries SET state = 'suppressed', last_error = why, lease_until = NULL WHERE id = due.id;
            CONTINUE;
        END IF;
        IF due.attempts >= 8 OR due.created_at < clock_timestamp() - interval '24 hours' THEN
            PERFORM tarantula.notification_die(due.id, 'attempts_exhausted');
            CONTINUE;
        END IF;
        -- The share of one organization in this call: two.
        IF COALESCE((per_organization ->> due.organization_id)::integer, 0) >= 2 THEN
            CONTINUE;
        END IF;
        per_organization := jsonb_set(per_organization, ARRAY[due.organization_id],
            to_jsonb(COALESCE((per_organization ->> due.organization_id)::integer, 0) + 1));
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

-- ---------------------------------------------------------------------------------------------
-- R2: the report of an attempt names the attempt
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.notification_mark(text, text, boolean, text, integer);

-- The outcome of ONE attempt (the one `notification_claim` returned in `r_attempts`). A report for a delivery that
-- is not `sending`, or is on another attempt (its lease ended and another worker has it now), changes nothing and
-- returns the state it is in. Success: `delivered`. Failure: `retry` after 30 s, 2 min, 10 min, 30 min, then 1 h (50
-- to 100 % of it; a `Retry-After` is respected up to 1 h), or `dead` when this was the 8th attempt or the delivery is
-- 24 h old.
CREATE FUNCTION tarantula.notification_mark(p_org text, p_id text, p_attempt integer, p_ok boolean, p_code text, p_retry_after integer)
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
    IF row_now.state <> 'sending' OR row_now.attempts IS DISTINCT FROM p_attempt THEN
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

REVOKE ALL ON FUNCTION tarantula.notification_claim(integer, integer, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.notification_mark(text, text, integer, boolean, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.notification_claim(integer, integer, text[]) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.notification_mark(text, text, integer, boolean, text, integer) TO tarantula_runtime;
