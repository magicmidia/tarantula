-- 04-T12, review of the Senior (the 0300 is integrated and immutable: this replaces routines and adds).
--
--   A1  `schedule_server_candidates` and `schedule_server_runs_open` read a fixed first page: what came after it
--       never ran. They are now keyset pages over (organization, id); the caller goes on until a page is not full.
--   M1  An index for the cursor of the candidates (`max(slot)` per schedule and revision).
--   M2  Retention of the history of the SERVER: final executions older than the retention (and their items) are
--       purged item by item by `schedule_server_history_purge`, called by the step of the daily purge. The
--       guards of 0300 let a DELETE through only inside it. The latest execution of each (schedule, revision) is
--       kept (it is the cursor of the next occurrence and the record of an expired authorization).
--   M3  The automatic schedule of a policy: the sync trigger no longer reactivates one that a person paused (it
--       renews its authorization only).
--   M4  A cancelled evaluation run counts as not concluded for the execution (not by this execution's own
--       cancellation) and the cancellation of one execution never cancels an evaluation run that an open
--       execution of another schedule is waiting for.
--   M6  The error of the sync trigger leaves a trace (a warning and an audit row `schedule.policy_sync_failed`).
--   B1  `agent_status_history_purge` is called only by the step (definer): no direct EXECUTE for the runtime.
--   B2  `schedule_server_organizations` lists only the organizations that have no purge of the day yet.

DROP FUNCTION tarantula.schedule_server_candidates(integer, text);

CREATE FUNCTION tarantula.schedule_server_candidates(
    p_limit integer, p_organization_id text DEFAULT NULL, p_after_organization text DEFAULT NULL, p_after_id text DEFAULT NULL)
RETURNS TABLE (
    r_organization_id text, r_schedule_id text, r_revision bigint, r_policy_id text, r_cadence text,
    r_cron text, r_zone text, r_interval integer, r_anchor bigint, r_starts bigint, r_ends bigint,
    r_authorized_until bigint, r_covered bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT schedule.organization_id, schedule.id, revision.revision, revision.policy_id, revision.cadence,
           revision.cron_expression, revision.time_zone, revision.interval_seconds,
           floor(extract(epoch FROM revision.anchor_at))::bigint,
           floor(extract(epoch FROM revision.starts_at))::bigint,
           floor(extract(epoch FROM revision.ends_at))::bigint,
           floor(extract(epoch FROM revision.authorized_until))::bigint,
           GREATEST(floor(extract(epoch FROM revision.created_at))::bigint,
                    COALESCE((SELECT max(run.slot) FROM tarantula.schedule_server_runs run
                              WHERE run.schedule_id = schedule.id AND run.revision = revision.revision), 0))
    FROM tarantula.schedules schedule
    JOIN tarantula.schedule_revisions revision ON revision.schedule_id = schedule.id
        AND revision.revision = (SELECT max(newest.revision) FROM tarantula.schedule_revisions newest WHERE newest.schedule_id = schedule.id)
    WHERE schedule.kind = 'policy_evaluation' AND revision.state = 'active'
        AND (p_organization_id IS NULL OR schedule.organization_id = p_organization_id)
        AND (p_after_organization IS NULL OR (schedule.organization_id, schedule.id) > (p_after_organization, p_after_id))
        AND tarantula.schedule_server_authorizer_ok(schedule.organization_id, revision.authorized_by)
        AND NOT EXISTS (SELECT 1 FROM tarantula.schedule_server_runs run
                        WHERE run.schedule_id = schedule.id AND run.revision = revision.revision
                            AND run.failure_code = 'authorization_expired')
    ORDER BY schedule.organization_id, schedule.id
    LIMIT LEAST(GREATEST(p_limit, 1), 5000);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

DROP FUNCTION tarantula.schedule_server_runs_open(integer, text);

CREATE FUNCTION tarantula.schedule_server_runs_open(
    p_limit integer, p_organization_id text DEFAULT NULL, p_after_organization text DEFAULT NULL, p_after_id text DEFAULT NULL)
RETURNS TABLE (r_organization_id text, r_run_id text, r_kind text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT run.organization_id, run.id, run.kind FROM tarantula.schedule_server_runs run
                 WHERE run.state IN ('pending', 'running')
                     AND (p_organization_id IS NULL OR run.organization_id = p_organization_id)
                     AND (p_after_organization IS NULL OR (run.organization_id, run.id) > (p_after_organization, p_after_id))
                 ORDER BY run.organization_id, run.id
                 LIMIT LEAST(GREATEST(p_limit, 1), 1000);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

DROP FUNCTION tarantula.schedule_server_organizations(text);

CREATE FUNCTION tarantula.schedule_server_organizations(p_organization_id text DEFAULT NULL, p_day bigint DEFAULT NULL) RETURNS TABLE (r_organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM tarantula.schedule_server_system_only();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT organization.id FROM tarantula.organizations organization
                 WHERE organization.status = 'active'
                     AND (p_organization_id IS NULL OR organization.id = p_organization_id)
                     AND (p_day IS NULL OR NOT EXISTS (SELECT 1 FROM tarantula.schedule_server_runs purge
                          WHERE purge.organization_id = organization.id AND purge.kind = 'retention_purge' AND purge.slot = p_day))
                 ORDER BY organization.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;


CREATE INDEX schedule_server_runs_by_cursor ON tarantula.schedule_server_runs (schedule_id, revision, slot DESC)
    WHERE schedule_id IS NOT NULL;


-- A final execution leaves only inside `schedule_server_history_purge` (it raises `tarantula.server_runs_purge`,
-- a setting of the transaction that is not a privilege: the barrier is that the runtime has no DELETE).
CREATE OR REPLACE FUNCTION tarantula.schedule_server_runs_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_setting('tarantula.server_runs_purge', true) IS DISTINCT FROM 'on'
            OR OLD.state NOT IN ('completed', 'failed', 'cancelled') THEN
            RAISE EXCEPTION 'the history of the executions of the SERVER leaves only by its retention' USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'the history of the executions of the SERVER is never removed' USING ERRCODE = '42501';
    END IF;
    IF OLD.state IN ('completed', 'failed', 'cancelled') THEN
        RAISE EXCEPTION 'a finished execution is final' USING ERRCODE = '42501';
    END IF;
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.kind <> OLD.kind
        OR NEW.schedule_id IS DISTINCT FROM OLD.schedule_id OR NEW.revision IS DISTINCT FROM OLD.revision
        OR NEW.slot <> OLD.slot OR NEW.absorbed <> OLD.absorbed OR NEW.created_at <> OLD.created_at
        OR NEW.source <> OLD.source OR NEW.requested_by IS DISTINCT FROM OLD.requested_by THEN
        RAISE EXCEPTION 'the identity of an execution is never rewritten' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'pending' AND OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'an execution does not go back to pending' USING ERRCODE = '42501';
    END IF;
    IF OLD.cancel_requested AND NOT NEW.cancel_requested THEN
        RAISE EXCEPTION 'a requested cancellation is never withdrawn' USING ERRCODE = '42501';
    END IF;
    IF NEW.planned < OLD.planned OR NEW.done < OLD.done OR NEW.failed < OLD.failed THEN
        RAISE EXCEPTION 'the counts of an execution only grow' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION tarantula.schedule_server_run_items_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('tarantula.server_runs_purge', true) IS NOT DISTINCT FROM 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'what an execution asked for is history' USING ERRCODE = '42501';
END
$$;

-- Final executions older than `p_days` (by `finished_at`, the durable central instant) and their items, one
-- execution per sub-transaction (a failure counts and the batch goes on). The latest execution of each
-- (schedule, revision) stays: it is the cursor of the next occurrence and the record of an expired
-- authorization. `r_more` is true only when a full batch removed something (an execution that cannot be removed is
-- not asked again in the same pass).
CREATE FUNCTION tarantula.schedule_server_history_purge(p_organization_id text, p_days integer, p_batch integer)
RETURNS TABLE (r_purged integer, r_failed integer, r_more boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    cutoff timestamptz;
    candidate record;
    seen integer := 0;
    removed integer;
BEGIN
    IF p_organization_id IS NULL OR p_days IS NULL OR p_days NOT BETWEEN 30 AND 3650
        OR p_batch IS NULL OR p_batch NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid purge request' USING ERRCODE = '22023';
    END IF;
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM tarantula.schedule_server_system_only();
    cutoff := clock_timestamp() - make_interval(days => p_days);
    r_purged := 0;
    r_failed := 0;
    PERFORM set_config('tarantula.server_runs_purge', 'on', true);
    FOR candidate IN
        SELECT run.id FROM tarantula.schedule_server_runs run
        WHERE run.organization_id = p_organization_id AND run.state IN ('completed', 'failed', 'cancelled')
            AND run.finished_at < cutoff
            AND (run.schedule_id IS NULL OR EXISTS (
                SELECT 1 FROM tarantula.schedule_server_runs newer
                WHERE newer.schedule_id = run.schedule_id AND newer.revision = run.revision AND newer.slot > run.slot))
        ORDER BY run.finished_at, run.id LIMIT p_batch
    LOOP
        seen := seen + 1;
        BEGIN
            DELETE FROM tarantula.schedule_server_run_items item WHERE item.run_id = candidate.id;
            DELETE FROM tarantula.schedule_server_runs run WHERE run.id = candidate.id;
            GET DIAGNOSTICS removed = ROW_COUNT;
            IF removed <> 1 THEN
                RAISE EXCEPTION 'the execution was not removed' USING ERRCODE = '42501';
            END IF;
            r_purged := r_purged + 1;
        EXCEPTION WHEN OTHERS THEN
            r_failed := r_failed + 1;
        END;
    END LOOP;
    PERFORM set_config('tarantula.server_runs_purge', 'off', true);
    r_more := seen = p_batch AND r_purged > 0;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION tarantula.schedule_server_history_purge(text, integer, integer) FROM PUBLIC;
-- Row security is forced: the routine (the owner) needs a policy to delete, and only it does it (the guards above
-- answer for everything else).
CREATE POLICY schedule_server_runs_owner_delete ON tarantula.schedule_server_runs FOR DELETE
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.schedule_server_runs'::regclass));
CREATE POLICY schedule_server_run_items_owner_delete ON tarantula.schedule_server_run_items FOR DELETE
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.schedule_server_run_items'::regclass));


-- The step: 0300 plus M4 (cancelled evaluation runs) and M2 (the history of the executions).
CREATE OR REPLACE FUNCTION tarantula.schedule_server_run_step(p_organization_id text, p_run_id text, p_batch integer, p_days integer)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    run tarantula.schedule_server_runs%ROWTYPE;
    revision_policy text;
    target record;
    created text;
    asked integer := 0;
    refused integer := 0;
    finished_count integer;
    open_count integer;
    failed_count integer;
    cancelled_count integer;
    purged record;
    history record;
    final_state text;
    instant timestamptz := clock_timestamp();
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    PERFORM tarantula.schedule_server_system_only();
    IF p_batch IS NULL OR p_batch NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid batch' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO run FROM tarantula.schedule_server_runs candidate
    WHERE candidate.organization_id = p_organization_id AND candidate.id = p_run_id FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN CASE WHEN EXISTS (SELECT 1 FROM tarantula.schedule_server_runs known
                                 WHERE known.organization_id = p_organization_id AND known.id = p_run_id)
                    THEN 'busy' ELSE 'missing' END;
    END IF;
    IF run.state IN ('completed', 'failed', 'cancelled') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN run.state;
    END IF;

    IF run.state = 'pending' THEN
        IF run.cancel_requested THEN
            UPDATE tarantula.schedule_server_runs SET state = 'cancelled', finished_at = instant WHERE id = run.id;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'schedule.server_run_cancelled', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', 0, 'done', 0, 'failed', 0));
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            RETURN 'cancelled';
        END IF;
        UPDATE tarantula.schedule_server_runs SET state = 'running', started_at = instant WHERE id = run.id;
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'schedule.server_run_started', 'completed', gen_random_uuid()::text,
                jsonb_strip_nulls(jsonb_build_object('run_id', run.id, 'kind', run.kind, 'schedule_id', run.schedule_id,
                                                     'revision', run.revision)));
        IF run.kind = 'policy_evaluation' THEN
            SELECT revision.policy_id INTO revision_policy FROM tarantula.schedule_revisions revision
            WHERE revision.schedule_id = run.schedule_id AND revision.revision = run.revision;
            -- Each policy in its own sub-transaction: one that cannot be asked for (retired meanwhile) is
            -- counted as failed and the others go on.
            FOR target IN
                SELECT state.policy_id FROM tarantula.policy_state state
                WHERE state.organization_id = p_organization_id AND state.status = 'active'
                    AND state.current_revision IS NOT NULL
                    AND (revision_policy IS NULL OR state.policy_id = revision_policy)
                ORDER BY state.policy_id LIMIT 1000
            LOOP
                asked := asked + 1;
                BEGIN
                    created := tarantula.evaluation_run_create(p_organization_id, target.policy_id, 'schedule');
                    INSERT INTO tarantula.schedule_server_run_items (run_id, organization_id, policy_id, evaluation_run_id)
                    VALUES (run.id, p_organization_id, target.policy_id, created);
                EXCEPTION WHEN OTHERS THEN
                    refused := refused + 1;
                    INSERT INTO tarantula.schedule_server_run_items (run_id, organization_id, policy_id, failure_code)
                    VALUES (run.id, p_organization_id, target.policy_id, 'evaluation_not_requested');
                END;
            END LOOP;
            -- A schedule of ONE policy that is retired or never published has nothing to ask for: failed, visibly.
            IF revision_policy IS NOT NULL AND asked = 0 THEN
                UPDATE tarantula.schedule_server_runs SET planned = 1, failed = 1, failure_code = 'policy_not_evaluable'
                WHERE id = run.id;
                asked := 1;
                refused := 1;
            ELSE
                UPDATE tarantula.schedule_server_runs SET planned = asked, failed = refused WHERE id = run.id;
            END IF;
        END IF;
        SELECT * INTO run FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
    END IF;

    -- Running.
    IF run.kind = 'policy_evaluation' THEN
        SELECT count(*) FILTER (WHERE evaluation.status = 'finished'),
               count(*) FILTER (WHERE evaluation.status IN ('pending', 'running')),
               count(*) FILTER (WHERE item.failure_code IS NOT NULL OR evaluation.status = 'failed'),
               count(*) FILTER (WHERE evaluation.status = 'cancelled')
        INTO finished_count, open_count, failed_count, cancelled_count
        FROM tarantula.schedule_server_run_items item
        LEFT JOIN tarantula.evaluation_runs evaluation ON evaluation.id = item.evaluation_run_id
        WHERE item.run_id = run.id;
        -- An evaluation run that was cancelled (a newer revision, a retired policy) did not conclude: it counts as
        -- failed, unless the cancellation is the one of this execution (then what was done stays done).
        failed_count := GREATEST(failed_count + CASE WHEN run.cancel_requested THEN 0 ELSE cancelled_count END,
                                 run.failed::integer);
        UPDATE tarantula.schedule_server_runs
        SET done = GREATEST(done, finished_count), failed = failed_count
        WHERE id = run.id;
        IF open_count = 0 THEN
            final_state := CASE WHEN run.cancel_requested THEN 'cancelled'
                                WHEN run.planned > 0 AND failed_count >= run.planned THEN 'failed'
                                ELSE 'completed' END;
            UPDATE tarantula.schedule_server_runs SET state = final_state, finished_at = instant WHERE id = run.id;
            SELECT * INTO run FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id,
                    CASE WHEN final_state = 'cancelled' THEN 'schedule.server_run_cancelled' ELSE 'schedule.server_run_finished' END,
                    CASE WHEN final_state = 'failed' THEN 'failed' ELSE 'completed' END, gen_random_uuid()::text,
                    jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                       'failed', run.failed));
        END IF;
    ELSE
        IF run.cancel_requested THEN
            UPDATE tarantula.schedule_server_runs SET state = 'cancelled', finished_at = instant WHERE id = run.id;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'schedule.server_run_cancelled', 'completed', gen_random_uuid()::text,
                    jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                       'failed', run.failed));
        ELSE
            SELECT * INTO purged FROM tarantula.agent_status_history_purge(
                p_organization_id, p_days, p_batch, run.resume_at, run.resume_event);
            SELECT * INTO history FROM tarantula.schedule_server_history_purge(p_organization_id, p_days, p_batch);
            UPDATE tarantula.schedule_server_runs
            SET done = done + purged.r_purged + history.r_purged, failed = failed + purged.r_failed + history.r_failed,
                planned = planned + purged.r_purged + purged.r_failed + history.r_purged + history.r_failed,
                resume_at = purged.r_last_at, resume_event = purged.r_last_event
            WHERE id = run.id;
            IF NOT (purged.r_more OR history.r_more) THEN
                UPDATE tarantula.schedule_server_runs SET state = 'completed', finished_at = instant WHERE id = run.id;
                SELECT * INTO run FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
                INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
                VALUES (NULL, p_organization_id, 'schedule.server_run_finished', 'completed', gen_random_uuid()::text,
                        jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                           'failed', run.failed));
            END IF;
        END IF;
    END IF;
    SELECT candidate.state INTO final_state FROM tarantula.schedule_server_runs candidate WHERE candidate.id = run.id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN final_state;
END
$$;


-- The cancellation: 0300 plus M4 (an evaluation run that another OPEN execution waits for is not this one's to stop).
CREATE OR REPLACE FUNCTION tarantula.schedule_server_run_cancel(p_organization_id text, p_schedule_id text, p_run_id text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    run tarantula.schedule_server_runs%ROWTYPE;
    instant timestamptz := clock_timestamp();
BEGIN
    IF p_organization_id IS DISTINCT FROM tarantula.current_organization_id() THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL OR NOT tarantula.is_organization_administrator(p_organization_id) THEN
        RAISE EXCEPTION 'cancelling an execution is the act of an administrator' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO run FROM tarantula.schedule_server_runs candidate
    WHERE candidate.organization_id = p_organization_id AND candidate.schedule_id = p_schedule_id
        AND candidate.id = p_run_id FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'not_found';
    END IF;
    IF run.state IN ('completed', 'failed', 'cancelled') THEN
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'finished';
    END IF;
    IF run.state = 'pending' THEN
        UPDATE tarantula.schedule_server_runs SET state = 'cancelled', cancel_requested = true, finished_at = instant
        WHERE id = run.id;
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'schedule.server_run_cancelled', 'completed', gen_random_uuid()::text,
                jsonb_build_object('run_id', run.id, 'kind', run.kind, 'planned', run.planned, 'done', run.done,
                                   'failed', run.failed));
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        RETURN 'cancelled';
    END IF;
    UPDATE tarantula.schedule_server_runs SET cancel_requested = true WHERE id = run.id;
    UPDATE tarantula.evaluation_runs evaluation
    SET status = 'cancelled', finished_at = instant, claimed_until = NULL, cancel_requested = true
    WHERE evaluation.status = 'pending' AND evaluation.trigger = 'schedule'
        AND evaluation.id IN (SELECT item.evaluation_run_id FROM tarantula.schedule_server_run_items item WHERE item.run_id = run.id)
        AND NOT EXISTS (SELECT 1 FROM tarantula.schedule_server_run_items other
                        JOIN tarantula.schedule_server_runs other_run ON other_run.id = other.run_id
                        WHERE other.evaluation_run_id = evaluation.id AND other.run_id <> run.id
                            AND other_run.state IN ('pending', 'running'));
    UPDATE tarantula.evaluation_runs evaluation SET cancel_requested = true
    WHERE evaluation.status = 'running' AND evaluation.trigger = 'schedule'
        AND evaluation.id IN (SELECT item.evaluation_run_id FROM tarantula.schedule_server_run_items item WHERE item.run_id = run.id)
        AND NOT EXISTS (SELECT 1 FROM tarantula.schedule_server_run_items other
                        JOIN tarantula.schedule_server_runs other_run ON other_run.id = other.run_id
                        WHERE other.evaluation_run_id = evaluation.id AND other.run_id <> run.id
                            AND other_run.state IN ('pending', 'running'));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN 'requested';
END
$$;


-- The sync of the automatic schedule: 0300 plus M3 (a schedule a person paused stays paused; only its
-- authorization is renewed) and M6 (the swallowed error leaves a trace).
CREATE OR REPLACE FUNCTION tarantula.schedule_policy_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    acting text := tarantula.current_user_id();
    auto_schedule text;
    have_previous boolean := false;
    previous tarantula.schedule_revisions%ROWTYPE;
    frequency integer;
    policy_name text;
    maximum bigint;
    instant timestamptz := clock_timestamp();
    anchor timestamptz;
    failure text;
BEGIN
    IF acting IS NULL THEN
        RETURN NEW;
    END IF;
    BEGIN
        SELECT schedule.id INTO auto_schedule FROM tarantula.schedules schedule
        WHERE schedule.organization_id = NEW.organization_id AND schedule.auto_policy_id = NEW.policy_id;
        IF auto_schedule IS NOT NULL THEN
            SELECT * INTO previous FROM tarantula.schedule_revisions revision
            WHERE revision.schedule_id = auto_schedule ORDER BY revision.revision DESC LIMIT 1;
            have_previous := FOUND;
        END IF;
        IF NEW.status = 'retired' AND OLD.status <> 'retired' THEN
            IF have_previous AND previous.state <> 'removed' THEN
                INSERT INTO tarantula.schedule_revisions (organization_id, schedule_id, revision, name, state, cadence,
                    interval_seconds, anchor_at, starts_at, ends_at, authorized_by, authorized_at, authorized_until,
                    changed_by, policy_id)
                VALUES (previous.organization_id, previous.schedule_id, previous.revision + 1, previous.name, 'removed',
                        previous.cadence, previous.interval_seconds, previous.anchor_at, previous.starts_at, previous.ends_at,
                        previous.authorized_by, previous.authorized_at, previous.authorized_until, acting, previous.policy_id);
            END IF;
        ELSIF NEW.status = 'active' AND NEW.current_revision IS NOT NULL
            AND NEW.current_revision IS DISTINCT FROM OLD.current_revision
            AND NOT (have_previous AND previous.state = 'removed') THEN
            SELECT (convert_from(revision.canonical, 'UTF8')::jsonb ->> 'frequency_seconds')::integer INTO frequency
            FROM tarantula.policy_revisions revision
            WHERE revision.policy_id = NEW.policy_id AND revision.revision = NEW.current_revision;
            SELECT policy.name INTO policy_name FROM tarantula.policies policy WHERE policy.id = NEW.policy_id;
            IF frequency IS NOT NULL AND frequency >= 60 THEN
                SELECT COALESCE((SELECT policy.max_authorization_seconds FROM tarantula.schedule_policy policy
                                 WHERE policy.organization_id = NEW.organization_id),
                                tarantula.schedule_default_max_authorization_seconds()) INTO maximum;
                IF auto_schedule IS NULL THEN
                    INSERT INTO tarantula.schedules (organization_id, kind, created_by, auto_policy_id)
                    VALUES (NEW.organization_id, 'policy_evaluation', acting, NEW.policy_id)
                    RETURNING id INTO auto_schedule;
                END IF;
                -- The phase of an interval is kept while the interval is (the guard asks).
                anchor := CASE WHEN have_previous AND previous.cadence = 'interval' AND previous.interval_seconds = frequency
                               THEN previous.anchor_at ELSE date_trunc('second', instant) END;
                INSERT INTO tarantula.schedule_revisions (organization_id, schedule_id, revision, name, state, cadence,
                    interval_seconds, anchor_at, starts_at, authorized_by, authorized_at, authorized_until, changed_by, policy_id)
                VALUES (NEW.organization_id, auto_schedule, CASE WHEN have_previous THEN previous.revision + 1 ELSE 1 END,
                        left('Avaliação periódica: ' || policy_name, 120), CASE WHEN have_previous AND previous.state = 'paused' THEN 'paused' ELSE 'active' END, 'interval', frequency, anchor,
                        CASE WHEN have_previous THEN previous.starts_at ELSE date_trunc('second', instant) END,
                        acting, instant, instant + make_interval(secs => (maximum - 60)::double precision), acting, NEW.policy_id);
            END IF;
        END IF;
    EXCEPTION WHEN OTHERS THEN
        -- The publication never fails because of this, but a renewal that did not happen must be seen.
        failure := SQLSTATE;
        RAISE WARNING 'schedule_policy_sync failed: sqlstate % policy %', failure, NEW.policy_id;
        BEGIN
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (acting, NEW.organization_id, 'schedule.policy_sync_failed', 'failed', gen_random_uuid()::text,
                    jsonb_build_object('policy_id', NEW.policy_id, 'reason', failure));
        EXCEPTION WHEN OTHERS THEN
            NULL;
        END;
    END;
    RETURN NEW;
END
$$;


CREATE POLICY audit_events_schedule_policy_sync_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        action = 'schedule.policy_sync_failed' AND outcome = 'failed'
        AND actor_user_id = tarantula.current_user_id()
        AND (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator())
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass));


REVOKE ALL ON FUNCTION tarantula.schedule_server_candidates(integer, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_runs_open(integer, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.schedule_server_organizations(text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_candidates(integer, text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_runs_open(integer, text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.schedule_server_organizations(text, bigint) TO tarantula_runtime;
-- B1: only the step (a definer) calls the purge of the events; nobody else needs it.
REVOKE EXECUTE ON FUNCTION tarantula.agent_status_history_purge(text, integer, integer, timestamptz, bytea) FROM tarantula_runtime;
