-- 07-T5 (DEC-013/023/044/133; roadmap 3.7): the RESTORE FENCE. A database restored from a backup package is a copy
-- of an earlier moment: AGENTs may have acted since, and every credential revoked after that moment is valid again.
-- Until a global administrator reconciles it, such a database must not dispatch work to AGENTs nor send anything out.
--
--   * One row (`restore_hold`) says `live` or `held`. A fresh installation and an upgrade get `live` (this migration).
--     The package of `tarantula-server backup create` carries the table but NOT its data (`pg_dump
--     --exclude-table-data`), so every restored database has an EMPTY table, and the empty table reads as `held`:
--     the fence is closed by construction (nothing has to run after `pg_restore` for it to hold), and a table that
--     somebody emptied is also `held`. Only `hold_restored_database` (the restore tool) writes `held`; only
--     `release_restore_hold` (the console, a global administrator who proved password and TOTP) writes `live`.
--   * `serve` reads `restore_hold_state()` before it opens anything: `held` keeps the AGENT channel, the broker, the
--     notifications, the schedules, the changes worker and the job supervisor OFF (see `main.rs`). The API stays up so
--     that an administrator can look and cancel what blocks the release.
--   * The release is one transaction: it consumes the administrator's TOTP step (anti-replay, as
--     `issue_recovery_material`), refuses while a job of kind `change.apply` could still be handed out or is running
--     (a repeated WRITE to equipment is the one repetition that cannot be undone; DEC-128: it is handed out once), then
--     records the reconciliation summary and one audit event. It does not touch the jobs: a job the backup knows as
--     `running` becomes `uncertain` at the first supervisor pass (its lease is over) and is never handed out again by
--     itself (DEC-128 #5); that is the existing rule, not a new one.
--   * `hold_restored_database` also revokes EVERY session (a session revoked after the backup would otherwise be alive
--     again). The other credentials revoked after the backup (service tokens, AGENT certificates, enrollment grants)
--     are listed as a checklist in docs/arquitetura/ond07/07-T5-backup-restauracao.md; they are not touched here.
--
-- Codes (SQLSTATE): 22023 invalid argument; 42501 the actor is not an active global administrator, or the TOTP step was
-- already used; 55000 the fence is not in the state the call needs; 55006 a job that may write is still in flight.

CREATE TABLE tarantula.restore_hold (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    state text NOT NULL CHECK (state IN ('live', 'held')),
    -- The package this database was restored from (the random id of its manifest).
    backup_id text CHECK (backup_id IS NULL OR backup_id ~ '^[0-9a-f]{32}$'),
    held_at timestamptz,
    released_at timestamptz,
    released_by text REFERENCES tarantula.users(id),
    release_note text CHECK (release_note IS NULL OR (char_length(release_note) BETWEEN 1 AND 500 AND release_note !~ '[[:cntrl:]]')),
    summary jsonb CHECK (summary IS NULL OR jsonb_typeof(summary) = 'object'),
    CONSTRAINT restore_hold_shape CHECK (
        (state = 'held' AND backup_id IS NOT NULL AND held_at IS NOT NULL AND released_at IS NULL AND released_by IS NULL
            AND release_note IS NULL AND summary IS NULL)
        OR (state = 'live' AND (released_at IS NULL) = (released_by IS NULL)
            AND (released_at IS NULL) = (release_note IS NULL))
    )
);
INSERT INTO tarantula.restore_hold (singleton, state) VALUES (true, 'live');

ALTER TABLE tarantula.restore_hold ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.restore_hold FORCE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.restore_hold FROM PUBLIC, tarantula_runtime;
-- Only the routines below (they run as the table owner) reach the table; no policy lets anyone else in, and there is
-- none for DELETE.
CREATE POLICY restore_hold_owner_select ON tarantula.restore_hold FOR SELECT
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.restore_hold'::regclass));
CREATE POLICY restore_hold_owner_insert ON tarantula.restore_hold FOR INSERT
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.restore_hold'::regclass));
CREATE POLICY restore_hold_owner_update ON tarantula.restore_hold FOR UPDATE
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.restore_hold'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.restore_hold'::regclass));

-- The fence closes in one direction only: held -> live, with the release recorded, and nothing else about the row
-- changes. A `live` row is final (a database is held again only by being restored again), whoever asks.
CREATE FUNCTION tarantula.restore_hold_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF OLD.state <> 'held' OR NEW.state <> 'live' THEN
        RAISE EXCEPTION 'the restore fence only goes from held to live' USING ERRCODE = '42501';
    END IF;
    IF NEW.backup_id IS DISTINCT FROM OLD.backup_id OR NEW.held_at IS DISTINCT FROM OLD.held_at
        OR NEW.released_at IS NULL OR NEW.released_by IS NULL OR NEW.release_note IS NULL THEN
        RAISE EXCEPTION 'the release of the restore fence is recorded with its actor and note' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_hold_guard() FROM PUBLIC;
CREATE TRIGGER restore_hold_guard BEFORE UPDATE ON tarantula.restore_hold
    FOR EACH ROW EXECUTE FUNCTION tarantula.restore_hold_guard();
CREATE FUNCTION tarantula.restore_hold_no_delete() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'the restore fence row is not deleted' USING ERRCODE = '42501';
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_hold_no_delete() FROM PUBLIC;
CREATE TRIGGER restore_hold_no_delete BEFORE DELETE ON tarantula.restore_hold
    FOR EACH ROW EXECUTE FUNCTION tarantula.restore_hold_no_delete();

-- The audit events of the fence. The restore tool has no actor (NULL); the release names the administrator; a refused
-- console attempt is recorded with the login that was typed (never a password, never a code).
CREATE POLICY audit_events_restore ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND organization_id IS NULL
        AND ((action IN ('restore.held', 'restore.reconciled') AND outcome = 'completed')
            OR (action = 'restore.reconcile_denied' AND outcome = 'denied'))
    );

CREATE FUNCTION tarantula.record_restore_denial(p_reason text, p_claimed_operator text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_reason IS NULL OR p_reason NOT IN ('invalid_credentials', 'invalid_totp') THEN
        RAISE EXCEPTION 'invalid restore denial' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, NULL, 'restore.reconcile_denied', 'denied', gen_random_uuid()::text,
        jsonb_build_object('reason', p_reason, 'claimed_operator',
            CASE WHEN p_claimed_operator IS NULL OR char_length(p_claimed_operator) > 64
                OR p_claimed_operator ~ '[[:cntrl:]]' THEN NULL ELSE p_claimed_operator END));
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_restore_denial(text, text) FROM PUBLIC, tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.record_restore_denial(text, text) TO tarantula_recovery;

-- ---------------------------------------------------------------------------------------------
-- Reading the fence (what `serve` and `backup status` ask)
-- ---------------------------------------------------------------------------------------------

-- An empty table is `held` (fail closed). Callable before any login: it says nothing but the state.
CREATE FUNCTION tarantula.restore_hold_state() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT COALESCE((SELECT hold.state FROM tarantula.restore_hold hold WHERE hold.singleton), 'held')
$$;
REVOKE ALL ON FUNCTION tarantula.restore_hold_state() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.restore_hold_state() TO tarantula_runtime;

CREATE FUNCTION tarantula.restore_hold_info()
RETURNS TABLE (out_state text, out_backup_id text, out_held_at bigint, out_released_at bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT 'held'::text, NULL::text, NULL::bigint, NULL::bigint
    WHERE NOT EXISTS (SELECT 1 FROM tarantula.restore_hold hold WHERE hold.singleton)
    UNION ALL
    SELECT hold.state, hold.backup_id, floor(extract(epoch FROM hold.held_at))::bigint,
        floor(extract(epoch FROM hold.released_at))::bigint
    FROM tarantula.restore_hold hold WHERE hold.singleton
$$;
REVOKE ALL ON FUNCTION tarantula.restore_hold_info() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.restore_hold_info() TO tarantula_runtime;

-- What the restored database says about the moment it came from, and what a release would meet. Numbers only (no
-- identifiers, no payloads). Internal: the two routines below call it; nobody else does.
CREATE FUNCTION tarantula.restore_reconcile_summary() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_summary jsonb;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    v_summary := jsonb_build_object(
        'jobs', (SELECT COALESCE(jsonb_object_agg(counted.state, counted.total), '{}'::jsonb)
                 FROM (SELECT job.state, count(*) AS total FROM tarantula.jobs job GROUP BY job.state) counted),
        'change_jobs_in_flight', (SELECT count(*) FROM tarantula.jobs job
                 WHERE job.kind = 'change.apply' AND job.state IN ('accepted', 'dispatched', 'running')),
        'outbox_pending', (SELECT count(*) FROM tarantula.outbox ob WHERE ob.state = 'pending'),
        'last_receipt_at', (SELECT floor(extract(epoch FROM max(receipt.committed_at)))::bigint
                 FROM tarantula.agent_event_receipts receipt),
        'last_audit_at', (SELECT floor(extract(epoch FROM max(audit.occurred_at)))::bigint
                 FROM tarantula.audit_events audit WHERE audit.action <> 'restore.held')
    );
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_summary;
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_reconcile_summary() FROM PUBLIC;

-- The one read the console needs (three routines in all for the console role): the state, the package and the summary.
CREATE FUNCTION tarantula.restore_reconcile_preview() RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT tarantula.restore_reconcile_summary() || jsonb_build_object(
        'state', COALESCE((SELECT hold.state FROM tarantula.restore_hold hold WHERE hold.singleton), 'held'),
        'backup_id', (SELECT hold.backup_id FROM tarantula.restore_hold hold WHERE hold.singleton))
$$;
REVOKE ALL ON FUNCTION tarantula.restore_reconcile_preview() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.restore_reconcile_preview() TO tarantula_recovery;

-- ---------------------------------------------------------------------------------------------
-- Closing the fence on a restored database (the restore tool; the privileged restore role, never the runtime)
-- ---------------------------------------------------------------------------------------------

-- Writes the `held` row and revokes every session. Refuses when a row already exists (a live database, or a held one:
-- a second restore into the same database is not a thing). Returns how many sessions it revoked.
CREATE FUNCTION tarantula.hold_restored_database(p_backup_id text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    revoked integer;
BEGIN
    IF p_backup_id IS NULL OR p_backup_id !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'invalid backup id' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:restore-hold'));
    IF EXISTS (SELECT 1 FROM tarantula.restore_hold WHERE singleton) THEN
        RAISE EXCEPTION 'the restore fence already has a state' USING ERRCODE = '55000';
    END IF;
    INSERT INTO tarantula.restore_hold (singleton, state, backup_id, held_at)
    VALUES (true, 'held', p_backup_id, clock_timestamp());
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.sessions SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
    GET DIAGNOSTICS revoked = ROW_COUNT;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, NULL, 'restore.held', 'completed', gen_random_uuid()::text,
        jsonb_build_object('backup_id', p_backup_id, 'sessions_revoked', revoked));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN revoked;
END
$$;
REVOKE ALL ON FUNCTION tarantula.hold_restored_database(text) FROM PUBLIC, tarantula_runtime, tarantula_recovery;

-- ---------------------------------------------------------------------------------------------
-- The release (the console; a global administrator who proved password and TOTP)
-- ---------------------------------------------------------------------------------------------

-- `p_actor_totp_step` is the step of the code the console verified; it is consumed here, in the same transaction that
-- re-checks the actor (an ACTIVE global administrator), so two consoles cannot use one code and a stale actor is
-- refused. An empty table (a restore that did not finish its last step) is released too: the row is created `live`.
CREATE FUNCTION tarantula.release_restore_hold(p_actor_user_id text, p_actor_totp_step bigint, p_note text)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    held_row tarantula.restore_hold%ROWTYPE;
    row_present boolean;
    v_summary jsonb;
    released timestamptz := clock_timestamp();
BEGIN
    IF p_actor_user_id IS NULL OR p_actor_totp_step IS NULL OR p_actor_totp_step < 0 OR p_note IS NULL
        OR char_length(p_note) NOT BETWEEN 1 AND 500 OR p_note ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'invalid restore release request' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:restore-hold'));
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.users account SET last_totp_step = p_actor_totp_step
    WHERE account.id = p_actor_user_id AND account.is_global_administrator
        AND account.status = 'active' AND account.last_totp_step < p_actor_totp_step;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'restore release denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO held_row FROM tarantula.restore_hold WHERE singleton FOR UPDATE;
    row_present := FOUND;
    IF row_present AND held_row.state <> 'held' THEN
        RAISE EXCEPTION 'the restore fence is not held' USING ERRCODE = '55000';
    END IF;
    v_summary := tarantula.restore_reconcile_summary();
    IF (v_summary ->> 'change_jobs_in_flight')::bigint > 0 THEN
        RAISE EXCEPTION 'a job that may write to equipment is still in flight' USING ERRCODE = '55006';
    END IF;
    IF row_present THEN
        UPDATE tarantula.restore_hold hold
        SET state = 'live', released_at = released, released_by = p_actor_user_id, release_note = p_note,
            summary = v_summary
        WHERE hold.singleton;
    ELSE
        INSERT INTO tarantula.restore_hold (singleton, state, released_at, released_by, release_note, summary)
        VALUES (true, 'live', released, p_actor_user_id, p_note, v_summary);
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (p_actor_user_id, NULL, 'restore.reconciled', 'completed', gen_random_uuid()::text,
        jsonb_build_object('backup_id', held_row.backup_id, 'note', p_note, 'summary', v_summary));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_summary;
END
$$;
REVOKE ALL ON FUNCTION tarantula.release_restore_hold(text, bigint, text) FROM PUBLIC, tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.release_restore_hold(text, bigint, text) TO tarantula_recovery;
