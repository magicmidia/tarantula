-- 07-T5, review of the Senior (migration 0511; 0510 is integrated and immutable). Starts from the LAST definition of each
-- routine (all three come from 0510; no other migration defines them) and changes only what the review found:
--
--   B1  The release predicate of 0510 was wrong both ways. TOO WIDE: a `change.apply` job in `dispatched`/`running` blocked
--       the release for ever (the supervisor is off while the fence is `held` and the API only records a cancellation
--       request for it). TOO NARROW: a change in `authorized`/`requested`, or `prepared` with a job that is still
--       `accepted`, passes the release and the changes worker then hands it out and WRITES to the equipment again. Now:
--         * the release is refused (55006) while a change in `requested`/`authorized`/`prepared` has no job or only an
--           `accepted` one: every one of them is cancelled by the API (`changes::cancel`) while the fence is `held`;
--         * at the release a `change.apply` job in `dispatched`/`running` becomes `uncertain` (what the supervisor would
--           do with a lease that is over; DEC-128 #5: it is never handed out again), and so does its change (`started`, or
--           `prepared` that may have run offline) or fails as `delivery_expired` (`prepared` without `offline_ok`: the
--           SERVER never saw a start and the job no longer accepts one), like the changes worker.
--   D1  A dump that carries a row in `restore_hold` (a hand-made one, or from a database that was live) left the restored
--       database LIVE with its sessions open: `hold_restored_database` refused (55000) after `pg_restore` had committed.
--       The table is now emptied and rewritten by the hold; what the package carried there is not trusted.
--   D3  The hold also revokes what a restored database must not honor (decision of the Manager): the tokens of service
--       accounts, the signed write authorizations (DEC-020/035) and the `change.apply` grants that are active in the
--       backup. Credentials of AGENTs (certificates, bindings) and enrollment invitations stay on the operator's
--       checklist (docs/arquitetura/ond07/07-T5-backup-restauracao.md).
--   D5  `release_restore_hold` over an EMPTY table (a restore that did not finish its last step) now does what the hold
--       would have done (revokes) before it releases; the "last audit" of the summary no longer counts the events the
--       restore itself writes.
--
-- The causes reused on purpose (no change of the OpenAPI enums, which belong to other tasks): write authorizations are
-- revoked as `cancelled`, grants as `administrator` (`revoked_by` NULL tells that the system did it). The service tokens
-- get their own cause, `restored` (the API does not list it).
--
-- Codes (SQLSTATE) as in 0510: 22023 invalid argument; 42501 the actor is not an active global administrator, or the TOTP
-- step was already used; 55000 the fence is not in the state the call needs; 55006 a change that may still write is not
-- settled.

ALTER TABLE tarantula.service_account_tokens DROP CONSTRAINT service_account_tokens_revoked_cause_check;
ALTER TABLE tarantula.service_account_tokens ADD CONSTRAINT service_account_tokens_revoked_cause_check
    CHECK (revoked_cause IN ('administrator', 'account_revoked', 'adopted', 'owner_recovered', 'owner_suspended',
        'membership_revoked', 'restored'));

-- ---------------------------------------------------------------------------------------------
-- What a restored database must not honor (internal: the two routines below call it; nobody else does)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.restore_revoke_credentials() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_sessions integer;
    v_tokens integer;
    v_authorizations integer;
    v_grants integer;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.sessions SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
    GET DIAGNOSTICS v_sessions = ROW_COUNT;
    UPDATE tarantula.service_account_tokens SET status = 'revoked', revoked_at = clock_timestamp(),
        revoked_cause = 'restored'
    WHERE status = 'active';
    GET DIAGNOSTICS v_tokens = ROW_COUNT;
    UPDATE tarantula.write_authorizations SET state = 'revoked', revoked_code = 'cancelled' WHERE state = 'issued';
    GET DIAGNOSTICS v_authorizations = ROW_COUNT;
    UPDATE tarantula.operator_grants SET status = 'revoked', revoked_at = clock_timestamp(),
        revoked_cause = 'administrator', revision = revision + 1, updated_at = clock_timestamp()
    WHERE capability = 'change.apply' AND status = 'active';
    GET DIAGNOSTICS v_grants = ROW_COUNT;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN jsonb_build_object('sessions_revoked', v_sessions, 'service_tokens_revoked', v_tokens,
        'write_authorizations_revoked', v_authorizations, 'change_grants_revoked', v_grants);
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_revoke_credentials() FROM PUBLIC;

-- The jobs that may have written to equipment and the changes that wait for them, settled at the release (B1).
CREATE FUNCTION tarantula.restore_settle_change_jobs() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_changes integer;
    v_jobs integer;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    -- The changes first, over the jobs as the backup knew them (the job of a change is handed out once; a lease that
    -- the backup knew alive is over by now, or the start is refused because the job is no longer `dispatched`).
    UPDATE tarantula.changes change
    SET state = CASE WHEN change.state = 'prepared' AND NOT change.offline_ok THEN 'failed' ELSE 'uncertain' END,
        state_code = CASE WHEN change.state = 'prepared' AND NOT change.offline_ok THEN 'delivery_expired'
            ELSE 'restore_reconciled' END
    FROM tarantula.jobs job
    WHERE job.kind = 'change.apply' AND job.state IN ('dispatched', 'running')
        AND job.organization_id = change.organization_id AND job.id = change.apply_job_id
        AND change.state IN ('prepared', 'started');
    GET DIAGNOSTICS v_changes = ROW_COUNT;
    UPDATE tarantula.jobs SET state = 'uncertain', lease_holder = NULL, lease_expires_at = NULL
    WHERE kind = 'change.apply' AND state IN ('dispatched', 'running');
    GET DIAGNOSTICS v_jobs = ROW_COUNT;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN jsonb_build_object('change_jobs_made_uncertain', v_jobs, 'changes_settled', v_changes);
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_settle_change_jobs() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- The summary (what the console shows and what the release records). Numbers only.
-- ---------------------------------------------------------------------------------------------

-- `changes_to_cancel` is what BLOCKS the release (B1): a change that the worker could still hand to an AGENT.
-- `change_jobs_to_settle` is only informative: the release turns them into `uncertain`.
CREATE OR REPLACE FUNCTION tarantula.restore_reconcile_summary() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_summary jsonb;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    v_summary := jsonb_build_object(
        'jobs', (SELECT COALESCE(jsonb_object_agg(counted.state, counted.total), '{}'::jsonb)
                 FROM (SELECT job.state, count(*) AS total FROM tarantula.jobs job GROUP BY job.state) counted),
        'changes_to_cancel', (SELECT count(*) FROM tarantula.changes change
                 WHERE change.state IN ('requested', 'authorized', 'prepared')
                     AND (change.apply_job_id IS NULL
                         OR EXISTS (SELECT 1 FROM tarantula.jobs job
                             WHERE job.organization_id = change.organization_id AND job.id = change.apply_job_id
                                 AND job.state = 'accepted'))),
        'change_jobs_to_settle', (SELECT count(*) FROM tarantula.jobs job
                 WHERE job.kind = 'change.apply' AND job.state IN ('dispatched', 'running')),
        'outbox_pending', (SELECT count(*) FROM tarantula.outbox ob WHERE ob.state = 'pending'),
        'last_receipt_at', (SELECT floor(extract(epoch FROM max(receipt.committed_at)))::bigint
                 FROM tarantula.agent_event_receipts receipt),
        'last_audit_at', (SELECT floor(extract(epoch FROM max(audit.occurred_at)))::bigint
                 FROM tarantula.audit_events audit WHERE audit.action NOT LIKE 'restore.%')
    );
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN v_summary;
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_reconcile_summary() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Closing the fence on a restored database (the restore tool)
-- ---------------------------------------------------------------------------------------------

-- Writes the `held` row and revokes what the restored database must not honor. Returns how many sessions it revoked.
-- D1: whatever the dump carried in `restore_hold` is discarded (TRUNCATE is not a row DELETE: the trigger of the table
-- guards the rows from the API and the console; this routine is the restore tool, on a database `restore` proved empty
-- before `pg_restore`).
CREATE OR REPLACE FUNCTION tarantula.hold_restored_database(p_backup_id text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_revoked jsonb;
BEGIN
    IF p_backup_id IS NULL OR p_backup_id !~ '^[0-9a-f]{32}$' THEN
        RAISE EXCEPTION 'invalid backup id' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:restore-hold'));
    TRUNCATE tarantula.restore_hold;
    INSERT INTO tarantula.restore_hold (singleton, state, backup_id, held_at)
    VALUES (true, 'held', p_backup_id, clock_timestamp());
    v_revoked := tarantula.restore_revoke_credentials();
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, NULL, 'restore.held', 'completed', gen_random_uuid()::text,
        jsonb_build_object('backup_id', p_backup_id) || v_revoked);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN (v_revoked ->> 'sessions_revoked')::integer;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The release (the console; a global administrator who proved password and TOTP)
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.release_restore_hold(p_actor_user_id text, p_actor_totp_step bigint, p_note text)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    held_row tarantula.restore_hold%ROWTYPE;
    row_present boolean;
    v_summary jsonb;
    v_effects jsonb := '{}'::jsonb;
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
    -- D5: a table that somebody emptied, or a restore that did not finish its last step, never went through the hold:
    -- the sessions and credentials it revokes are revoked here (a refusal below rolls this back with everything else).
    IF NOT row_present THEN
        v_effects := tarantula.restore_revoke_credentials();
    END IF;
    v_summary := tarantula.restore_reconcile_summary();
    -- B1: a change that the worker could still hand out is cancelled by a person first (the API is up while held).
    IF (v_summary ->> 'changes_to_cancel')::bigint > 0 THEN
        RAISE EXCEPTION 'a change that may still write to equipment is not settled' USING ERRCODE = '55006';
    END IF;
    v_summary := v_summary || v_effects || tarantula.restore_settle_change_jobs();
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
