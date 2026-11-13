-- 07-T5, reconfirmation of the Senior (migration 0512; 0510 and 0511 are integrated and immutable). Starts from the LAST
-- definition of each routine it replaces (all of them are the ones of 0511; `FUNCTION nome` is defined only by 0510 and
-- 0511, checked by `tests/migration_routine_regression.rs`) and changes only what the reconfirmation decided:
--
--   1  The release no longer settles changes or jobs (`restore_settle_change_jobs` of 0511 is dropped). The changes worker,
--      which runs again after the release, treats a `change.apply` job that was `dispatched`/`running` in the backup by
--      the normal path (`changes::advance_job`: it audits and publishes to the outbox, which the settle never did).
--      `dispatch::sweep` does not touch `change.apply` (`expired_collection_jobs`, 0230, filters `kind <> 'change.apply'`),
--      so the worker is the one that moves them. The block of the release stays: a change in `requested`/`authorized`/
--      `prepared` with no job, or with a job that is only `accepted`, is still cancelled by a person first.
--   2  Misleading values: what the hold revokes carries its own cause. `operator_grants.revoked_cause` and
--      `write_authorizations.revoked_code` get `restored` (the tokens of service accounts have it since 0511), so nothing
--      the hold did reads as an administrator's or a cancellation's.
--   3  The hold also revokes the active `terminal.open` grants (the terminal writes to equipment), counted apart from the
--      `change.apply` ones in the `restore.held` audit.
--
-- Codes (SQLSTATE) as in 0510/0511: 22023 invalid argument; 42501 the actor is not an active global administrator, or the
-- TOTP step was already used; 55000 the fence is not in the state the call needs; 55006 a change that may still write is
-- not settled.

ALTER TABLE tarantula.operator_grants DROP CONSTRAINT operator_grants_revoked_cause_check;
ALTER TABLE tarantula.operator_grants ADD CONSTRAINT operator_grants_revoked_cause_check
    CHECK (revoked_cause IN ('administrator', 'membership_changed', 'restored'));

ALTER TABLE tarantula.write_authorizations DROP CONSTRAINT write_authorizations_revoked_code_check;
ALTER TABLE tarantula.write_authorizations ADD CONSTRAINT write_authorizations_revoked_code_check
    CHECK (revoked_code IN ('cancelled', 'change_closed', 'agent_revoked', 'offline_disabled', 'restored'));

-- Item 1: nobody else calls it (only `release_restore_hold` of 0511, replaced below).
DROP FUNCTION tarantula.restore_settle_change_jobs();

-- What a restored database must not honor (internal: the two routines that close and open the fence call it).
CREATE OR REPLACE FUNCTION tarantula.restore_revoke_credentials() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    v_sessions integer;
    v_tokens integer;
    v_authorizations integer;
    v_change_grants integer;
    v_terminal_grants integer;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.sessions SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
    GET DIAGNOSTICS v_sessions = ROW_COUNT;
    UPDATE tarantula.service_account_tokens SET status = 'revoked', revoked_at = clock_timestamp(),
        revoked_cause = 'restored'
    WHERE status = 'active';
    GET DIAGNOSTICS v_tokens = ROW_COUNT;
    UPDATE tarantula.write_authorizations SET state = 'revoked', revoked_code = 'restored' WHERE state = 'issued';
    GET DIAGNOSTICS v_authorizations = ROW_COUNT;
    WITH revoked AS (
        UPDATE tarantula.operator_grants SET status = 'revoked', revoked_at = clock_timestamp(),
            revoked_cause = 'restored', revision = revision + 1, updated_at = clock_timestamp()
        WHERE capability IN ('change.apply', 'terminal.open') AND status = 'active'
        RETURNING capability
    )
    SELECT count(*) FILTER (WHERE capability = 'change.apply'), count(*) FILTER (WHERE capability = 'terminal.open')
    INTO v_change_grants, v_terminal_grants FROM revoked;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN jsonb_build_object('sessions_revoked', v_sessions, 'service_tokens_revoked', v_tokens,
        'write_authorizations_revoked', v_authorizations, 'change_grants_revoked', v_change_grants,
        'terminal_grants_revoked', v_terminal_grants);
END
$$;

-- The summary (what the console shows and what the release records). Numbers only. `changes_to_cancel` is what BLOCKS the
-- release: a change that the worker could still hand to an AGENT. (`change_jobs_to_settle` of 0511 is gone: the release
-- settles nothing.)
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

-- The release (the console; a global administrator who proved password and TOTP). As 0511, without the settle.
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
    -- A table that somebody emptied, or a restore that did not finish its last step, never went through the hold:
    -- the sessions and credentials it revokes are revoked here (a refusal below rolls this back with everything else).
    IF NOT row_present THEN
        v_effects := tarantula.restore_revoke_credentials();
    END IF;
    v_summary := tarantula.restore_reconcile_summary();
    -- A change that the worker could still hand out is cancelled by a person first (the API is up while held).
    IF (v_summary ->> 'changes_to_cancel')::bigint > 0 THEN
        RAISE EXCEPTION 'a change that may still write to equipment is not settled' USING ERRCODE = '55006';
    END IF;
    v_summary := v_summary || v_effects;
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
