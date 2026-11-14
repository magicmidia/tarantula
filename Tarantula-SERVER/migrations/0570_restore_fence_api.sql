-- 07-T16 (DEC-034/062/029/132): the administrative API reads the restore fence and releases it, with the same core as
-- the console (`release_restore_hold`, 0512). The console keeps its own door (the recovery role, which only the console
-- holds); the API runs under the runtime login, which has no privilege on the fence, so it gets THREE routines of its
-- own and nothing else (the table, `hold_restored_database`, `release_restore_hold` and `record_restore_denial` stay
-- closed to it, `tests/backup.rs`).
--
-- What makes a runtime caller acceptable here is what the existing session-bound routines already demand
-- (`change_own_password`, 0015), repeated in one internal predicate:
--   * the context of the transaction names the actor and says it is a global administrator, and the actor is the
--     `p_actor_user_id` of the call;
--   * a LIVE session of that actor (not revoked, not expired, active in the last 15 minutes) carries the token hash of
--     the context.
-- The release itself reconfirms in the database that the actor is an ACTIVE global administrator and consumes the TOTP
-- step in the same transaction (`release_restore_hold`: nothing is left half done when it refuses). The TOTP code is
-- verified by the SERVER (the console does it in Rust too); a wrong code is recorded here as `restore.reconcile_denied`.
--
-- Codes (SQLSTATE) as in 0510-0512: 22023 invalid argument; 42501 not allowed (not a global administrator, no live
-- session, or the TOTP step was already used); 55000 the fence is not held; 55006 a change that may still write to
-- equipment is not settled.

CREATE FUNCTION tarantula.restore_api_actor_ok(p_actor_user_id text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT p_actor_user_id IS NOT NULL
        AND p_actor_user_id = tarantula.current_user_id()
        AND tarantula.is_global_administrator()
        AND EXISTS (
            SELECT 1 FROM tarantula.sessions session
            JOIN tarantula.users account ON account.id = session.user_id
            WHERE session.token_hash = decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
                AND session.user_id = p_actor_user_id
                AND session.revoked_at IS NULL
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
                AND account.is_global_administrator AND account.status = 'active')
$$;
REVOKE ALL ON FUNCTION tarantula.restore_api_actor_ok(text) FROM PUBLIC, tarantula_runtime, tarantula_recovery;

-- The state of the fence as the API shows it. Internal (no caller of its own): the two routines below call it, after
-- their own check. While `held` the summary is what a release would meet now (numbers only, as the console shows it);
-- once `live` it is the one recorded at the release (NULL on a database that was never restored). An empty table is
-- `held` (fail closed, as `restore_hold_state()`).
CREATE FUNCTION tarantula.restore_hold_view() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    hold tarantula.restore_hold%ROWTYPE;
    present boolean;
BEGIN
    SELECT * INTO hold FROM tarantula.restore_hold WHERE singleton;
    present := FOUND;
    RETURN jsonb_build_object(
        'state', CASE WHEN present THEN hold.state ELSE 'held' END,
        'backup_id', CASE WHEN present THEN hold.backup_id END,
        'held_at', CASE WHEN present THEN floor(extract(epoch FROM hold.held_at))::bigint END,
        'released_at', CASE WHEN present THEN floor(extract(epoch FROM hold.released_at))::bigint END,
        'released_by', CASE WHEN present THEN hold.released_by END,
        'summary', CASE WHEN present AND hold.state = 'live' THEN hold.summary
            ELSE tarantula.restore_reconcile_summary() END);
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_hold_view() FROM PUBLIC, tarantula_runtime, tarantula_recovery;

CREATE FUNCTION tarantula.restore_hold_status(p_actor_user_id text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NOT tarantula.restore_api_actor_ok(p_actor_user_id) THEN
        RAISE EXCEPTION 'restore status denied' USING ERRCODE = '42501';
    END IF;
    RETURN tarantula.restore_hold_view();
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_hold_status(text) FROM PUBLIC, tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.restore_hold_status(text) TO tarantula_runtime;

-- The release through the API: the same routine as the console, behind the predicate above. It answers with the state
-- after the release (read here, so the answer does not depend on a session that an empty-table release has just revoked).
CREATE FUNCTION tarantula.restore_release_from_api(p_actor_user_id text, p_actor_totp_step bigint, p_note text)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NOT tarantula.restore_api_actor_ok(p_actor_user_id) THEN
        RAISE EXCEPTION 'restore release denied' USING ERRCODE = '42501';
    END IF;
    PERFORM tarantula.release_restore_hold(p_actor_user_id, p_actor_totp_step, p_note);
    RETURN tarantula.restore_hold_view();
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_release_from_api(text, bigint, text) FROM PUBLIC, tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.restore_release_from_api(text, bigint, text) TO tarantula_runtime;

-- A refused release through the API (a wrong TOTP code) is recorded as the console records its own: the login, never a
-- code. Only that reason exists here (the password is not asked again: the session already proved it).
CREATE FUNCTION tarantula.restore_api_denied(p_actor_user_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NOT tarantula.restore_api_actor_ok(p_actor_user_id) THEN
        RAISE EXCEPTION 'restore denial not recordable' USING ERRCODE = '42501';
    END IF;
    PERFORM tarantula.record_restore_denial(
        'invalid_totp', (SELECT account.username FROM tarantula.users account WHERE account.id = p_actor_user_id));
END
$$;
REVOKE ALL ON FUNCTION tarantula.restore_api_denied(text) FROM PUBLIC, tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.restore_api_denied(text) TO tarantula_runtime;
