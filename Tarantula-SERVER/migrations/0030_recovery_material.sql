-- DEC-097 / DEC-107. Recovery material (RM): a one-per-installation secret that lets the console
-- recover a global administrator when no OTHER active global administrator exists (the case
-- `recover-account` cannot serve). The tables that hold it are unreachable by the API runtime role;
-- everything goes through the SECURITY DEFINER routines below, whose EXECUTE is granted to the
-- dedicated role `tarantula_recovery` (the console login is a member of it; it is provisioned by
-- the installation, like `tarantula_runtime`).
--
-- Two digests (the SERVER computes both; the database never sees the RM):
--   D = SHA-256("tarantula-recovery-v1\0" || RM)  the CANDIDATE: bearer credential, sent by the
--                                                  console with `consume` and never stored;
--   S = SHA-256(D)                                 the STORED value (`recovery_material.digest`).
-- `consume` accepts D and compares `stored = sha256(D)`; `issue`/`emit` receive the S of the new
-- RM. A copy of the table, a backup or a log of stored values therefore yields only S, from which D
-- (and so the RM) cannot be derived. (A statement log with parameters at the console login would
-- show the D of a candidate; the README forbids it.)
--
-- Design notes:
--   * The consume routine DECIDES and COUNTS in one call. A wrong RM is a normal return value
--     (`invalid_material`) after the failed attempt was counted and the denial audited, so a caller
--     cannot forget to report it. LIMIT OF THE COUNTER: it protects against an honest or defective
--     caller, NOT against whoever holds the `tarantula_recovery` login: `BEGIN; SELECT consume(...);
--     ROLLBACK;` undoes the counter and the audit event together with the call. The protection
--     against guessing is the 160 bits of the RM. The console must therefore run `consume` as a
--     single statement in AUTOCOMMIT, never inside an explicit transaction.
--   * One advisory lock serializes consume, issue/rotate and (Phase 2) bootstrap, so two consumers
--     of the same RM, or a consumer and a rotation, cannot both win.
--   * The RM has no expiry; the 15 minute lock uses clock_timestamp() like `bootstrap_state` (a
--     clock stepped back only lengthens the lock, a clock stepped forward may shorten it). If a
--     clock correction leaves `locked_until` far in the future, the owner may clear it (README).

-- The role is an installation prerequisite like `tarantula_runtime`. The schema owner of a
-- production installation lacks CREATEROLE, so creation is attempted only when the role is missing
-- and a clear error replaces a bare permission failure. An existing role must be an unprivileged,
-- non-login group without role-management powers: the console login becomes a MEMBER of it.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'tarantula_recovery') THEN
        BEGIN
            CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'role tarantula_recovery is missing and this migration role cannot create it: create it as an administrator (CREATE ROLE tarantula_recovery NOLOGIN) and migrate again';
        END;
    ELSIF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'tarantula_recovery'
          AND (rolsuper OR rolbypassrls OR rolcanlogin OR rolcreaterole OR rolreplication)
    ) THEN
        RAISE EXCEPTION 'role tarantula_recovery must be NOLOGIN, NOSUPERUSER, NOBYPASSRLS, NOCREATEROLE and NOREPLICATION';
    END IF;
END
$$;

CREATE TABLE tarantula.recovery_material (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    -- S = SHA-256(D), see the header; never the bearer digest D.
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by text REFERENCES tarantula.users(id),
    origin text NOT NULL CHECK (origin IN ('bootstrap', 'rotation', 'recovery')),
    revision bigint NOT NULL UNIQUE CHECK (revision > 0),
    -- consumed: used by a recovery; retired: replaced by a rotation. Never both.
    consumed_at timestamptz,
    retired_at timestamptz,
    CHECK (consumed_at IS NULL OR retired_at IS NULL)
);
-- At most one active RM per installation.
CREATE UNIQUE INDEX recovery_material_one_active ON tarantula.recovery_material ((true))
    WHERE consumed_at IS NULL AND retired_at IS NULL;

CREATE TABLE tarantula.recovery_material_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    locked_until timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO tarantula.recovery_material_state (singleton) VALUES (true);

-- Neither table is reachable by any login role, including the runtime and recovery roles; the
-- table-owner role (i.e. the SECURITY DEFINER routines below) is the only policy match (as 0027).
REVOKE ALL ON tarantula.recovery_material, tarantula.recovery_material_state
    FROM PUBLIC, tarantula_runtime, tarantula_recovery;
ALTER TABLE tarantula.recovery_material ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.recovery_material_state ENABLE ROW LEVEL SECURITY;
CREATE POLICY recovery_material_owner_role ON tarantula.recovery_material
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.recovery_material'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.recovery_material'::regclass));
CREATE POLICY recovery_material_state_owner_role ON tarantula.recovery_material_state
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.recovery_material_state'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.recovery_material_state'::regclass));
ALTER TABLE tarantula.recovery_material FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.recovery_material_state FORCE ROW LEVEL SECURITY;

-- Owner-role INSERT policy with a closed action list and no organization, for the routines below.
-- It is not what keeps the runtime out: `audit_events_insert_scope` already lets a runtime session
-- with a forged context insert events whose actor is `current_user_id()` (the known limit of the
-- trust model). What no runtime path can write is `account.recovered_with_material`, whose actor is
-- NULL. Denials reuse the `account.recovery_denied` policy of 0029.
CREATE POLICY audit_events_recovery_material ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND action IN ('account.recovered_with_material', 'recovery_material.issued', 'recovery_material.rotated')
        AND outcome = 'completed'
        AND organization_id IS NULL
    );

GRANT USAGE ON SCHEMA tarantula TO tarantula_recovery;

-- ---------------------------------------------------------------------------------------------
-- Failed-attempt counter (5 invalid RMs lock for 15 minutes; the count restarts after the lock).
-- `recovery_material_failed_attempt` is internal (called by consume); no login role may run it.
-- ---------------------------------------------------------------------------------------------
-- Seconds until `until_at`, never negative and clamped to the integer range, so a `locked_until`
-- set far in the future (clock correction, manual edit) reads as a long lock instead of failing.
CREATE FUNCTION tarantula.recovery_material_lock_seconds(until_at timestamptz)
RETURNS integer
LANGUAGE sql SET search_path = pg_catalog, tarantula AS $$
    SELECT LEAST(GREATEST(COALESCE(ceil(EXTRACT(epoch FROM until_at - clock_timestamp())), 0), 0),
        2147483647)::integer
$$;

CREATE FUNCTION tarantula.recovery_material_lock_status()
RETURNS TABLE(failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    RETURN QUERY
    SELECT CASE WHEN state.locked_until IS NOT NULL AND state.locked_until <= clock_timestamp()
            THEN 0 ELSE state.failed_attempts END,
        tarantula.recovery_material_lock_seconds(state.locked_until)
    FROM tarantula.recovery_material_state state WHERE state.singleton;
END
$$;

CREATE FUNCTION tarantula.recovery_material_failed_attempt()
RETURNS TABLE(failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    state tarantula.recovery_material_state%ROWTYPE;
BEGIN
    SELECT * INTO state FROM tarantula.recovery_material_state WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recovery material state missing' USING ERRCODE = 'XX000';
    END IF;
    -- While locked the counter and the lock do not move (a lock cannot be extended or reset).
    IF state.locked_until IS NOT NULL AND state.locked_until > clock_timestamp() THEN
        RETURN QUERY SELECT state.failed_attempts,
            tarantula.recovery_material_lock_seconds(state.locked_until);
        RETURN;
    END IF;
    IF state.locked_until IS NOT NULL THEN
        state.failed_attempts := 0;
    END IF;
    state.failed_attempts := LEAST(state.failed_attempts + 1, 5);
    state.locked_until := CASE WHEN state.failed_attempts = 5
        THEN clock_timestamp() + interval '15 minutes' ELSE NULL END;
    UPDATE tarantula.recovery_material_state SET failed_attempts = state.failed_attempts,
        locked_until = state.locked_until, updated_at = clock_timestamp() WHERE singleton;
    RETURN QUERY SELECT state.failed_attempts,
        tarantula.recovery_material_lock_seconds(state.locked_until);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Denial audit (DEC-105). The RM authenticates nobody, so `actor_user_id` is always NULL. The
-- reason list is closed and `target_login` is kept only when it is a well-formed login (0025), so
-- typed text, control/bidi characters and secrets can never be stored through this routine.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.record_recovery_material_denial(target_login text, denial_reason text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF denial_reason IS NULL OR denial_reason NOT IN (
        'invalid_material', 'material_locked', 'other_admin_available', 'target_not_global_admin',
        'invalid_target_totp', 'password_policy', 'password_blocked'
    ) THEN
        RAISE EXCEPTION 'unknown recovery material denial reason' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (NULL, 'account.recovery_denied', 'denied', gen_random_uuid()::text,
        jsonb_strip_nulls(jsonb_build_object(
            'reason', denial_reason,
            'target_login', CASE WHEN target_login ~ '^[a-z0-9][a-z0-9._-]{2,63}$' THEN target_login END
        )));
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Internal: retire any active RM and insert the new one (its STORED digest S) as the single
-- active RM. Called only by
-- the routines below (and by bootstrap_finish in Phase 2) with the advisory lock held.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.recovery_material_emit(new_stored bytea, creator text, new_origin text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    next_revision bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:recovery-material'));
    UPDATE tarantula.recovery_material SET retired_at = clock_timestamp()
    WHERE consumed_at IS NULL AND retired_at IS NULL;
    SELECT COALESCE(max(revision), 0) + 1 INTO next_revision FROM tarantula.recovery_material;
    INSERT INTO tarantula.recovery_material(digest, created_by, origin, revision)
    VALUES (new_stored, creator, new_origin, next_revision);
    RETURN next_revision;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Issue / rotate (console, after it authenticated a global administrator with password and TOTP).
-- The database re-checks that the actor is an ACTIVE global administrator. `new_stored` is S.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.issue_recovery_material_body(new_stored bytea, actor_user_id text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    had_active boolean;
    new_revision bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:recovery-material'));
    IF new_stored IS NULL OR octet_length(new_stored) <> 32 OR actor_user_id IS NULL THEN
        RAISE EXCEPTION 'invalid recovery material request' USING ERRCODE = '22023';
    END IF;
    PERFORM 1 FROM tarantula.users account
    WHERE account.id = actor_user_id AND account.is_global_administrator AND account.status = 'active'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recovery material issue denied' USING ERRCODE = '42501';
    END IF;
    had_active := EXISTS (
        SELECT 1 FROM tarantula.recovery_material WHERE consumed_at IS NULL AND retired_at IS NULL);
    new_revision := tarantula.recovery_material_emit(new_stored, actor_user_id, 'rotation');
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (actor_user_id,
        CASE WHEN had_active THEN 'recovery_material.rotated' ELSE 'recovery_material.issued' END,
        'completed', gen_random_uuid()::text,
        jsonb_build_object('revision', new_revision, 'origin', 'rotation'));
    RETURN new_revision;
END
$$;

CREATE FUNCTION tarantula.issue_recovery_material(new_stored bytea, actor_user_id text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    new_revision bigint;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    new_revision := tarantula.issue_recovery_material_body(new_stored, actor_user_id);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN new_revision;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Consume. One call: decide, count, recover (run it in AUTOCOMMIT, see the header). Returns only
-- the outcome code:
-- `recovered`, or a denial reason (`material_locked`, `invalid_material`, `other_admin_available`,
-- `target_not_global_admin`) with the counter state after the call. Denials write nothing but the
-- counter and the audit event. Invalid arguments (a malformed call, never a wrong RM) raise.
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.consume_recovery_material_body(
    candidate_digest bytea, target_login text, new_stored bytea,
    new_encrypted_totp_secret bytea, new_totp_step bigint, new_password_hash text
) RETURNS TABLE(outcome text, failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    normalized text := lower(btrim(target_login) COLLATE "C");
    lock_row tarantula.recovery_material_state%ROWTYPE;
    active_row tarantula.recovery_material%ROWTYPE;
    target_row record;
    counter record;
    new_revision bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:recovery-material'));
    IF candidate_digest IS NULL OR octet_length(candidate_digest) <> 32
        OR new_stored IS NULL OR octet_length(new_stored) <> 32
        OR new_stored = sha256(candidate_digest)
        OR target_login IS NULL
        OR new_encrypted_totp_secret IS NULL OR octet_length(new_encrypted_totp_secret) = 0
        OR new_totp_step IS NULL OR new_totp_step < 0
        OR new_password_hash = '' THEN
        RAISE EXCEPTION 'invalid recovery material request' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO lock_row FROM tarantula.recovery_material_state WHERE singleton FOR UPDATE;
    IF lock_row.locked_until IS NOT NULL AND lock_row.locked_until > clock_timestamp() THEN
        PERFORM tarantula.record_recovery_material_denial(normalized, 'material_locked');
        RETURN QUERY SELECT 'material_locked'::text, lock_row.failed_attempts,
            tarantula.recovery_material_lock_seconds(lock_row.locked_until);
        RETURN;
    END IF;

    SELECT * INTO active_row FROM tarantula.recovery_material
    WHERE consumed_at IS NULL AND retired_at IS NULL FOR UPDATE;
    IF NOT FOUND OR active_row.digest <> sha256(candidate_digest) THEN
        SELECT * INTO counter FROM tarantula.recovery_material_failed_attempt();
        PERFORM tarantula.record_recovery_material_denial(normalized, 'invalid_material');
        RETURN QUERY SELECT 'invalid_material'::text, counter.failed_attempts, counter.lock_remaining_seconds;
        RETURN;
    END IF;

    -- The RM is genuine from here on: the refusals below do not count as guesses. Lock every global
    -- administrator row (in id order) so a concurrent reactivation cannot slip an active
    -- administrator in between this check and the commit.
    PERFORM 1 FROM tarantula.users WHERE is_global_administrator ORDER BY id FOR UPDATE;
    SELECT account.id INTO target_row FROM tarantula.users account
    WHERE account.username = normalized AND account.is_global_administrator;
    IF NOT FOUND THEN
        PERFORM tarantula.record_recovery_material_denial(normalized, 'target_not_global_admin');
        RETURN QUERY SELECT 'target_not_global_admin'::text, 0, 0;
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM tarantula.users other
        WHERE other.is_global_administrator AND other.status = 'active' AND other.id <> target_row.id
    ) THEN
        PERFORM tarantula.record_recovery_material_denial(normalized, 'other_admin_available');
        RETURN QUERY SELECT 'other_admin_available'::text, 0, 0;
        RETURN;
    END IF;

    UPDATE tarantula.recovery_material SET consumed_at = clock_timestamp() WHERE id = active_row.id;
    new_revision := tarantula.recovery_material_emit(new_stored, target_row.id, 'recovery');
    UPDATE tarantula.users
    SET encrypted_totp_secret = new_encrypted_totp_secret,
        last_totp_step = new_totp_step,
        password_hash = COALESCE(new_password_hash, password_hash),
        status = 'active',
        revision = revision + 1,
        updated_at = clock_timestamp()
    WHERE id = target_row.id;
    -- Every session of the account, active or suspended: the credentials just changed.
    UPDATE tarantula.sessions SET revoked_at = clock_timestamp()
    WHERE user_id = target_row.id AND revoked_at IS NULL;
    UPDATE tarantula.recovery_material_state
    SET failed_attempts = 0, locked_until = NULL, updated_at = clock_timestamp() WHERE singleton;
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (NULL, 'account.recovered_with_material', 'completed', gen_random_uuid()::text,
        jsonb_build_object('user_id', target_row.id,
            'password_changed', new_password_hash IS NOT NULL,
            'material_revision', new_revision));
    RETURN QUERY SELECT 'recovered'::text, 0, 0;
END
$$;

CREATE FUNCTION tarantula.consume_recovery_material(
    candidate_digest bytea, target_login text, new_stored bytea,
    new_encrypted_totp_secret bytea, new_totp_step bigint, new_password_hash text
) RETURNS TABLE(outcome text, failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result record;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT * INTO result FROM tarantula.consume_recovery_material_body(
        candidate_digest, target_login, new_stored, new_encrypted_totp_secret,
        new_totp_step, new_password_hash);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN QUERY SELECT result.outcome, result.failed_attempts, result.lock_remaining_seconds;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- State for the API (GET /api/v1/recovery-material): metadata only, never the digest. Re-verifies
-- the live session and the global-administrator context, like read_instance_settings (0026).
-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.recovery_material_status()
RETURNS TABLE(state text, created_at_unix_seconds bigint, origin text, revision bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.runtime_session_context_matches() OR NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'recovery material status denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT 'active'::text, floor(EXTRACT(epoch FROM material.created_at))::bigint,
        material.origin, material.revision
    FROM tarantula.recovery_material material
    WHERE material.consumed_at IS NULL AND material.retired_at IS NULL;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'none'::text, NULL::bigint, NULL::text, 0::bigint;
    END IF;
END
$$;

REVOKE ALL ON FUNCTION tarantula.recovery_material_lock_seconds(timestamptz) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.recovery_material_lock_status() FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.recovery_material_failed_attempt() FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.record_recovery_material_denial(text, text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.recovery_material_emit(bytea, text, text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.issue_recovery_material_body(bytea, text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.issue_recovery_material(bytea, text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.consume_recovery_material_body(bytea, text, bytea, bytea, bigint, text)
    FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.consume_recovery_material(bytea, text, bytea, bytea, bigint, text)
    FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.recovery_material_status() FROM PUBLIC;

-- The console login runs exactly these four routines (a catalog test pins the set).
GRANT EXECUTE ON FUNCTION tarantula.recovery_material_lock_status() TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.record_recovery_material_denial(text, text) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.issue_recovery_material(bytea, text) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.consume_recovery_material(bytea, text, bytea, bytea, bigint, text)
    TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.recovery_material_status() TO tarantula_runtime;
