-- Phase B1e: final reservations of the review of 0033-0035 (DEC-098). 0035 is already applied in
-- the laboratory, so every change is made here.
--
-- * Defensive check of the stored endpoint (DEC-110): after 0035 the CHECK refuses ports and any
--   other shape, so a bad value can only be here if the constraint was dropped by hand. Fail
--   closed: abort the migration with the value, never replace it silently by the default service.
--   (0035 itself, already applied, cleared a stored port to the default service; this is the
--   reason it is documented in the README and not repeated here.)
-- * `sessions` UPDATE guard. The runtime may update `last_activity_at` and `revoked_at` (the two
--   columns the API writes) and nothing else, but through those two it could still reopen a
--   revoked session (`revoked_at = NULL`) or keep a session alive for ever (`last_activity_at`
--   in the future). The guard is a trigger (SECURITY INVOKER: it reads only OLD and NEW), so it
--   also binds the schema owner's routines. Every legitimate writer sets `revoked_at` from NULL to
--   a timestamp (logout, password change, TOTP rotation, mass revocation, account suspension,
--   console and material recovery) and `last_activity_at` to `clock_timestamp()` (refresh):
--   none of them is affected.

-- ---------------------------------------------------------------------------------------------
-- The singleton is protected by forced RLS (its policies need a live session): the check lifts the
-- force for its own statement only, in this migration's transaction.
-- ---------------------------------------------------------------------------------------------
ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY;
DO $$
DECLARE
    stored text;
BEGIN
    SELECT s.endpoint INTO stored
    FROM tarantula.password_check_settings s
    WHERE s.endpoint IS NOT NULL
        AND NOT (char_length(s.endpoint) <= 2048
            AND s.endpoint ~ '^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(/[A-Za-z0-9._~/-]*)?$');
    IF FOUND THEN
        RAISE EXCEPTION 'stored password check endpoint "%" is not valid (https://host/path, port 443): fix the endpoint before migrating / corrija o endpoint (https://host/caminho, porta 443) antes de migrar', stored
            USING ERRCODE = '23514',
                HINT = 'ALTER TABLE tarantula.password_check_settings NO FORCE ROW LEVEL SECURITY; UPDATE tarantula.password_check_settings SET endpoint = ''https://host/path'' (or NULL for the default service); ALTER TABLE tarantula.password_check_settings FORCE ROW LEVEL SECURITY;';
    END IF;
END
$$;
ALTER TABLE tarantula.password_check_settings FORCE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.guard_session_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'a revoked session cannot be reopened' USING ERRCODE = '23514';
    END IF;
    -- A value that did not change is always accepted (an unchanged row must not fail because the
    -- clock moved backwards); a change must stay within [previous activity, now].
    IF NEW.last_activity_at IS DISTINCT FROM OLD.last_activity_at
        AND (NEW.last_activity_at < OLD.last_activity_at
            OR NEW.last_activity_at > clock_timestamp()) THEN
        RAISE EXCEPTION 'session activity can only move forward and not beyond now' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.guard_session_update() FROM PUBLIC;

CREATE TRIGGER sessions_guard_update
    BEFORE UPDATE ON tarantula.sessions
    FOR EACH ROW
    EXECUTE FUNCTION tarantula.guard_session_update();
