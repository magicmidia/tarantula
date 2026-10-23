-- 01R-T2 (DEC-116): editable account profile and last access.
--
-- * `last_login_at`: written by the DATABASE when a session is created (a trigger), never by the
--   API and never as a revision change: logging in is not an edit of the profile, so an
--   administrator's `If-Match` stays valid. The runtime has no UPDATE privilege on the column.
-- * The runtime may edit exactly two more columns, `display_name` and `email`. The login
--   (`username`) stays immutable for everybody, the schema owner included: a trigger refuses the
--   change, so no code path or manual statement can rename an account by accident.
-- * Accounts that already existed get `last_login_at` from their newest session (NULL only for an
--   account that never had one).
-- * `email` is stored trimmed and lowercase (a blank value is NULL) whoever writes it; the API
--   validates the format and answers by field, the database only normalizes. Not unique.
-- * `record_account_audit`: audit rows of an account's OWN mutations (no organization). A function
--   with its own closed action list instead of one more edit of the shared INSERT policy of
--   `audit_events`, which every migration that adds an action would have to repeat in full.
--
-- `users` has forced RLS: the owner only sees and updates rows in global-administrator context.
SELECT set_config('tarantula.global_administrator', 'true', true);

ALTER TABLE tarantula.users ADD COLUMN last_login_at timestamptz;

UPDATE tarantula.users account
SET last_login_at = newest.moment
FROM (
    SELECT user_id, max(created_at) AS moment
    FROM tarantula.sessions
    GROUP BY user_id
) newest
WHERE newest.user_id = account.id;

-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.normalize_user_email() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    NEW.email := NULLIF(lower(btrim(NEW.email)), '');
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.normalize_user_email() FROM PUBLIC;

CREATE TRIGGER users_email_normalized
    BEFORE INSERT OR UPDATE OF email ON tarantula.users
    FOR EACH ROW
    EXECUTE FUNCTION tarantula.normalize_user_email();

-- Existing rows: only the ones that are not normalized yet get a new revision (their
-- representation changes).
UPDATE tarantula.users
SET email = NULLIF(lower(btrim(email)), ''),
    revision = revision + 1,
    updated_at = clock_timestamp()
WHERE email IS DISTINCT FROM NULLIF(lower(btrim(email)), '');

-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.guard_user_login() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.username IS DISTINCT FROM OLD.username THEN
        RAISE EXCEPTION 'the login of an account cannot change' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tarantula.guard_user_login() FROM PUBLIC;

CREATE TRIGGER users_login_immutable
    BEFORE UPDATE OF username ON tarantula.users
    FOR EACH ROW
    EXECUTE FUNCTION tarantula.guard_user_login();

GRANT UPDATE (display_name, email) ON tarantula.users TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.record_last_login() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    UPDATE tarantula.users SET last_login_at = clock_timestamp() WHERE id = NEW.user_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN NULL;
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_last_login() FROM PUBLIC;

CREATE TRIGGER sessions_record_login
    AFTER INSERT ON tarantula.sessions
    FOR EACH ROW
    EXECUTE FUNCTION tarantula.record_last_login();

-- ---------------------------------------------------------------------------------------------
CREATE FUNCTION tarantula.record_account_audit(event_action text, event_details jsonb)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    IF NOT tarantula.runtime_session_context_matches()
        OR event_action IS NULL
        OR event_action NOT IN ('auth.profile_updated') THEN
        RAISE EXCEPTION 'account audit denied' USING ERRCODE = '42501';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (tarantula.current_user_id(), event_action, 'completed', gen_random_uuid()::text,
        COALESCE(event_details, '{}'::jsonb));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RAISE;
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_account_audit(text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_account_audit(text, jsonb) TO tarantula_runtime;
