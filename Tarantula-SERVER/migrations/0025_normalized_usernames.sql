-- DEC-095: login names are stored normalized (surrounding spaces removed, ASCII lowercase) in the
-- format `^[a-z0-9][a-z0-9._-]{2,63}$`: 3 to 64 characters, first one a letter or digit. This is
-- the format the SERVER's `valid_username` already enforces when an account is created or the first
-- administrator is bootstrapped, so a stored login can always be typed back at the login endpoint.
-- Names are also unique after normalization.
--
-- Existing rows are converted in place, never deleted or silently renamed. If ANY row is blank,
-- does not match the format after normalization (tab, NBSP, other whitespace, non-ASCII, too
-- short/long, other characters) or collides with another row, the whole migration aborts (one
-- transaction) with ONE message listing every problem, and leaves every account untouched.
--
-- Normalization here is `lower(btrim(x) COLLATE "C")`: byte-wise, independent of the database
-- collation. The SERVER normalizes with Unicode trim()/to_lowercase(); every name that survives
-- the format check below is plain ASCII, where both agree.

-- `users` has forced RLS; the owner only sees (and may update) rows in global-administrator
-- context. Without this, the checks below would silently inspect zero rows.
SELECT set_config('tarantula.global_administrator', 'true', true);

DO $$
DECLARE
    invalid_names text;
    collisions text;
BEGIN
    SELECT string_agg(quote_literal(username), ', ' ORDER BY username COLLATE "C") INTO invalid_names
    FROM tarantula.users
    WHERE lower(btrim(username) COLLATE "C") !~ '^[a-z0-9][a-z0-9._-]{2,63}$';

    SELECT string_agg(format('%s <- %s', quote_literal(grouped.normalized), grouped.originals), '; ' ORDER BY grouped.normalized COLLATE "C")
    INTO collisions
    FROM (
        SELECT lower(btrim(username) COLLATE "C") AS normalized,
               string_agg(quote_literal(username), ', ' ORDER BY username COLLATE "C") AS originals
        FROM tarantula.users
        GROUP BY lower(btrim(username) COLLATE "C")
        HAVING count(*) > 1
    ) grouped;

    IF invalid_names IS NOT NULL OR collisions IS NOT NULL THEN
        RAISE EXCEPTION E'migration 0025 aborted; no account was changed or deleted. Fix every item below (rename the accounts) and run the migration again.\n%\n%',
            CASE WHEN invalid_names IS NULL THEN '' ELSE
                'Usernames that are blank or do not match ^[a-z0-9][a-z0-9._-]{2,63}$ after normalization (btrim + ASCII lower; tabs, NBSP, other whitespace and non-ASCII characters are not accepted): ' || invalid_names END,
            CASE WHEN collisions IS NULL THEN '' ELSE
                'Usernames that collide after normalization (btrim + lower; rename all but one account of each group): ' || collisions END
            USING ERRCODE = CASE WHEN invalid_names IS NULL THEN '23505' ELSE '23514' END;
    END IF;
END
$$;

UPDATE tarantula.users
SET username = lower(btrim(username) COLLATE "C"),
    revision = revision + 1,
    updated_at = clock_timestamp()
WHERE username <> lower(btrim(username) COLLATE "C");

-- Failure counters keyed by a spelling the login functions can no longer produce are unreachable.
DELETE FROM tarantula.login_throttles
WHERE username <> lower(btrim(username) COLLATE "C");

-- Character-code regex: independent of the database collation and of Unicode case rules.
ALTER TABLE tarantula.users
    ADD CONSTRAINT users_username_normalized
    CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,63}$');

-- The login throttle keys are always written through these functions, which already lowercased
-- their input; they now trim as well so a caller that skips the SERVER normalization cannot
-- split one account's counter across spellings.
CREATE OR REPLACE FUNCTION tarantula.login_identity(target_username text)
RETURNS TABLE(id text, password_hash text, encrypted_totp_secret bytea,
    last_totp_step bigint, is_global_administrator boolean, status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT account.id, account.password_hash, account.encrypted_totp_secret,
        account.last_totp_step, account.is_global_administrator, account.status
    FROM tarantula.users account
    WHERE account.username = lower(btrim(target_username))
    LIMIT 1;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

CREATE OR REPLACE FUNCTION tarantula.login_throttle_status(target_username text)
RETURNS TABLE(failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT CASE WHEN throttle.locked_until <= clock_timestamp() THEN 0 ELSE throttle.failures END,
        GREATEST(0, COALESCE(EXTRACT(epoch FROM throttle.locked_until - clock_timestamp())::integer, 0))
    FROM tarantula.login_throttles throttle
    WHERE throttle.username = lower(btrim(target_username))
$$;

CREATE OR REPLACE FUNCTION tarantula.login_failed_attempt(target_username text)
RETURNS TABLE(failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE prior tarantula.login_throttles%ROWTYPE;
BEGIN
    SELECT * INTO prior FROM tarantula.login_throttles
        WHERE username = lower(btrim(target_username)) FOR UPDATE;
    IF FOUND AND prior.locked_until IS NOT NULL AND prior.locked_until > clock_timestamp() THEN
        RETURN QUERY SELECT prior.failures,
            GREATEST(0, EXTRACT(epoch FROM prior.locked_until - clock_timestamp())::integer);
        RETURN;
    END IF;
    INSERT INTO tarantula.login_throttles(username, failures, locked_until, updated_at)
    VALUES (lower(btrim(target_username)), 1, NULL, clock_timestamp())
    ON CONFLICT (username) DO UPDATE SET
        failures = CASE WHEN tarantula.login_throttles.locked_until IS NOT NULL
            AND tarantula.login_throttles.locked_until <= clock_timestamp()
            THEN 1 ELSE tarantula.login_throttles.failures + 1 END,
        locked_until = CASE
            WHEN tarantula.login_throttles.locked_until IS NOT NULL
                AND tarantula.login_throttles.locked_until <= clock_timestamp() THEN NULL
            WHEN tarantula.login_throttles.failures + 1 >= 5
                THEN clock_timestamp() + interval '15 minutes'
            ELSE NULL END,
        updated_at = clock_timestamp();
    RETURN QUERY SELECT throttle.failures,
        GREATEST(0, COALESCE(EXTRACT(epoch FROM throttle.locked_until - clock_timestamp())::integer, 0))
    FROM tarantula.login_throttles throttle WHERE throttle.username = lower(btrim(target_username));
END
$$;

CREATE OR REPLACE FUNCTION tarantula.login_clear_failures(target_username text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    DELETE FROM tarantula.login_throttles WHERE username = lower(btrim(target_username))
$$;
