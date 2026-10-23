-- DEC-097 / DEC-107, phase 2: what the SERVER console needs around the recovery material (0030).
--   1. `bootstrap_finish` installs the first RM in the SAME transaction as the first administrator
--      (the old signature is dropped: no bootstrap path is left without an RM);
--   2. `issue_recovery_material` takes the TOTP step of the authenticating administrator and
--      consumes it atomically (anti-replay), because the console authenticates the actor itself;
--   3. two read-only routines for the console login: the actor's credentials (an ACTIVE global
--      administrator only) and the metadata the console needs to tell which material is valid
--      after a lost answer.
-- Like 0030, every routine is SECURITY DEFINER with a fixed search_path and no PUBLIC EXECUTE.
-- Values received as `*_stored` are S = SHA-256(D), never the bearer digest (see 0030).

-- ---------------------------------------------------------------------------------------------
-- 1. Bootstrap with the first recovery material.
-- ---------------------------------------------------------------------------------------------
DROP FUNCTION tarantula.bootstrap_finish(text, text, text, text, bytea, bigint);

CREATE FUNCTION tarantula.bootstrap_finish(
    target_username text, target_email text, target_display_name text,
    target_password_hash text, target_totp_secret bytea, target_totp_step bigint,
    first_recovery_stored bytea
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    created_id text;
    recovery_revision bigint;
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_user text := current_setting('tarantula.user_id', true);
BEGIN
    IF first_recovery_stored IS NULL OR octet_length(first_recovery_stored) <> 32 THEN
        RAISE EXCEPTION 'invalid recovery material' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:first-administrator'));
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    IF EXISTS (SELECT 1 FROM tarantula.users WHERE is_global_administrator)
        OR EXISTS (SELECT 1 FROM tarantula.bootstrap_state WHERE singleton AND completed_at IS NOT NULL)
    THEN RAISE EXCEPTION 'bootstrap already completed' USING ERRCODE = '23505'; END IF;
    INSERT INTO tarantula.users(username, email, display_name, password_hash,
        encrypted_totp_secret, last_totp_step, is_global_administrator)
    VALUES (target_username, NULLIF(target_email, ''), target_display_name,
        target_password_hash, target_totp_secret, target_totp_step, true)
    RETURNING id INTO created_id;
    PERFORM set_config('tarantula.user_id', created_id, true);
    INSERT INTO tarantula.bootstrap_state(singleton, failed_attempts, locked_until, completed_at, updated_at)
    VALUES (true, 0, NULL, clock_timestamp(), clock_timestamp())
    ON CONFLICT (singleton) DO UPDATE SET failed_attempts = 0, locked_until = NULL,
        completed_at = clock_timestamp(), updated_at = clock_timestamp();
    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome,
        correlation_id, details)
    VALUES (created_id, NULL, 'bootstrap.first_administrator_created', 'completed',
        gen_random_uuid()::text, '{}'::jsonb);
    -- One call, once: the first administrator and the first recovery material commit together.
    recovery_revision := tarantula.recovery_material_emit(first_recovery_stored, created_id, 'bootstrap');
    INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome,
        correlation_id, details)
    VALUES (created_id, NULL, 'recovery_material.issued', 'completed', gen_random_uuid()::text,
        jsonb_build_object('revision', recovery_revision, 'origin', 'bootstrap'));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
    RETURN created_id;
END
$$;
REVOKE ALL ON FUNCTION tarantula.bootstrap_finish(text, text, text, text, bytea, bigint, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.bootstrap_finish(text, text, text, text, bytea, bigint, bytea) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- 2. Issue / rotate with the actor's TOTP step consumed atomically.
-- ---------------------------------------------------------------------------------------------
DROP FUNCTION tarantula.issue_recovery_material(bytea, text);
DROP FUNCTION tarantula.issue_recovery_material_body(bytea, text);

CREATE FUNCTION tarantula.issue_recovery_material_body(
    new_stored bytea, actor_user_id text, actor_totp_step bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    had_active boolean;
    new_revision bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('tarantula:recovery-material'));
    IF new_stored IS NULL OR octet_length(new_stored) <> 32 OR actor_user_id IS NULL
        OR actor_totp_step IS NULL OR actor_totp_step < 0 THEN
        RAISE EXCEPTION 'invalid recovery material request' USING ERRCODE = '22023';
    END IF;
    -- The step is consumed in the same statement that re-checks the actor (an ACTIVE global
    -- administrator), so two consoles cannot both use one code and a stale actor is refused.
    UPDATE tarantula.users account SET last_totp_step = actor_totp_step
    WHERE account.id = actor_user_id AND account.is_global_administrator
        AND account.status = 'active' AND account.last_totp_step < actor_totp_step;
    IF NOT FOUND THEN
        IF EXISTS (SELECT 1 FROM tarantula.users account
            WHERE account.id = actor_user_id AND account.is_global_administrator
                AND account.status = 'active') THEN
            RAISE EXCEPTION 'recovery material totp step already used' USING ERRCODE = '42501';
        END IF;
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

CREATE FUNCTION tarantula.issue_recovery_material(
    new_stored bytea, actor_user_id text, actor_totp_step bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    new_revision bigint;
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    new_revision := tarantula.issue_recovery_material_body(new_stored, actor_user_id, actor_totp_step);
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN new_revision;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- 3. Read-only routines for the console login.
-- ---------------------------------------------------------------------------------------------
-- The credentials of an ACTIVE global administrator, by login: what the console needs to verify
-- the password and the TOTP code of the person who rotates the material. Nothing for any other
-- account, so a login that is not such an administrator is indistinguishable from an unknown one.
CREATE FUNCTION tarantula.recovery_actor_identity(target_login text)
RETURNS TABLE(id text, username text, password_hash text, encrypted_totp_secret bytea,
    last_totp_step bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    -- Held in a variable like 0028/0030: an expression carrying COLLATE "C" in the WHERE clause
    -- would compare with that collation and could not use the unique index on users.username.
    normalized text := lower(btrim(target_login) COLLATE "C");
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT account.id, account.username, account.password_hash,
        account.encrypted_totp_secret, account.last_totp_step
    FROM tarantula.users account
    WHERE account.username = normalized
        AND account.is_global_administrator AND account.status = 'active'
    LIMIT 1;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Metadata of the active material, never the digest: after an answer is lost the console reads
-- the revision, origin and creator to tell whether the old or the new material is the valid one.
CREATE FUNCTION tarantula.recovery_material_console_status()
RETURNS TABLE(state text, revision bigint, origin text, created_by_login text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT 'active'::text, material.revision, material.origin, account.username
    FROM tarantula.recovery_material material
    LEFT JOIN tarantula.users account ON account.id = material.created_by
    WHERE material.consumed_at IS NULL AND material.retired_at IS NULL;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'none'::text, 0::bigint, NULL::text, NULL::text;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

REVOKE ALL ON FUNCTION tarantula.issue_recovery_material_body(bytea, text, bigint) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.issue_recovery_material(bytea, text, bigint) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.recovery_actor_identity(text) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.recovery_material_console_status() FROM PUBLIC, tarantula_runtime;

-- The console login now runs exactly these six routines (a catalog test pins the set).
GRANT EXECUTE ON FUNCTION tarantula.issue_recovery_material(bytea, text, bigint) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.recovery_actor_identity(text) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.recovery_material_console_status() TO tarantula_recovery;
