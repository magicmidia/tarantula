-- F4c. With a non-superuser database owner (production) the owner is subject to the forced RLS of
-- `users`, so the first-administrator routines of 0003 could not see existing administrators:
-- bootstrap_status() reported "not completed" whenever bootstrap_state.completed_at was missing and
-- bootstrap_finish() checked for an existing administrator before raising its context. Both now
-- raise the global context for their whole body and restore the caller's context afterwards, like
-- the other definer routines. Signatures, grants and behavior are unchanged.
CREATE OR REPLACE FUNCTION tarantula.bootstrap_status()
RETURNS TABLE(completed boolean, failed_attempts integer, lock_remaining_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
BEGIN
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT state.completed_at IS NOT NULL OR EXISTS (
            SELECT 1 FROM tarantula.users account WHERE account.is_global_administrator
        ),
        CASE WHEN state.locked_until IS NOT NULL AND state.locked_until <= clock_timestamp()
            THEN 0 ELSE state.failed_attempts END,
        GREATEST(0, COALESCE(EXTRACT(epoch FROM state.locked_until - clock_timestamp())::integer, 0))
    FROM tarantula.bootstrap_state state WHERE state.singleton;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

CREATE OR REPLACE FUNCTION tarantula.bootstrap_finish(
    target_username text, target_email text, target_display_name text,
    target_password_hash text, target_totp_secret bytea, target_totp_step bigint
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    created_id text;
    prior_global text := current_setting('tarantula.global_administrator', true);
    prior_user text := current_setting('tarantula.user_id', true);
BEGIN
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
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    PERFORM set_config('tarantula.user_id', COALESCE(prior_user, ''), true);
    RETURN created_id;
END
$$;

-- Same byte-wise normalization as 0025 (the SERVER already normalizes before calling). The
-- normalized value is held in a variable: comparing the column to an expression that carries an
-- explicit COLLATE "C" would use that collation and could not use the unique index on
-- users.username (verified: Seq Scan on 25,000 rows), while a plain parameter does.
-- No EXCEPTION block: an error aborts the transaction (or rolls back the caller's savepoint), and
-- either way the transaction-local context set below is reverted with it.
CREATE OR REPLACE FUNCTION tarantula.user_membership_target(target_username text, target_organization_id text)
RETURNS TABLE(id text, username text, display_name text, status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    normalized text := lower(btrim(target_username) COLLATE "C");
BEGIN
    IF NOT tarantula.is_global_administrator() AND NOT EXISTS (
        SELECT 1 FROM tarantula.memberships membership
        WHERE membership.organization_id = target_organization_id
            AND membership.user_id = tarantula.current_user_id()
            AND membership.status = 'active'
            AND membership.role = 'organization_administrator'
    ) THEN
        RETURN;
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY SELECT account.id, account.username, account.display_name, account.status
        FROM tarantula.users account
        WHERE account.username = normalized
        LIMIT 1;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
