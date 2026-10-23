-- F4f/F4g / DEC-105. Denied console recovery attempts are audited (`account.recovery_denied`). The
-- recovery transaction rolls back on every refusal, so the event is written by a separate call
-- to this routine, which is the ONLY path allowed to write it:
--   * the INSERT policy below matches only the table-owner role, i.e. SECURITY DEFINER routines
--     owned by the migration role, never tarantula_runtime (same pattern as 0027);
--   * the routine accepts a closed list of static reason codes, and `details` has a closed list of
--     keys (reason, target_login, claimed_operator); the two free-text fields are kept only when
--     they match the login format of 0025, so request text, control/bidi characters, passwords and
--     TOTP codes can never be stored through it;
--   * `actor_user_id` means AUTHENTICATED operator: it is always NULL for `invalid_credentials` and
--     `not_global_admin` (nobody was authenticated); there the typed login is recorded as
--     `claimed_operator` instead (claimed, not proven).
CREATE POLICY audit_events_recovery_denied ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND action = 'account.recovery_denied'
        AND outcome = 'denied'
        AND organization_id IS NULL
    );

CREATE FUNCTION tarantula.record_recovery_denial(
    actor_id text, target_login text, denial_reason text, operator_login text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    unauthenticated boolean;
BEGIN
    IF denial_reason IS NULL OR denial_reason NOT IN (
        'invalid_credentials', 'not_global_admin', 'invalid_totp',
        'target_not_found', 'target_not_suspended', 'invalid_target_totp'
    ) THEN
        RAISE EXCEPTION 'unknown recovery denial reason' USING ERRCODE = '22023';
    END IF;
    unauthenticated := denial_reason IN ('invalid_credentials', 'not_global_admin');
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (
        CASE WHEN unauthenticated THEN NULL ELSE actor_id END,
        'account.recovery_denied', 'denied', gen_random_uuid()::text,
        jsonb_strip_nulls(jsonb_build_object(
            'reason', denial_reason,
            'target_login', CASE WHEN target_login ~ '^[a-z0-9][a-z0-9._-]{2,63}$' THEN target_login END,
            'claimed_operator', CASE WHEN unauthenticated AND operator_login ~ '^[a-z0-9][a-z0-9._-]{2,63}$' THEN operator_login END
        )));
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_recovery_denial(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_recovery_denial(text, text, text, text) TO tarantula_runtime;
