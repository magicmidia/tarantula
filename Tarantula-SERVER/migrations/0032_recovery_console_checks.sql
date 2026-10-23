-- DEC-097 phase 2b: two more read/audit routines for the recovery console login.
--   1. `recovery_material_is_active(S)`: "is the material I just showed the active one?". After a
--      lost answer the console asks exactly this, for the stored digest S of the material it
--      displayed (S is not a credential: it cannot be turned into the RM or into the bearer
--      digest). This replaces comparing revision/origin/creator, which another operation between
--      the commit and the question could make misleading.
--   2. `record_rotation_denial`: the audit of a failed authentication of the administrator who
--      rotates the material. The console authenticates that actor itself, so the database cannot
--      see the failure; the console reports it through this routine, in its own statement.
--      Closed reasons, no actor (nobody was authenticated), and `claimed_operator` is kept only
--      when it is a well-formed login (0025/0029).
-- Like 0030/0031: SECURITY DEFINER, fixed search_path, no PUBLIC or runtime EXECUTE.

CREATE FUNCTION tarantula.recovery_material_is_active(stored bytea)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1 FROM tarantula.recovery_material material
        WHERE material.digest = stored
            AND material.consumed_at IS NULL AND material.retired_at IS NULL
    )
$$;

CREATE FUNCTION tarantula.record_rotation_denial(claimed_operator text, denial_reason text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF denial_reason IS NULL OR denial_reason NOT IN (
        'rotation_invalid_credentials', 'rotation_invalid_totp'
    ) THEN
        RAISE EXCEPTION 'unknown rotation denial reason' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tarantula.audit_events(actor_user_id, action, outcome, correlation_id, details)
    VALUES (NULL, 'account.recovery_denied', 'denied', gen_random_uuid()::text,
        jsonb_strip_nulls(jsonb_build_object(
            'reason', denial_reason,
            'claimed_operator', CASE WHEN claimed_operator ~ '^[a-z0-9][a-z0-9._-]{2,63}$' THEN claimed_operator END
        )));
END
$$;

REVOKE ALL ON FUNCTION tarantula.recovery_material_is_active(bytea) FROM PUBLIC, tarantula_runtime;
REVOKE ALL ON FUNCTION tarantula.record_rotation_denial(text, text) FROM PUBLIC, tarantula_runtime;

-- The console login now runs exactly eight routines (a catalog test pins the set).
GRANT EXECUTE ON FUNCTION tarantula.recovery_material_is_active(bytea) TO tarantula_recovery;
GRANT EXECUTE ON FUNCTION tarantula.record_rotation_denial(text, text) TO tarantula_recovery;
