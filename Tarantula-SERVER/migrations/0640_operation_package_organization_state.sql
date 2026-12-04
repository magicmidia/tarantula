-- 04-T6/T7 follow-up (DEC-070/071/020/026): the signed operation package carries the STATE of the organization.
--
-- Until now a suspended organization got an EMPTY package (`operation_package_snapshot`, 0140) and the AGENT could not
-- tell "empty because suspended" from "asset removed": a write with `offline_ok` held by the AGENT was limited only by its
-- own validity (up to 45 days). The package body now has `organization_state` (field 25, signed). This routine is the
-- ONLY new read: it answers `active` or `suspended` for the organization of a package, for the CURRENT session of an
-- active AGENT identity bound to it (the same authority as the snapshot; NULL when it refuses). `operation_package_snapshot`
-- is NOT redefined (its last definition is 0140): the state is part of the content hash on the SERVER side, so suspending
-- (or reactivating) changes the hash and the next package of the AGENT is a NEW revision (the reissue mechanism, no new one).
-- A binding that is not active with the organization active keeps `active` (the package is empty and the AGENT refuses
-- by scope, as before).
CREATE FUNCTION tarantula.operation_package_organization_state(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text
)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    result text;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_session_epoch IS NULL
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64 THEN
        RAISE EXCEPTION 'invalid operation package request' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id)) THEN
        RETURN NULL;
    END IF;
    -- `organizations` is policy-bound to people; this routine is the authorized exception.
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT CASE WHEN organization.status = 'active' THEN 'active' ELSE 'suspended' END INTO result
    FROM tarantula.organizations organization WHERE organization.id = target_organization_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN result;
END
$$;
REVOKE ALL ON FUNCTION tarantula.operation_package_organization_state(bytea, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.operation_package_organization_state(bytea, bigint, text)
    TO tarantula_runtime;
