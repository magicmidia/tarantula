-- DEC-126 #4 (trilha L3): operations on equipment (collection, discovery, terminal, change) need an
-- explicit grant from EVERY role, the global administrator and the organization administrator
-- included. A grant therefore has to be holdable by an organization administrator (and by a global
-- administrator through a vinculo of its own), and it still dies with the vinculo or the role.
-- 0045 is frozen: this migration replaces what it needs in place (new trigger, new guard).

-- 1. "Does not survive": the grants of an active vinculo are revoked for good (cause
--    `membership_changed`) when the vinculo is revoked or its ROLE changes, for operators AND for
--    organization administrators. Reactivating or re-promoting later starts with no grants.
--    (0045 fired only when an operator vinculo stopped being an operator one.)
DROP TRIGGER memberships_revoke_operator_grants ON tarantula.memberships;
CREATE TRIGGER memberships_revoke_operator_grants
    AFTER UPDATE OF role, status ON tarantula.memberships
    FOR EACH ROW
    WHEN (OLD.status = 'active'
          AND OLD.role IN ('operator', 'organization_administrator')
          AND (NEW.role IS DISTINCT FROM OLD.role OR NEW.status <> 'active'))
    EXECUTE FUNCTION tarantula.revoke_operator_grants_of_lost_membership();

-- 2. Who may hold a grant, enforced by the table itself (the API checks the same, this keeps the
--    rule if another writer is ever added): an ACTIVE vinculo whose role is operator or
--    organization administrator in the SAME organization. Readers and strangers are refused
--    (a stranger is already refused by the composite foreign key). FOR SHARE: a concurrent
--    revocation of the vinculo waits for this insert, so its trigger then sees the new grant.
--    The same check repeats on every UPDATE that leaves the grant `active` (Revisão Sênior M1),
--    so nothing can make an active grant out of a holder that lost the right.
CREATE FUNCTION tarantula.operator_grants_holder_check() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.status <> 'active' THEN
        RETURN NEW;
    END IF;
    PERFORM 1
    FROM tarantula.memberships membership
    WHERE membership.organization_id = NEW.organization_id
        AND membership.user_id = NEW.user_id
        AND membership.status = 'active'
        AND membership.role IN ('operator', 'organization_administrator')
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'an operator grant needs an active operator or organization administrator vinculo'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
-- (Named so that it fires AFTER `operator_grants_freeze`: a change of holder or scope is still
-- reported as "immutable" first.)
CREATE TRIGGER operator_grants_holder_check
    BEFORE INSERT OR UPDATE ON tarantula.operator_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.operator_grants_holder_check();

-- 3. A revoked grant is revoked for good (Revisão Sênior M1). The runtime may update the
--    revocation columns (that is how an administrator revokes), so without this guard it could
--    clear them and revive the permission, even for a holder that lost the vinculo. Once
--    `revoked`, the status and the whole revocation record are immutable, for every login.
CREATE FUNCTION tarantula.operator_grants_guard_revocation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF OLD.status = 'revoked' AND (
        NEW.status IS DISTINCT FROM OLD.status
        OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
        OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by
        OR NEW.revoked_cause IS DISTINCT FROM OLD.revoked_cause
    ) THEN
        RAISE EXCEPTION 'a revoked operator grant cannot be changed or reactivated'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operator_grants_guard_revocation
    BEFORE UPDATE ON tarantula.operator_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.operator_grants_guard_revocation();

-- Trigger functions are never called directly (Revisão Sênior B7).
REVOKE ALL ON FUNCTION tarantula.operator_grants_holder_check() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.operator_grants_guard_revocation() FROM PUBLIC;
