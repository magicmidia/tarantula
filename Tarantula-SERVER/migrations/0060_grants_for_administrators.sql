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
CREATE FUNCTION tarantula.operator_grants_check_holder() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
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
CREATE TRIGGER operator_grants_check_holder
    BEFORE INSERT ON tarantula.operator_grants
    FOR EACH ROW EXECUTE FUNCTION tarantula.operator_grants_check_holder();
