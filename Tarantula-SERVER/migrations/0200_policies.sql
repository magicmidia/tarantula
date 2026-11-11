-- 04-T2 (DEC-019/129 P-40/P-47, DEC-015, CONTRATO-OND-04): policies, versioned.
--
--   * `policies` is the identity (organization, case-insensitive unique name, who created it) and is
--     never rewritten or deleted. The name is the identity: the document of every revision names the
--     very policy it belongs to (the trigger checks it), so a policy is not renamed in v1.
--   * `policy_revisions` is the history. A revision is born a DRAFT (at most one per policy, numbered
--     exactly the next one) and becomes PUBLISHED once; from then on the row is frozen by a trigger, for
--     the application role AND for the owner (`UPDATE`/`DELETE` are refused), and only a draft can be
--     removed (discarding an abandoned draft). `row_version` moves with every save of the draft and is
--     what the API turns into the ETag; the hash of the document is generated from its bytes, so it
--     cannot disagree with them. The mode and the rule count are DERIVED from the document by the
--     trigger, never taken from the caller.
--   * `policy_state` says whether the policy is active or retired (final) and which revision is the
--     current published one. Retiring stops new evaluation and keeps results and history.
--   * `policy_exceptions` exempt one asset (from one rule or from all) until an explicit instant, at
--     most 180 days ahead (provisional), counted by the central clock; revoking is the only change.
--   * The application role only READS these tables. Every write is a SECURITY DEFINER routine with a
--     fixed search_path that requires the organization context of the transaction (PTA20), an
--     administrator of that organization (or the global one) and an ACTIVE organization (PTA30: a
--     suspended organization changes no policy, for the global administrator either), and that takes one
--     advisory lock per policy so that two saves/publications of the same draft are serialized and the
--     second one recomputes its decision under the lock (PTA35 when the draft is no longer the one the
--     caller saw).
--   * The document is validated by the SERVER (Rust, `tarantula_contracts::policy`), the single owner of
--     the rules. The database keeps only what it can prove cheaply: it is JSON of this schema, of the
--     policy it belongs to, within the size ceiling.
--
-- Error codes of the routines (the API maps them): PTA20 context, PTA30 suspended organization, PTA31
-- no such policy (or exception) in the organization, PTA32 policy retired, PTA33 a draft already
-- exists, PTA34 no draft, PTA35 the draft changed since it was read, PTA36 no such published revision,
-- PTA37 the policy was never published, PTA38 the only revision cannot be discarded, PTA39 no such
-- asset, PTA40 the rule is not in the current revision; 42501 for everything the triggers refuse.

-- ---------------------------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.policies (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations (id),
    name text NOT NULL
        CHECK (char_length(name) BETWEEN 1 AND 80 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    created_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id)
);
CREATE UNIQUE INDEX policies_name_per_organization ON tarantula.policies (organization_id, lower(name));

CREATE TABLE tarantula.policy_revisions (
    organization_id text NOT NULL,
    policy_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    status text NOT NULL CHECK (status IN ('draft', 'published')),
    -- Of the draft: +1 with every save. Frozen with the revision once published.
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    canonical bytea NOT NULL CHECK (octet_length(canonical) BETWEEN 2 AND 262144),
    document_sha256 bytea GENERATED ALWAYS AS (sha256(canonical)) STORED,
    -- Derived from the document by the trigger (never written by a caller).
    mode text NOT NULL CHECK (mode IN ('alert', 'fix_with_approval', 'fix_automatically')),
    rule_count integer NOT NULL CHECK (rule_count BETWEEN 1 AND 200),
    -- Who created the draft or saved it last (the trigger sets it).
    author_id text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    published_by text REFERENCES tarantula.users (id),
    published_at timestamptz,
    PRIMARY KEY (policy_id, revision),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    CONSTRAINT policy_revisions_shape CHECK (
        (status = 'draft' AND published_by IS NULL AND published_at IS NULL)
        OR (status = 'published' AND published_by IS NOT NULL AND published_at IS NOT NULL))
);
-- At most one draft per policy.
CREATE UNIQUE INDEX policy_revisions_one_draft ON tarantula.policy_revisions (policy_id) WHERE status = 'draft';

CREATE TABLE tarantula.policy_state (
    policy_id text PRIMARY KEY,
    organization_id text NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
    -- The newest published revision; null until the first publication.
    current_revision bigint,
    retired_at timestamptz,
    retired_by text REFERENCES tarantula.users (id),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    FOREIGN KEY (policy_id, current_revision) REFERENCES tarantula.policy_revisions (policy_id, revision),
    CONSTRAINT policy_state_retirement CHECK (
        (status = 'active' AND retired_at IS NULL AND retired_by IS NULL)
        OR (status = 'retired' AND retired_at IS NOT NULL AND retired_by IS NOT NULL))
);
CREATE INDEX policy_state_by_organization ON tarantula.policy_state (organization_id, policy_id);

CREATE TABLE tarantula.policy_exceptions (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    policy_id text NOT NULL,
    -- Null = every rule of the policy.
    rule_id text CHECK (rule_id IS NULL OR rule_id ~ '^[a-z][a-z0-9_]{0,31}$'),
    -- No foreign key on purpose: the purge of an asset (0151/0171) must not be blocked by an exemption
    -- that only names it; the routine checks that the asset exists in the organization when it is given.
    asset_id text NOT NULL CHECK (char_length(asset_id) BETWEEN 1 AND 64),
    reason text NOT NULL
        CHECK (char_length(reason) BETWEEN 1 AND 300 AND reason = btrim(reason) AND reason !~ '[[:cntrl:]]'),
    -- Mandatory: an exemption without an end is not an exception.
    valid_until timestamptz NOT NULL,
    created_by text NOT NULL REFERENCES tarantula.users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    revoked_by text REFERENCES tarantula.users (id),
    FOREIGN KEY (organization_id, policy_id) REFERENCES tarantula.policies (organization_id, id),
    CONSTRAINT policy_exceptions_revocation CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE INDEX policy_exceptions_by_policy ON tarantula.policy_exceptions (organization_id, policy_id, id);
CREATE INDEX policy_exceptions_by_asset ON tarantula.policy_exceptions (policy_id, asset_id);

-- ---------------------------------------------------------------------------------------------
-- Triggers: the invariants hold for the owner too
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.policies_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'a policy is an identity: it is never rewritten or removed' USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER policies_frozen BEFORE UPDATE OR DELETE ON tarantula.policies
    FOR EACH ROW EXECUTE FUNCTION tarantula.policies_frozen();

CREATE FUNCTION tarantula.policy_revisions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    policy_row tarantula.policies%ROWTYPE;
    previous bigint;
    document jsonb;
    instant timestamptz := clock_timestamp();
    actor text := tarantula.current_user_id();
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status <> 'draft' THEN
            RAISE EXCEPTION 'a published revision is history and is never removed' USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;
    SELECT * INTO policy_row FROM tarantula.policies WHERE id = NEW.policy_id;
    IF NOT FOUND OR policy_row.organization_id <> NEW.organization_id THEN
        RAISE EXCEPTION 'the policy is not of this organization' USING ERRCODE = '23503';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.policy_state s WHERE s.policy_id = NEW.policy_id AND s.status = 'active') THEN
        RAISE EXCEPTION 'a retired policy takes no new revision' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.status <> 'draft' THEN
            RAISE EXCEPTION 'a published revision is frozen' USING ERRCODE = '42501';
        END IF;
        IF NEW.organization_id <> OLD.organization_id OR NEW.policy_id <> OLD.policy_id
            OR NEW.revision <> OLD.revision OR NEW.created_at <> OLD.created_at THEN
            RAISE EXCEPTION 'the identity of a revision never changes' USING ERRCODE = '42501';
        END IF;
        IF NEW.status = 'published' THEN
            -- Publishing is the draft exactly as it was last saved.
            IF NEW.canonical <> OLD.canonical OR NEW.row_version <> OLD.row_version THEN
                RAISE EXCEPTION 'publishing does not change the document' USING ERRCODE = '42501';
            END IF;
            IF actor IS NULL THEN
                RAISE EXCEPTION 'a publication names the person who made it' USING ERRCODE = '42501';
            END IF;
            NEW.published_by := actor;
            NEW.published_at := instant;
            NEW.author_id := OLD.author_id;
            RETURN NEW;
        END IF;
        IF NEW.row_version <> OLD.row_version + 1 THEN
            RAISE EXCEPTION 'a save of the draft is exactly the next row version' USING ERRCODE = '42501';
        END IF;
        NEW.published_by := NULL;
        NEW.published_at := NULL;
        NEW.updated_at := instant;
    ELSE
        IF NEW.status <> 'draft' THEN
            RAISE EXCEPTION 'a revision is born a draft' USING ERRCODE = '42501';
        END IF;
        SELECT COALESCE(max(r.revision), 0) INTO previous FROM tarantula.policy_revisions r WHERE r.policy_id = NEW.policy_id;
        IF NEW.revision <> previous + 1 THEN
            RAISE EXCEPTION 'a revision is exactly the next one (no regression, no gap)' USING ERRCODE = '42501';
        END IF;
        NEW.row_version := 1;
        NEW.published_by := NULL;
        NEW.published_at := NULL;
        NEW.created_at := instant;
        NEW.updated_at := instant;
    END IF;
    IF actor IS NULL THEN
        RAISE EXCEPTION 'a revision names the person who wrote it' USING ERRCODE = '42501';
    END IF;
    NEW.author_id := actor;
    -- What the database can prove about the document; the rest is the SERVER's (Rust).
    document := convert_from(NEW.canonical, 'UTF8')::jsonb;
    IF jsonb_typeof(document) <> 'object' OR document ->> 'schema' IS DISTINCT FROM 'tarantula.policy/v1' THEN
        RAISE EXCEPTION 'the document is not a policy of this schema' USING ERRCODE = '22023';
    END IF;
    IF document ->> 'name' IS DISTINCT FROM policy_row.name THEN
        RAISE EXCEPTION 'the document names another policy' USING ERRCODE = '22023';
    END IF;
    NEW.mode := document ->> 'mode';
    NEW.rule_count := jsonb_array_length(document -> 'rules');
    RETURN NEW;
END
$$;
CREATE TRIGGER policy_revisions_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.policy_revisions
    FOR EACH ROW EXECUTE FUNCTION tarantula.policy_revisions_guard();

CREATE FUNCTION tarantula.policy_state_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    instant timestamptz := clock_timestamp();
    newest bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'the state of a policy is never removed' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' OR NEW.current_revision IS NOT NULL THEN
            RAISE EXCEPTION 'a policy starts active and unpublished' USING ERRCODE = '42501';
        END IF;
        NEW.updated_at := instant;
        RETURN NEW;
    END IF;
    IF NEW.policy_id <> OLD.policy_id OR NEW.organization_id <> OLD.organization_id THEN
        RAISE EXCEPTION 'the identity of a policy never changes' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'retired' THEN
        RAISE EXCEPTION 'a retired policy is final' USING ERRCODE = '42501';
    END IF;
    IF NEW.status = 'retired' THEN
        IF NEW.current_revision IS DISTINCT FROM OLD.current_revision THEN
            RAISE EXCEPTION 'retiring does not publish' USING ERRCODE = '42501';
        END IF;
        IF tarantula.current_user_id() IS NULL THEN
            RAISE EXCEPTION 'a retirement names the person who made it' USING ERRCODE = '42501';
        END IF;
        NEW.retired_by := tarantula.current_user_id();
        NEW.retired_at := instant;
    ELSE
        -- The current revision only moves forward, to the newest published one.
        SELECT max(r.revision) INTO newest FROM tarantula.policy_revisions r
        WHERE r.policy_id = NEW.policy_id AND r.status = 'published';
        IF NEW.current_revision IS DISTINCT FROM newest
            OR (OLD.current_revision IS NOT NULL AND NEW.current_revision <= OLD.current_revision) THEN
            RAISE EXCEPTION 'the current revision is the newest published one and only moves forward' USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.updated_at := instant;
    RETURN NEW;
END
$$;
CREATE TRIGGER policy_state_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.policy_state
    FOR EACH ROW EXECUTE FUNCTION tarantula.policy_state_guard();

CREATE FUNCTION tarantula.policy_exceptions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    instant timestamptz := clock_timestamp();
    actor text := tarantula.current_user_id();
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'an exception is revoked, never removed' USING ERRCODE = '42501';
    END IF;
    IF actor IS NULL THEN
        RAISE EXCEPTION 'an exception names the person who made it' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NOT EXISTS (SELECT 1 FROM tarantula.policy_state s
                       WHERE s.policy_id = NEW.policy_id AND s.organization_id = NEW.organization_id AND s.status = 'active') THEN
            RAISE EXCEPTION 'an exception needs an active policy of the organization' USING ERRCODE = '42501';
        END IF;
        -- The end is mandatory, in the future and at most 180 days ahead (provisional).
        IF NEW.valid_until <= instant OR NEW.valid_until > instant + interval '180 days' THEN
            RAISE EXCEPTION 'the end of an exception is in the future and within 180 days' USING ERRCODE = '42501';
        END IF;
        NEW.created_by := actor;
        NEW.created_at := instant;
        NEW.revoked_at := NULL;
        NEW.revoked_by := NULL;
        RETURN NEW;
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
        OR NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id OR NEW.policy_id <> OLD.policy_id
        OR NEW.rule_id IS DISTINCT FROM OLD.rule_id OR NEW.asset_id <> OLD.asset_id OR NEW.reason <> OLD.reason
        OR NEW.valid_until <> OLD.valid_until OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'an exception changes only by being revoked, once' USING ERRCODE = '42501';
    END IF;
    NEW.revoked_by := actor;
    NEW.revoked_at := instant;
    RETURN NEW;
END
$$;
CREATE TRIGGER policy_exceptions_guard BEFORE INSERT OR UPDATE OR DELETE ON tarantula.policy_exceptions
    FOR EACH ROW EXECUTE FUNCTION tarantula.policy_exceptions_guard();

REVOKE ALL ON FUNCTION tarantula.policies_frozen() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_revisions_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_state_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_exceptions_guard() FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Row security (FORCE everywhere). Reading: any active member of an active organization, or the global
-- administrator. Writing: only the owner, which is what the routines below run as.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.policy_readable(target_organization_id text) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, tarantula AS $$
    SELECT tarantula.is_global_administrator()
        OR (
            target_organization_id = tarantula.current_organization_id()
            AND EXISTS (
                SELECT 1 FROM tarantula.organizations organization
                JOIN tarantula.memberships membership ON membership.organization_id = organization.id
                WHERE organization.id = target_organization_id
                    AND organization.status = 'active'
                    AND membership.user_id = tarantula.current_user_id()
                    AND membership.status = 'active'))
$$;
REVOKE ALL ON FUNCTION tarantula.policy_readable(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.policy_readable(text) TO tarantula_runtime;

ALTER TABLE tarantula.policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policies FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_state FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_exceptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.policy_exceptions FORCE ROW LEVEL SECURITY;

CREATE POLICY policies_read ON tarantula.policies FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY policy_revisions_read ON tarantula.policy_revisions FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY policy_state_read ON tarantula.policy_state FOR SELECT USING (tarantula.policy_readable(organization_id));
CREATE POLICY policy_exceptions_read ON tarantula.policy_exceptions FOR SELECT USING (tarantula.policy_readable(organization_id));

CREATE POLICY policies_owner_role ON tarantula.policies
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policies'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policies'::regclass));
CREATE POLICY policy_revisions_owner_role ON tarantula.policy_revisions
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_revisions'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_revisions'::regclass));
CREATE POLICY policy_state_owner_role ON tarantula.policy_state
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_state'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_state'::regclass));
CREATE POLICY policy_exceptions_owner_role ON tarantula.policy_exceptions
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_exceptions'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.policy_exceptions'::regclass));

REVOKE ALL ON tarantula.policies, tarantula.policy_revisions, tarantula.policy_state, tarantula.policy_exceptions
    FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.policies, tarantula.policy_revisions, tarantula.policy_state, tarantula.policy_exceptions
    TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Routines. Every write of the four tables goes through one of these.
-- ---------------------------------------------------------------------------------------------

-- The gate every routine passes first. Not granted to the application role: only the routines (the
-- owner) call it.
CREATE FUNCTION tarantula.policy_authorize(p_organization_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL OR NOT tarantula.is_organization_administrator(p_organization_id) THEN
        RAISE EXCEPTION 'only an administrator of the organization manages its policies' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = p_organization_id AND o.status = 'active') THEN
        RAISE EXCEPTION 'the organization is not active' USING ERRCODE = 'PTA30';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION tarantula.policy_authorize(text) FROM PUBLIC;

-- A new policy with its first draft (revision 1). The name is that of the document (the trigger of the
-- revision refuses a document that names another policy).
CREATE FUNCTION tarantula.policy_create(p_organization_id text, p_name text, p_canonical bytea) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    new_id text;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    INSERT INTO tarantula.policies (organization_id, name, created_by)
    VALUES (p_organization_id, p_name, tarantula.current_user_id())
    RETURNING id INTO new_id;
    INSERT INTO tarantula.policy_state (policy_id, organization_id) VALUES (new_id, p_organization_id);
    INSERT INTO tarantula.policy_revisions (organization_id, policy_id, revision, status, canonical)
    VALUES (p_organization_id, new_id, 1, 'draft', p_canonical);
    RETURN new_id;
END
$$;

-- Replaces the draft. `p_expected` is the row version the caller read: another save in between is PTA35.
CREATE FUNCTION tarantula.policy_draft_save(p_organization_id text, p_policy_id text, p_expected bigint, p_canonical bytea)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
    held bigint;
    saved bigint;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy:' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state s
    WHERE s.policy_id = p_policy_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    SELECT r.row_version INTO held FROM tarantula.policy_revisions r
    WHERE r.policy_id = p_policy_id AND r.status = 'draft' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the policy has no draft' USING ERRCODE = 'PTA34';
    END IF;
    IF held IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'the draft changed since it was read' USING ERRCODE = 'PTA35';
    END IF;
    UPDATE tarantula.policy_revisions SET canonical = p_canonical, row_version = held + 1
    WHERE policy_id = p_policy_id AND status = 'draft'
    RETURNING row_version INTO saved;
    RETURN saved;
END
$$;

-- A new draft from a PUBLISHED revision (restoring an old version: the old one is not touched).
CREATE FUNCTION tarantula.policy_draft_restore(p_organization_id text, p_policy_id text, p_from_revision bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
    source bytea;
    next_revision bigint;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy:' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state s
    WHERE s.policy_id = p_policy_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    IF EXISTS (SELECT 1 FROM tarantula.policy_revisions r WHERE r.policy_id = p_policy_id AND r.status = 'draft') THEN
        RAISE EXCEPTION 'the policy already has a draft' USING ERRCODE = 'PTA33';
    END IF;
    SELECT r.canonical INTO source FROM tarantula.policy_revisions r
    WHERE r.policy_id = p_policy_id AND r.revision = p_from_revision AND r.status = 'published';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such published revision' USING ERRCODE = 'PTA36';
    END IF;
    SELECT max(r.revision) + 1 INTO next_revision FROM tarantula.policy_revisions r WHERE r.policy_id = p_policy_id;
    INSERT INTO tarantula.policy_revisions (organization_id, policy_id, revision, status, canonical)
    VALUES (p_organization_id, p_policy_id, next_revision, 'draft', source);
    RETURN next_revision;
END
$$;

-- Discards the draft. The only revision of a policy that was never published stays (nothing else is
-- removable, and a policy without any revision would be a shell nobody can use).
CREATE FUNCTION tarantula.policy_draft_discard(p_organization_id text, p_policy_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy:' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state s
    WHERE s.policy_id = p_policy_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.policy_revisions r WHERE r.policy_id = p_policy_id AND r.status = 'draft') THEN
        RAISE EXCEPTION 'the policy has no draft' USING ERRCODE = 'PTA34';
    END IF;
    IF state_row.current_revision IS NULL THEN
        RAISE EXCEPTION 'the only revision of a policy that was never published is not discarded' USING ERRCODE = 'PTA38';
    END IF;
    DELETE FROM tarantula.policy_revisions WHERE policy_id = p_policy_id AND status = 'draft';
END
$$;

-- Publishes the draft the caller saw (`p_expected` is its row version, PTA35 otherwise). The revision
-- is the draft's number: the previous one plus one, without a gap.
CREATE FUNCTION tarantula.policy_publish(p_organization_id text, p_policy_id text, p_expected bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
    draft tarantula.policy_revisions%ROWTYPE;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy:' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state s
    WHERE s.policy_id = p_policy_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    SELECT * INTO draft FROM tarantula.policy_revisions r
    WHERE r.policy_id = p_policy_id AND r.status = 'draft' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the policy has no draft' USING ERRCODE = 'PTA34';
    END IF;
    IF draft.row_version IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'the draft changed since it was read' USING ERRCODE = 'PTA35';
    END IF;
    UPDATE tarantula.policy_revisions SET status = 'published'
    WHERE policy_id = p_policy_id AND revision = draft.revision;
    UPDATE tarantula.policy_state SET current_revision = draft.revision WHERE policy_id = p_policy_id;
    RETURN draft.revision;
END
$$;

-- Retires: no new evaluation, results and history stay. Final.
CREATE FUNCTION tarantula.policy_retire(p_organization_id text, p_policy_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy:' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state s
    WHERE s.policy_id = p_policy_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    UPDATE tarantula.policy_state SET status = 'retired' WHERE policy_id = p_policy_id;
END
$$;

CREATE FUNCTION tarantula.policy_exception_create(
    p_organization_id text, p_policy_id text, p_rule_id text, p_asset_id text, p_reason text, p_valid_until timestamptz
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
    current_document jsonb;
    new_id text;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy:' || p_policy_id, 0));
    SELECT * INTO state_row FROM tarantula.policy_state s
    WHERE s.policy_id = p_policy_id AND s.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such policy' USING ERRCODE = 'PTA31';
    END IF;
    IF state_row.status <> 'active' THEN
        RAISE EXCEPTION 'the policy is retired' USING ERRCODE = 'PTA32';
    END IF;
    IF state_row.current_revision IS NULL THEN
        RAISE EXCEPTION 'the policy was never published' USING ERRCODE = 'PTA37';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.assets a
                   WHERE a.organization_id = p_organization_id AND a.id = p_asset_id AND a.deleted_at IS NULL) THEN
        RAISE EXCEPTION 'no such asset in the organization' USING ERRCODE = 'PTA39';
    END IF;
    IF p_rule_id IS NOT NULL THEN
        SELECT convert_from(r.canonical, 'UTF8')::jsonb INTO current_document FROM tarantula.policy_revisions r
        WHERE r.policy_id = p_policy_id AND r.revision = state_row.current_revision;
        IF NOT jsonb_path_exists(current_document, '$.rules[*] ? (@.id == $id)', jsonb_build_object('id', p_rule_id)) THEN
            RAISE EXCEPTION 'the rule is not in the current revision' USING ERRCODE = 'PTA40';
        END IF;
    END IF;
    INSERT INTO tarantula.policy_exceptions (organization_id, policy_id, rule_id, asset_id, reason, valid_until, created_by)
    VALUES (p_organization_id, p_policy_id, p_rule_id, p_asset_id, p_reason, p_valid_until, tarantula.current_user_id())
    RETURNING id INTO new_id;
    RETURN new_id;
END
$$;

-- Revokes an exception; true when it was revoked now, false when it already was (idempotent). Allowed on
-- a retired policy too: taking an exemption away is never refused.
CREATE FUNCTION tarantula.policy_exception_revoke(p_organization_id text, p_policy_id text, p_exception_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    found_row tarantula.policy_exceptions%ROWTYPE;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('tarantula:policy:' || p_policy_id, 0));
    SELECT * INTO found_row FROM tarantula.policy_exceptions e
    WHERE e.id = p_exception_id AND e.policy_id = p_policy_id AND e.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such exception' USING ERRCODE = 'PTA31';
    END IF;
    IF found_row.revoked_at IS NOT NULL THEN
        RETURN false;
    END IF;
    UPDATE tarantula.policy_exceptions SET revoked_at = clock_timestamp() WHERE id = p_exception_id;
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION tarantula.policy_create(text, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_draft_save(text, text, bigint, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_draft_restore(text, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_draft_discard(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_publish(text, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_retire(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_exception_create(text, text, text, text, text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.policy_exception_revoke(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.policy_create(text, text, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_draft_save(text, text, bigint, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_draft_restore(text, text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_draft_discard(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_publish(text, text, bigint) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_retire(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_exception_create(text, text, text, text, text, timestamptz) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.policy_exception_revoke(text, text, text) TO tarantula_runtime;
