-- 04-T2, Senior review of 0200 (0200 is integrated and immutable: the fixes are here).
--
--   1. The ETag of a draft was its `row_version`, which started again at 1 with EVERY new draft: a
--      person who read draft 2 with ETag "1", while someone else published it and restored revision 1
--      (draft 3, row_version 1), could publish content nobody had shown them (ABA). The counter is now
--      per POLICY and monotonic: `policy_state.draft_seq` is the last value handed out; a new draft is
--      born with `draft_seq + 1`, every save is exactly the next value, and a discard keeps it. So two
--      drafts of one policy never share a row version, and a version that was read is never reused.
--   2. `TRUNCATE` skipped the row triggers: the four tables now refuse it (precedent 0070).
--   3. The publication branch of the trigger returned before the derived columns were settled: the
--      owner could publish with `mode='fix_automatically'` for a document that says `alert`. The mode,
--      the rule count and `updated_at` of a publication are now the ones of the draft being published
--      (they were derived from the document when it was saved). Whoever reads the mode (04-T3/T5) reads
--      the one of the DOCUMENT.
--   4. A suspended organization still refuses every policy mutation (PTA30), except what only REDUCES
--      what is in force and only for the global administrator: retiring a policy and revoking an
--      exception (`policy_authorize` with `p_reduces`).

-- ---------------------------------------------------------------------------------------------
-- 1. The monotonic draft counter
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.policy_state ADD COLUMN draft_seq bigint NOT NULL DEFAULT 0 CHECK (draft_seq >= 0);

-- Existing drafts keep their version; no new draft can reuse one that already existed. The guard is
-- off only for this statement (it refuses to touch a retired policy).
ALTER TABLE tarantula.policy_state DISABLE TRIGGER policy_state_guard;
UPDATE tarantula.policy_state s
SET draft_seq = COALESCE((SELECT max(r.row_version) FROM tarantula.policy_revisions r WHERE r.policy_id = s.policy_id), 0);
ALTER TABLE tarantula.policy_state ENABLE TRIGGER policy_state_guard;

CREATE OR REPLACE FUNCTION tarantula.policy_state_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    instant timestamptz := clock_timestamp();
    newest bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'the state of a policy is never removed' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' OR NEW.current_revision IS NOT NULL OR NEW.draft_seq <> 0 THEN
            RAISE EXCEPTION 'a policy starts active, unpublished and without a draft counter' USING ERRCODE = '42501';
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
    IF NEW.draft_seq <> OLD.draft_seq THEN
        -- The counter of the drafts only moves forward, one at a time, and nothing else moves with it.
        IF NEW.draft_seq <> OLD.draft_seq + 1 OR NEW.status <> OLD.status
            OR NEW.current_revision IS DISTINCT FROM OLD.current_revision
            OR NEW.retired_at IS DISTINCT FROM OLD.retired_at OR NEW.retired_by IS DISTINCT FROM OLD.retired_by THEN
            RAISE EXCEPTION 'the draft counter only moves forward by one' USING ERRCODE = '42501';
        END IF;
        NEW.updated_at := OLD.updated_at;
        RETURN NEW;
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

CREATE OR REPLACE FUNCTION tarantula.policy_revisions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    policy_row tarantula.policies%ROWTYPE;
    previous bigint;
    handed bigint;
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
            -- Publishing is the draft exactly as it was last saved: the document, the version and what was
            -- derived from the document when it was saved (the caller states none of it).
            IF NEW.canonical <> OLD.canonical OR NEW.row_version <> OLD.row_version THEN
                RAISE EXCEPTION 'publishing does not change the document' USING ERRCODE = '42501';
            END IF;
            IF actor IS NULL THEN
                RAISE EXCEPTION 'a publication names the person who made it' USING ERRCODE = '42501';
            END IF;
            NEW.published_by := actor;
            NEW.published_at := instant;
            NEW.author_id := OLD.author_id;
            NEW.mode := OLD.mode;
            NEW.rule_count := OLD.rule_count;
            NEW.updated_at := OLD.updated_at;
            RETURN NEW;
        END IF;
        IF NEW.row_version <> OLD.row_version + 1 THEN
            RAISE EXCEPTION 'a save of the draft is exactly the next row version' USING ERRCODE = '42501';
        END IF;
        -- The counter of the policy moves with the save (its guard refuses anything but +1).
        UPDATE tarantula.policy_state SET draft_seq = NEW.row_version WHERE policy_id = NEW.policy_id;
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
        -- A new draft takes the next value of the counter of the policy: a version already handed out
        -- (and possibly read by someone) is never handed out again.
        UPDATE tarantula.policy_state SET draft_seq = draft_seq + 1 WHERE policy_id = NEW.policy_id
        RETURNING draft_seq INTO handed;
        NEW.row_version := handed;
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

-- ---------------------------------------------------------------------------------------------
-- 2. No TRUNCATE
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.policy_refuse_truncate() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RAISE EXCEPTION 'policies, their history and their exceptions are never truncated' USING ERRCODE = '42501';
END
$$;
REVOKE ALL ON FUNCTION tarantula.policy_refuse_truncate() FROM PUBLIC;
CREATE TRIGGER policies_no_truncate BEFORE TRUNCATE ON tarantula.policies
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.policy_refuse_truncate();
CREATE TRIGGER policy_revisions_no_truncate BEFORE TRUNCATE ON tarantula.policy_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.policy_refuse_truncate();
CREATE TRIGGER policy_state_no_truncate BEFORE TRUNCATE ON tarantula.policy_state
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.policy_refuse_truncate();
CREATE TRIGGER policy_exceptions_no_truncate BEFORE TRUNCATE ON tarantula.policy_exceptions
    FOR EACH STATEMENT EXECUTE FUNCTION tarantula.policy_refuse_truncate();

-- ---------------------------------------------------------------------------------------------
-- 4. A suspended organization: only what reduces, only the global administrator
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.policy_authorize(p_organization_id text, p_reduces boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF tarantula.current_user_id() IS NULL OR NOT tarantula.is_organization_administrator(p_organization_id) THEN
        RAISE EXCEPTION 'only an administrator of the organization manages its policies' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.organizations o WHERE o.id = p_organization_id AND o.status = 'active')
        AND NOT (p_reduces AND tarantula.is_global_administrator()) THEN
        RAISE EXCEPTION 'the organization is not active' USING ERRCODE = 'PTA30';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION tarantula.policy_authorize(text, boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION tarantula.policy_retire(p_organization_id text, p_policy_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    state_row tarantula.policy_state%ROWTYPE;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id, true);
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

CREATE OR REPLACE FUNCTION tarantula.policy_exception_revoke(p_organization_id text, p_policy_id text, p_exception_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    found_row tarantula.policy_exceptions%ROWTYPE;
BEGIN
    PERFORM tarantula.policy_authorize(p_organization_id, true);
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
