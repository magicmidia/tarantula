-- 03-T16 (DEC-027, DEC-119, DEC-025, DEC-105): central retention of the configuration history.
--
-- A version leaves ONLY when the organization's policy says so and nothing shields it:
--
--   * the policy (`retention_policies`) is OFF unless an administrator turns it on, and no row means
--     off: nothing is ever deleted by default. It has an age (`max_age_days`, counted from the CENTRAL
--     confirmation `config_versions.created_at`, never from the observed instant, so a late
--     synchronization starts its clock when the SERVER confirmed it) and/or a number of versions
--     (`keep_versions`, the newest ones in history order). With BOTH, a version leaves only when its
--     age is exceeded AND it is outside the kept number (DEC-027).
--   * never deleted, whatever the policy: a protected version (`config_version_protections`), a
--     referenced one (`config_version_references`: a diff, a restore, a running job, a Git export),
--     and the current version of an asset that is not gone.
--   * a logically deleted asset whose restore window is over (`inventory_settings`, DEC-119) is
--     different: there is no live asset to keep a number of versions for, so only the AGE applies
--     (a policy with no age never empties it), its current version may leave once every other version
--     is leaving too, and when its history is empty everything that blocked `purge_deleted_assets`
--     goes with it (projection, facts, collections, artifacts, closed tickets).
--
-- The purge runs in phases, each of them restartable from what the database says:
--   1. `purge_config_history`: one transaction per call (bounded), per asset under the lock of
--      ingestion: collections, versions, and the artifacts that no surviving version and no recent
--      upload ticket needs become `purged` TOMBSTONES (the row stays, with the file still to remove);
--   2. the application removes the files of the tombstones (`ArtifactBackend::remove`, idempotent)
--      and `mark_artifact_files_removed` records that;
--   3. `finish_purged_artifacts` deletes the tombstones whose file is gone (with their tickets).
-- A crash between the phases loses nothing and exposes nothing: the tombstone is the pointer to the
-- file until the file is gone.
--
-- The AGENT's pending data is never here (it lives in the AGENT's SQLite until the SERVER confirms
-- it). An artifact is released only when no surviving version needs it, and not while a report may
-- still be on its way to use it: a ticket that handed it out again by deduplication (the AGENT then
-- released its own copy) in the last 40 days (30 of offline autonomy, DEC-014, plus the 7 of the
-- longest ticket) keeps it. An artifact no version ever referenced is NOT collected here (it could be
-- a synchronized backup whose report has not described it yet): that is a known limit.

-- ---------------------------------------------------------------------------------------------
-- Policy
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.retention_policies (
    organization_id text PRIMARY KEY REFERENCES tarantula.organizations(id),
    enabled boolean NOT NULL DEFAULT false,
    max_age_days integer CHECK (max_age_days IS NULL OR max_age_days BETWEEN 1 AND 36500),
    keep_versions integer CHECK (keep_versions IS NULL OR keep_versions BETWEEN 1 AND 1000000),
    -- Revision 1 is the virtual default (no row, disabled): the first write names 1 in If-Match and
    -- creates the row at 2.
    revision bigint NOT NULL DEFAULT 2 CHECK (revision > 1),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by text REFERENCES tarantula.users(id),
    CONSTRAINT retention_enabled_has_a_criterion CHECK (
        NOT enabled OR max_age_days IS NOT NULL OR keep_versions IS NOT NULL)
);

CREATE FUNCTION tarantula.retention_policies_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'the policy revision only advances by one' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER retention_policies_guard BEFORE UPDATE ON tarantula.retention_policies
    FOR EACH ROW EXECUTE FUNCTION tarantula.retention_policies_guard();

ALTER TABLE tarantula.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.retention_policies FORCE ROW LEVEL SECURITY;
-- Every member of an active organization reads it (knowing how long history lives is not a secret).
CREATE POLICY retention_policies_read ON tarantula.retention_policies FOR SELECT USING (
    tarantula.is_global_administrator()
    OR (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.organizations organization
            JOIN tarantula.memberships membership ON membership.organization_id = organization.id
            WHERE organization.id = retention_policies.organization_id
                AND organization.status = 'active'
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
        )
    )
);
-- The purge routines read it without a user (scheduler): the owner, never the runtime role.
CREATE POLICY retention_policies_owner_read ON tarantula.retention_policies FOR SELECT
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.retention_policies'::regclass));
CREATE POLICY retention_policies_insert ON tarantula.retention_policies FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY retention_policies_update ON tarantula.retention_policies FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.retention_policies FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT ON tarantula.retention_policies TO tarantula_runtime;
GRANT UPDATE (enabled, max_age_days, keep_versions, revision, updated_at, updated_by)
    ON tarantula.retention_policies TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Protection (explicit, by an administrator) and references (by the features that use a version)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.config_version_protections (
    organization_id text NOT NULL,
    version_id bytea NOT NULL,
    protected_by text NOT NULL REFERENCES tarantula.users(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, version_id),
    FOREIGN KEY (organization_id, version_id) REFERENCES tarantula.config_versions (organization_id, id)
);
ALTER TABLE tarantula.config_version_protections ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_version_protections FORCE ROW LEVEL SECURITY;
CREATE POLICY config_version_protections_read ON tarantula.config_version_protections FOR SELECT USING (
    organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());
CREATE POLICY config_version_protections_owner_read ON tarantula.config_version_protections FOR SELECT
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_version_protections'::regclass));
CREATE POLICY config_version_protections_insert ON tarantula.config_version_protections FOR INSERT
    WITH CHECK (tarantula.is_organization_administrator(organization_id)
        AND protected_by = tarantula.current_user_id());
CREATE POLICY config_version_protections_delete ON tarantula.config_version_protections FOR DELETE
    USING (tarantula.is_organization_administrator(organization_id));
REVOKE ALL ON tarantula.config_version_protections FROM PUBLIC, tarantula_runtime;
GRANT SELECT, INSERT, DELETE ON tarantula.config_version_protections TO tarantula_runtime;

-- What other features hold a version for. A reference without `expires_at` lasts until its holder
-- releases it; an expired one no longer shields (the holder chose the validity).
CREATE TABLE tarantula.config_version_references (
    organization_id text NOT NULL,
    version_id bytea NOT NULL,
    kind text NOT NULL CHECK (kind IN ('diff', 'restore', 'job', 'git_export')),
    ref_id text NOT NULL CHECK (char_length(ref_id) BETWEEN 1 AND 128 AND ref_id ~ '^[A-Za-z0-9._:-]+$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz,
    PRIMARY KEY (organization_id, version_id, kind, ref_id),
    FOREIGN KEY (organization_id, version_id) REFERENCES tarantula.config_versions (organization_id, id)
);
ALTER TABLE tarantula.config_version_references ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_version_references FORCE ROW LEVEL SECURITY;
CREATE POLICY config_version_references_owner_role ON tarantula.config_version_references
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_version_references'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_version_references'::regclass));
REVOKE ALL ON tarantula.config_version_references FROM PUBLIC, tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Artifact tombstones
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.config_artifacts
    ADD COLUMN purged_at timestamptz,
    ADD COLUMN file_removed_at timestamptz,
    ADD CONSTRAINT config_artifacts_purge_shape CHECK (
        (state = 'purged') = (purged_at IS NOT NULL) AND (file_removed_at IS NULL OR state = 'purged'));
CREATE INDEX config_artifacts_pending_files ON tarantula.config_artifacts (organization_id, purged_at)
    WHERE state = 'purged' AND file_removed_at IS NULL;
CREATE INDEX artifact_upload_tickets_by_committed_artifact
    ON tarantula.artifact_upload_tickets (committed_artifact_id) WHERE committed_artifact_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- The history leaves only inside the purge routines (they raise `tarantula.retention_purge`, a
-- transaction-local setting; the runtime role has no UPDATE/DELETE on these tables anyway)
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.config_versions_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF current_setting('tarantula.retention_purge', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'configuration history is immutable' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    -- The one rewrite retention may do: forget a predecessor that was purged.
    IF NEW.previous_version_id IS NOT NULL OR OLD.previous_version_id IS NULL
        OR (to_jsonb(NEW) - 'previous_version_id') <> (to_jsonb(OLD) - 'previous_version_id') THEN
        RAISE EXCEPTION 'configuration history is immutable' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
DROP TRIGGER config_versions_guard ON tarantula.config_versions;
CREATE TRIGGER config_versions_guard BEFORE UPDATE OR DELETE ON tarantula.config_versions
    FOR EACH ROW EXECUTE FUNCTION tarantula.config_versions_guard();

CREATE FUNCTION tarantula.config_collections_delete_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF current_setting('tarantula.retention_purge', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'configuration history is immutable' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER config_collections_delete_guard BEFORE DELETE ON tarantula.config_collections
    FOR EACH ROW EXECUTE FUNCTION tarantula.config_collections_delete_guard();

-- The projection still never goes backwards, except that the count of versions follows a purge.
CREATE OR REPLACE FUNCTION tarantula.asset_configuration_state_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.organization_id <> OLD.organization_id OR NEW.asset_id <> OLD.asset_id THEN
        RAISE EXCEPTION 'the identity of the configuration state is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.current_version_id IS NOT NULL AND (
        NEW.current_observed_at IS NULL
        OR (NEW.current_observed_at, NEW.current_sequence) < (OLD.current_observed_at, OLD.current_sequence)) THEN
        RAISE EXCEPTION 'the current configuration version never goes backwards' USING ERRCODE = '42501';
    END IF;
    IF NEW.next_sequence < OLD.next_sequence
        OR (NEW.versions_count < OLD.versions_count
            AND current_setting('tarantula.retention_purge', true) IS DISTINCT FROM 'on')
        OR (OLD.last_collected_at IS NOT NULL AND (NEW.last_collected_at IS NULL OR NEW.last_collected_at < OLD.last_collected_at))
        OR (OLD.last_attempt_at IS NOT NULL AND (NEW.last_attempt_at IS NULL OR NEW.last_attempt_at < OLD.last_attempt_at)) THEN
        RAISE EXCEPTION 'the configuration state only moves forward' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Audit: the system actions of the purge (no human actor) are written by the owner's routines
-- ---------------------------------------------------------------------------------------------

CREATE POLICY audit_events_retention_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND action IN ('retention.purged', 'retention.files_removed')
        AND outcome = 'completed'
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

-- ---------------------------------------------------------------------------------------------
-- The one decision: which versions are due. Used by the estimate and by the purge, so the estimate
-- is the effect. Errors: PTA20 the transaction's organization context is not the organization.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.retention_candidates(p_organization_id text, p_asset_id text DEFAULT NULL)
RETURNS TABLE (
    r_version_id bytea,
    r_asset_id text,
    r_logical_bytes bigint,
    r_created_at timestamptz,
    r_is_current boolean,
    r_asset_gone boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    policy tarantula.retention_policies%ROWTYPE;
    window_days integer;
    moment timestamptz := clock_timestamp();
    age_cutoff timestamptz;
    gone_cutoff timestamptz;
    prior_global text;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT * INTO policy FROM tarantula.retention_policies p
    WHERE p.organization_id = p_organization_id AND p.enabled;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT s.asset_purge_after_days INTO window_days FROM tarantula.inventory_settings s WHERE s.singleton;
    IF window_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    -- A fixed number of seconds: calendar days would shift with the session time zone.
    IF policy.max_age_days IS NOT NULL THEN
        age_cutoff := moment - make_interval(secs => policy.max_age_days::double precision * 86400);
    END IF;
    gone_cutoff := moment - make_interval(secs => window_days::double precision * 86400);

    -- `assets` admits a member acting as a user or the global administrator; the scheduler is neither.
    -- Raised for this one statement only and restored right after (the pattern of ingestion).
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    WITH history AS (
        SELECT v.id AS version_id, v.asset_id AS asset_id, v.logical_bytes AS logical_bytes,
            v.created_at AS created_at,
            -- History order: observed time, then arrival (the order of the read API).
            row_number() OVER (PARTITION BY v.asset_id ORDER BY v.observed_at DESC, v.sequence_number DESC) AS place,
            (asset.deleted_at IS NOT NULL AND asset.deleted_at <= gone_cutoff) AS asset_gone,
            COALESCE(state.current_version_id = v.id, false) AS is_current,
            (EXISTS (SELECT 1 FROM tarantula.config_version_protections shield
                     WHERE shield.organization_id = v.organization_id AND shield.version_id = v.id)
             OR EXISTS (SELECT 1 FROM tarantula.config_version_references held
                     WHERE held.organization_id = v.organization_id AND held.version_id = v.id
                         AND (held.expires_at IS NULL OR held.expires_at > moment))) AS shielded
        FROM tarantula.config_versions v
        JOIN tarantula.assets asset ON asset.organization_id = v.organization_id AND asset.id = v.asset_id
        LEFT JOIN tarantula.asset_configuration_state state
            ON state.organization_id = v.organization_id AND state.asset_id = v.asset_id
        WHERE v.organization_id = p_organization_id AND (p_asset_id IS NULL OR v.asset_id = p_asset_id)
    ), judged AS (
        SELECT h.*,
            (NOT h.shielded AND CASE
                WHEN h.asset_gone THEN policy.max_age_days IS NOT NULL AND h.created_at < age_cutoff
                -- With both criteria the version must have exceeded the age AND be outside the kept number.
                ELSE (policy.max_age_days IS NULL OR h.created_at < age_cutoff)
                    AND (policy.keep_versions IS NULL OR h.place > policy.keep_versions)
            END) AS due
        FROM history h
    ), whole AS (
        SELECT j.*, bool_and(j.due) OVER (PARTITION BY j.asset_id) AS asset_all_due FROM judged j
    )
    SELECT w.version_id, w.asset_id, w.logical_bytes, w.created_at, w.is_current, w.asset_gone
    FROM whole w
    -- The current version of a live asset is never due; that of a gone one only with the rest.
    WHERE w.due AND (NOT w.is_current OR (w.asset_gone AND w.asset_all_due));
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

CREATE FUNCTION tarantula.retention_estimate(p_organization_id text)
RETURNS TABLE (r_enabled boolean, r_versions bigint, r_logical_bytes bigint, r_assets bigint, r_pending_files bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    RETURN QUERY
    SELECT EXISTS (SELECT 1 FROM tarantula.retention_policies p WHERE p.organization_id = p_organization_id AND p.enabled),
        count(*)::bigint, COALESCE(sum(c.r_logical_bytes), 0)::bigint, count(DISTINCT c.r_asset_id)::bigint,
        (SELECT count(*) FROM tarantula.config_artifacts k
         WHERE k.organization_id = p_organization_id AND k.state = 'purged' AND k.file_removed_at IS NULL)::bigint
    FROM tarantula.retention_candidates(p_organization_id) c;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Artifacts of removed versions become tombstones (the file is removed in the next phase). One
-- advisory lock per artifact, the same key as the ticket issue and commit, so a concurrent upload of
-- the same content either finishes first (and then the artifact is needed) or waits.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.retention_release_artifacts(p_organization_id text, p_artifacts bytea[], p_asset_gone boolean)
RETURNS TABLE (r_count bigint, r_bytes bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    target bytea;
    stored tarantula.config_artifacts%ROWTYPE;
    moment timestamptz := clock_timestamp();
    released bigint := 0;
    released_bytes bigint := 0;
BEGIN
    FOR target IN SELECT DISTINCT x FROM unnest(COALESCE(p_artifacts, '{}')) AS x ORDER BY x LOOP
        SELECT * INTO stored FROM tarantula.config_artifacts k
        WHERE k.organization_id = p_organization_id AND k.id = target AND k.state = 'committed';
        CONTINUE WHEN NOT FOUND;
        PERFORM pg_advisory_xact_lock(hashtextextended(
            'artifact|' || stored.organization_id || '|' || COALESCE(stored.asset_id, '') || '|'
            || stored.representation || '|' || encode(stored.sha256, 'hex'), 0));
        -- Still needed by a version that stays.
        CONTINUE WHEN EXISTS (SELECT 1 FROM tarantula.config_versions v
            WHERE v.organization_id = stored.organization_id
                AND (v.raw_artifact_id = stored.id OR v.normalized_artifact_id = stored.id
                    OR v.sanitized_artifact_id = stored.id));
        -- Handed out again by a ticket recently (deduplication): a report may still be on its way to use
        -- it, and the AGENT that got the ticket has already released its own copy. The ticket that
        -- CREATED the artifact does not count (its report is the version we are removing). Not for a
        -- gone asset, which takes no report any more.
        CONTINUE WHEN NOT p_asset_gone AND EXISTS (SELECT 1 FROM tarantula.artifact_upload_tickets t
            WHERE t.committed_artifact_id = stored.id AND t.deduplicated
                AND t.committed_at > moment - make_interval(days => 40));
        UPDATE tarantula.config_artifacts SET state = 'purged', purged_at = moment WHERE id = stored.id;
        released := released + 1;
        released_bytes := released_bytes + stored.size_bytes;
    END LOOP;
    RETURN QUERY SELECT released, released_bytes;
END
$$;

-- What a gone asset leaves behind once its versions are gone: the collections (failures), the facts,
-- the projection and its artifacts. Called only by the purge, which has checked there is no version.
CREATE FUNCTION tarantula.retention_clean_gone_asset(p_organization_id text, p_asset_id text)
RETURNS TABLE (r_collections bigint, r_artifacts bigint, r_artifact_bytes bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    removed bigint;
    released record;
BEGIN
    DELETE FROM tarantula.config_collections c WHERE c.organization_id = p_organization_id AND c.asset_id = p_asset_id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    DELETE FROM tarantula.asset_facts f WHERE f.organization_id = p_organization_id AND f.asset_id = p_asset_id;
    DELETE FROM tarantula.asset_configuration_state s WHERE s.organization_id = p_organization_id AND s.asset_id = p_asset_id;
    SELECT a.r_count, a.r_bytes INTO released
    FROM tarantula.retention_release_artifacts(p_organization_id,
        (SELECT array_agg(k.id) FROM tarantula.config_artifacts k
         WHERE k.organization_id = p_organization_id AND k.asset_id = p_asset_id AND k.state = 'committed'),
        true) a;
    RETURN QUERY SELECT removed, released.r_count, released.r_bytes;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Phase 1: at most `p_max_versions` versions per call. Errors: PTA20 wrong organization context.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.purge_config_history(
    p_organization_id text,
    p_max_versions integer DEFAULT 200,
    p_origin text DEFAULT 'scheduled'
)
RETURNS TABLE (
    r_versions bigint,
    r_logical_bytes bigint,
    r_collections bigint,
    r_artifacts bigint,
    r_artifact_bytes bigint,
    r_assets bigint,
    r_more boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    policy tarantula.retention_policies%ROWTYPE;
    window_days integer;
    gone_cutoff timestamptz;
    prior_global text;
    remaining integer := p_max_versions;
    skipped boolean := false;
    picked record;
    doomed bytea[];
    touched bytea[];
    batch_gone boolean;
    asset_locked boolean;
    n_versions bigint;
    n_bytes bigint;
    n_collections bigint;
    rel_count bigint;
    rel_bytes bigint;
    cleaned record;
    total_versions bigint := 0;
    total_bytes bigint := 0;
    total_collections bigint := 0;
    total_artifacts bigint := 0;
    total_artifact_bytes bigint := 0;
    total_assets bigint := 0;
    gone_assets text[] := '{}';
    gone_asset text;
    pruned bigint := 0;
BEGIN
    IF p_organization_id IS NULL OR octet_length(convert_to(p_organization_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR p_max_versions IS NULL OR p_max_versions NOT BETWEEN 1 AND 1000
        OR p_origin IS NULL OR p_origin NOT IN ('scheduled', 'manual') THEN
        RAISE EXCEPTION 'invalid retention request' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT * INTO policy FROM tarantula.retention_policies p
    WHERE p.organization_id = p_organization_id AND p.enabled;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 0::bigint, 0::bigint, 0::bigint, 0::bigint, 0::bigint, 0::bigint, false;
        RETURN;
    END IF;
    SELECT s.asset_purge_after_days INTO window_days FROM tarantula.inventory_settings s WHERE s.singleton;
    IF window_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    gone_cutoff := clock_timestamp() - make_interval(secs => window_days::double precision * 86400);
    PERFORM set_config('tarantula.retention_purge', 'on', true);

    DELETE FROM tarantula.config_version_references r
    WHERE r.organization_id = p_organization_id AND r.expires_at IS NOT NULL AND r.expires_at <= clock_timestamp();

    -- The records of runs that found nothing new or failed describe no version of their own (an
    -- unchanged one points at a version that stays), so they leave by age alone, counted from the
    -- central confirmation. A policy with no age leaves them (they would otherwise grow for ever
    -- behind a device that never changes: an hourly collection is 8 760 rows a year).
    IF policy.max_age_days IS NOT NULL THEN
        WITH old AS (
            SELECT c.id FROM tarantula.config_collections c
            WHERE c.organization_id = p_organization_id AND c.outcome IN ('unchanged', 'failed')
                AND c.received_at < clock_timestamp() - make_interval(secs => policy.max_age_days::double precision * 86400)
                -- The newest record of an asset stays, so "the last collection" never disappears.
                AND EXISTS (SELECT 1 FROM tarantula.config_collections newer
                    WHERE newer.organization_id = c.organization_id AND newer.asset_id = c.asset_id
                        AND (newer.observed_at, newer.received_at, newer.id) > (c.observed_at, c.received_at, c.id))
            ORDER BY c.received_at, c.id LIMIT p_max_versions
            FOR UPDATE SKIP LOCKED
        ), gone AS (
            DELETE FROM tarantula.config_collections c USING old WHERE c.id = old.id RETURNING 1
        )
        SELECT count(*) INTO pruned FROM gone;
        IF pruned > 0 THEN
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'retention.purged', 'completed', gen_random_uuid()::text,
                jsonb_build_object('versions', 0, 'bytes', 0, 'collections', pruned, 'artifacts', 0,
                    'revision', policy.revision, 'origin', p_origin));
        END IF;
    END IF;
    total_collections := pruned;

    FOR picked IN
        SELECT c.r_asset_id AS asset_id, bool_or(c.r_asset_gone) AS gone
        FROM tarantula.retention_candidates(p_organization_id) c
        GROUP BY c.r_asset_id ORDER BY c.r_asset_id
    LOOP
        EXIT WHEN remaining <= 0;
        -- One writer per asset: the same lock ingestion takes.
        PERFORM 1 FROM tarantula.asset_configuration_state s
        WHERE s.organization_id = p_organization_id AND s.asset_id = picked.asset_id
        FOR UPDATE SKIP LOCKED;
        IF NOT FOUND THEN
            skipped := true;
            CONTINUE;
        END IF;
        IF picked.gone THEN
            -- A restore of the asset takes this lock too: it either finishes first (the asset is live
            -- again and the decision below sees that) or the asset is skipped.
            prior_global := current_setting('tarantula.global_administrator', true);
            PERFORM set_config('tarantula.global_administrator', 'true', true);
            PERFORM 1 FROM tarantula.assets a
            WHERE a.organization_id = p_organization_id AND a.id = picked.asset_id
            FOR NO KEY UPDATE SKIP LOCKED;
            asset_locked := FOUND;
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            IF NOT asset_locked THEN
                skipped := true;
                CONTINUE;
            END IF;
        END IF;
        -- A protection or a reference being added holds a share lock on the version: wait for it, so
        -- the decision below sees it (and one added after this point fails on the foreign key).
        PERFORM 1 FROM tarantula.config_versions v
        WHERE v.organization_id = p_organization_id AND v.asset_id = picked.asset_id
        FOR UPDATE;

        -- The decision again, under the locks. The current version sorts last, so a limit that cuts
        -- the list never takes it without the others.
        SELECT array_agg(d.r_version_id ORDER BY d.r_is_current, d.r_created_at, d.r_version_id),
            COALESCE(sum(d.r_logical_bytes), 0), COALESCE(bool_or(d.r_asset_gone), false)
        INTO doomed, n_bytes, batch_gone
        FROM (SELECT * FROM tarantula.retention_candidates(p_organization_id, picked.asset_id) c
              ORDER BY c.r_is_current, c.r_created_at, c.r_version_id LIMIT remaining) d;
        IF doomed IS NULL THEN
            CONTINUE;
        END IF;
        n_versions := cardinality(doomed);
        remaining := remaining - n_versions;

        SELECT array_agg(DISTINCT t.artifact) INTO touched FROM (
            SELECT v.raw_artifact_id AS artifact FROM tarantula.config_versions v
                WHERE v.organization_id = p_organization_id AND v.id = ANY(doomed)
            UNION SELECT v.normalized_artifact_id FROM tarantula.config_versions v
                WHERE v.organization_id = p_organization_id AND v.id = ANY(doomed)
            UNION SELECT v.sanitized_artifact_id FROM tarantula.config_versions v
                WHERE v.organization_id = p_organization_id AND v.id = ANY(doomed)) t;

        IF batch_gone THEN
            -- The projection points at its current version: it goes first.
            DELETE FROM tarantula.asset_configuration_state s
            WHERE s.organization_id = p_organization_id AND s.asset_id = picked.asset_id
                AND s.current_version_id = ANY(doomed);
        END IF;
        DELETE FROM tarantula.config_collections c
        WHERE c.organization_id = p_organization_id AND c.version_id = ANY(doomed);
        GET DIAGNOSTICS n_collections = ROW_COUNT;
        UPDATE tarantula.config_versions v SET previous_version_id = NULL
        WHERE v.organization_id = p_organization_id AND v.previous_version_id = ANY(doomed)
            AND NOT (v.id = ANY(doomed));
        DELETE FROM tarantula.config_versions v
        WHERE v.organization_id = p_organization_id AND v.id = ANY(doomed);
        UPDATE tarantula.asset_configuration_state s
        SET versions_count = GREATEST(s.versions_count - n_versions, 0)
        WHERE s.organization_id = p_organization_id AND s.asset_id = picked.asset_id;

        SELECT a.r_count, a.r_bytes INTO rel_count, rel_bytes
        FROM tarantula.retention_release_artifacts(p_organization_id, touched, batch_gone) a;
        IF batch_gone AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions v
            WHERE v.organization_id = p_organization_id AND v.asset_id = picked.asset_id) THEN
            SELECT c.r_collections, c.r_artifacts, c.r_artifact_bytes INTO cleaned
            FROM tarantula.retention_clean_gone_asset(p_organization_id, picked.asset_id) c;
            n_collections := n_collections + cleaned.r_collections;
            rel_count := rel_count + cleaned.r_artifacts;
            rel_bytes := rel_bytes + cleaned.r_artifact_bytes;
        END IF;

        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'retention.purged', 'completed', gen_random_uuid()::text,
            jsonb_build_object('asset_id', picked.asset_id, 'versions', n_versions, 'bytes', n_bytes,
                'collections', n_collections, 'artifacts', rel_count,
                'revision', policy.revision, 'origin', p_origin));
        total_versions := total_versions + n_versions;
        total_bytes := total_bytes + n_bytes;
        total_collections := total_collections + n_collections;
        total_artifacts := total_artifacts + rel_count;
        total_artifact_bytes := total_artifact_bytes + rel_bytes;
        total_assets := total_assets + 1;
    END LOOP;

    -- Gone assets (restore window over) with no version but with leftovers that block their purge.
    IF remaining > 0 THEN
        prior_global := current_setting('tarantula.global_administrator', true);
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        FOR picked IN
            SELECT asset.id AS asset_id
            FROM tarantula.assets asset
            WHERE asset.organization_id = p_organization_id AND asset.deleted_at IS NOT NULL
                AND asset.deleted_at <= gone_cutoff
                AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions v
                    WHERE v.organization_id = asset.organization_id AND v.asset_id = asset.id)
                AND (EXISTS (SELECT 1 FROM tarantula.asset_configuration_state s
                        WHERE s.organization_id = asset.organization_id AND s.asset_id = asset.id)
                    OR EXISTS (SELECT 1 FROM tarantula.config_collections c
                        WHERE c.organization_id = asset.organization_id AND c.asset_id = asset.id)
                    OR EXISTS (SELECT 1 FROM tarantula.asset_facts f
                        WHERE f.organization_id = asset.organization_id AND f.asset_id = asset.id)
                    OR EXISTS (SELECT 1 FROM tarantula.config_artifacts k
                        WHERE k.organization_id = asset.organization_id AND k.asset_id = asset.id
                            AND k.state = 'committed'))
            ORDER BY asset.deleted_at, asset.id
            LIMIT 50
            FOR NO KEY UPDATE OF asset SKIP LOCKED
        LOOP
            gone_assets := gone_assets || picked.asset_id;
        END LOOP;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        FOREACH gone_asset IN ARRAY gone_assets LOOP
            SELECT c.r_collections, c.r_artifacts, c.r_artifact_bytes INTO cleaned
            FROM tarantula.retention_clean_gone_asset(p_organization_id, gone_asset) c;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'retention.purged', 'completed', gen_random_uuid()::text,
                jsonb_build_object('asset_id', gone_asset, 'versions', 0, 'bytes', 0,
                    'collections', cleaned.r_collections, 'artifacts', cleaned.r_artifacts,
                    'revision', policy.revision, 'origin', p_origin));
            total_collections := total_collections + cleaned.r_collections;
            total_artifacts := total_artifacts + cleaned.r_artifacts;
            total_artifact_bytes := total_artifact_bytes + cleaned.r_artifact_bytes;
            total_assets := total_assets + 1;
        END LOOP;
    END IF;

    PERFORM set_config('tarantula.retention_purge', 'off', true);
    RETURN QUERY SELECT total_versions, total_bytes, total_collections, total_artifacts,
        total_artifact_bytes, total_assets, (remaining <= 0 OR skipped OR pruned >= p_max_versions);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Phase 2 bookkeeping: the files of the tombstones have been removed.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.mark_artifact_files_removed(p_organization_id text, p_artifact_ids bytea[])
RETURNS TABLE (r_files bigint, r_bytes bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    marked bigint;
    marked_bytes bigint;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    WITH done AS (
        UPDATE tarantula.config_artifacts k SET file_removed_at = clock_timestamp()
        WHERE k.organization_id = p_organization_id AND k.id = ANY(COALESCE(p_artifact_ids, '{}'))
            AND k.state = 'purged' AND k.file_removed_at IS NULL
        RETURNING k.size_bytes
    )
    SELECT count(*), COALESCE(sum(done.size_bytes), 0) INTO marked, marked_bytes FROM done;
    IF marked > 0 THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'retention.files_removed', 'completed', gen_random_uuid()::text,
            jsonb_build_object('files', marked, 'bytes', marked_bytes));
    END IF;
    RETURN QUERY SELECT marked, marked_bytes;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Phase 3: tombstones whose file is gone leave, with the tickets that point at them; and the closed
-- tickets of gone assets (they block `purge_deleted_assets`, 0151).
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.finish_purged_artifacts(p_organization_id text, p_limit integer DEFAULT 500)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    removed bigint;
    window_days integer;
    prior_global text;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 5000 THEN
        RAISE EXCEPTION 'invalid retention request' USING ERRCODE = '22023';
    END IF;
    WITH gone AS (
        SELECT k.id FROM tarantula.config_artifacts k
        WHERE k.organization_id = p_organization_id AND k.state = 'purged' AND k.file_removed_at IS NOT NULL
        ORDER BY k.purged_at, k.id LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    ), tickets AS (
        DELETE FROM tarantula.artifact_upload_tickets t
        WHERE t.organization_id = p_organization_id AND t.committed_artifact_id IN (SELECT id FROM gone)
    ), tombstones AS (
        DELETE FROM tarantula.config_artifacts k
        WHERE k.organization_id = p_organization_id AND k.id IN (SELECT id FROM gone)
        RETURNING 1
    )
    SELECT count(*) INTO removed FROM tombstones;

    SELECT s.asset_purge_after_days INTO window_days FROM tarantula.inventory_settings s WHERE s.singleton;
    IF window_days IS NOT NULL THEN
        prior_global := current_setting('tarantula.global_administrator', true);
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        DELETE FROM tarantula.artifact_upload_tickets t
        USING tarantula.assets asset
        WHERE t.organization_id = p_organization_id
            AND asset.organization_id = t.organization_id AND asset.id = t.asset_id
            AND asset.deleted_at IS NOT NULL
            AND asset.deleted_at <= clock_timestamp() - make_interval(secs => window_days::double precision * 86400)
            AND t.committed_artifact_id IS NULL
            AND (t.state <> 'issued' OR t.expires_at <= clock_timestamp());
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    END IF;
    RETURN removed;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- The scheduler asks which organizations have the policy on (active ones only: a suspended
-- organization is left as it is, DEC-067).
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.retention_enabled_organizations()
RETURNS TABLE (r_organization_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT p.organization_id FROM tarantula.retention_policies p
    JOIN tarantula.organizations organization ON organization.id = p.organization_id
    WHERE p.enabled AND organization.status = 'active'
    ORDER BY p.organization_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- ---------------------------------------------------------------------------------------------
-- References: the features that use a version (diff, restore, job, Git export) hold it while they do.
-- A hold on a version that retention is deleting fails on the foreign key (23503); one that wins
-- keeps the version.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION tarantula.hold_config_version(
    p_organization_id text, p_version_id bytea, p_kind text, p_ref_id text, p_ttl_seconds integer DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF p_organization_id IS NULL OR p_version_id IS NULL OR octet_length(p_version_id) <> 16
        OR p_kind IS NULL OR p_kind NOT IN ('diff', 'restore', 'job', 'git_export')
        OR p_ref_id IS NULL OR p_ref_id !~ '^[A-Za-z0-9._:-]{1,128}$'
        OR (p_ttl_seconds IS NOT NULL AND p_ttl_seconds NOT BETWEEN 1 AND 31536000) THEN
        RAISE EXCEPTION 'invalid version reference' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    INSERT INTO tarantula.config_version_references (organization_id, version_id, kind, ref_id, expires_at)
    VALUES (p_organization_id, p_version_id, p_kind, p_ref_id,
        CASE WHEN p_ttl_seconds IS NULL THEN NULL ELSE clock_timestamp() + make_interval(secs => p_ttl_seconds) END)
    ON CONFLICT (organization_id, version_id, kind, ref_id) DO UPDATE SET expires_at = EXCLUDED.expires_at;
END
$$;

CREATE FUNCTION tarantula.release_config_version(p_organization_id text, p_kind text, p_ref_id text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    released bigint;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    DELETE FROM tarantula.config_version_references r
    WHERE r.organization_id = p_organization_id AND r.kind = p_kind AND r.ref_id = p_ref_id;
    GET DIAGNOSTICS released = ROW_COUNT;
    RETURN released;
END
$$;

REVOKE ALL ON FUNCTION tarantula.retention_candidates(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.retention_estimate(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.retention_release_artifacts(text, bytea[], boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.retention_clean_gone_asset(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.purge_config_history(text, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.mark_artifact_files_removed(text, bytea[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.finish_purged_artifacts(text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.retention_enabled_organizations() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.hold_config_version(text, bytea, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.release_config_version(text, text, text) FROM PUBLIC;
-- The two helpers are internal to the purge (the owner calls them); the others are the application's.
GRANT EXECUTE ON FUNCTION tarantula.retention_estimate(text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.purge_config_history(text, integer, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.mark_artifact_files_removed(text, bytea[]) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.finish_purged_artifacts(text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.retention_enabled_organizations() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.hold_config_version(text, bytea, text, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.release_config_version(text, text, text) TO tarantula_runtime;
