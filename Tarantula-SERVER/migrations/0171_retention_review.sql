-- 03-T16 review fixes over 0170 (which is integrated and immutable; everything here replaces
-- routines and tightens constraints in a new migration).
--
--   A1  `keep_versions` applies to a deleted asset too (DEC-027: a version leaves only when its age
--       is exceeded AND it is outside the kept number). What stays special is the CURRENT version of
--       an asset whose restore window is over: it leaves only when every other version leaves too.
--       A policy with a number never empties a history (the newest version is always inside it).
--   M1  A policy that makes the retention stricter takes effect only after a grace of 24 hours: while
--       it lasts a version is due only if it is due under BOTH the new policy and the last policy that
--       had been in force for the whole grace. `updated_at` is fixed by a BEFORE trigger (the runtime
--       cannot set it back) and every change of the policy is audited by an AFTER trigger in the
--       database, not by the application alone. A compromised runtime can still turn the policy on:
--       the grace and the audit are the mitigation (a maintenance role is a debt).
--   M2  `purge_deleted_assets` leaves the assets of a SUSPENDED organization alone (DEC-067).
--   M3  The kept number counts ARRIVAL order (`sequence_number`, the central confirmation), not the
--       observed instant: an AGENT with a wrong clock cannot push the version that really is the
--       newest out of the kept number.
--   M4  A report that finds the artifact it names already purged is a DEFINITIVE, visible failure
--       (`artifact_purged`), never a retry for ever: the purge leaves a short memory of what it
--       released (`config_artifact_purges`, the window of an AGENT that was offline).
--   M5  The decision looks only at the assets that can have a due version (the number of versions
--       above the kept number, or a version older than the age), the purge walks them by asset id and
--       locks only the versions it is about to delete (`FOR UPDATE SKIP LOCKED`: a protection or
--       reference being added makes the version wait for the next run instead of blocking it).
--   B2  The references of the versions about to be deleted are removed in the same statement batch
--       as the deletion, with one `moment` for the whole call.
--   B4  `r_more` says whether anything is left to do, exactly.
--   B5  `retention_clean_gone_asset` is bounded by a limit per call.

-- ---------------------------------------------------------------------------------------------
-- Constants (documented in one place each)
-- ---------------------------------------------------------------------------------------------

-- A stricter policy waits this long before it takes effect (M1).
CREATE FUNCTION tarantula.retention_policy_grace() RETURNS interval
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$ SELECT interval '24 hours' $$;

-- How long a report may still be on its way after its artifacts were uploaded: 30 days of offline
-- autonomy (DEC-014) plus the 7 of the longest ticket plus 3 of redelivery.
CREATE FUNCTION tarantula.retention_in_transit_window() RETURNS interval
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$ SELECT interval '40 days' $$;

-- ---------------------------------------------------------------------------------------------
-- M1: the policy remembers the last matured policy; its timestamp is the database's
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.retention_policies
    ADD COLUMN previous_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN previous_max_age_days integer CHECK (previous_max_age_days IS NULL OR previous_max_age_days BETWEEN 1 AND 36500),
    ADD COLUMN previous_keep_versions integer CHECK (previous_keep_versions IS NULL OR previous_keep_versions BETWEEN 1 AND 1000000);

CREATE FUNCTION tarantula.retention_policies_stamp() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
DECLARE
    -- clock_timestamp(), not now(): the latter is the start of the transaction, which the caller can
    -- hold open for a day to make the policy look old.
    moment timestamptz := clock_timestamp();
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- Before the first policy nothing was ever due.
        NEW.previous_enabled := false;
        NEW.previous_max_age_days := NULL;
        NEW.previous_keep_versions := NULL;
    ELSIF OLD.updated_at + tarantula.retention_policy_grace() <= moment THEN
        -- The policy being replaced was in force for the whole grace: it is the one to compare with.
        NEW.previous_enabled := OLD.enabled;
        NEW.previous_max_age_days := OLD.max_age_days;
        NEW.previous_keep_versions := OLD.keep_versions;
    ELSE
        -- Changed again inside the grace: the comparison stays with the last matured policy.
        NEW.previous_enabled := OLD.previous_enabled;
        NEW.previous_max_age_days := OLD.previous_max_age_days;
        NEW.previous_keep_versions := OLD.previous_keep_versions;
    END IF;
    NEW.updated_at := moment;
    RETURN NEW;
END
$$;
CREATE TRIGGER retention_policies_stamp BEFORE INSERT OR UPDATE ON tarantula.retention_policies
    FOR EACH ROW EXECUTE FUNCTION tarantula.retention_policies_stamp();

-- The application no longer names `updated_at` (the trigger does) nor the `previous_*` columns, and
-- a first insert cannot choose its revision.
REVOKE UPDATE (updated_at) ON tarantula.retention_policies FROM tarantula_runtime;
REVOKE INSERT ON tarantula.retention_policies FROM tarantula_runtime;
GRANT INSERT (organization_id, enabled, max_age_days, keep_versions, updated_by)
    ON tarantula.retention_policies TO tarantula_runtime;

-- Every change of the policy is audited by the database, whoever makes it (the actor is the user
-- recorded in `updated_by`).
CREATE POLICY audit_events_retention_policy_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        action = 'retention_policy.updated'
        AND outcome = 'completed'
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

CREATE FUNCTION tarantula.retention_policies_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NEW.updated_by, NEW.organization_id, 'retention_policy.updated', 'completed', gen_random_uuid()::text,
        jsonb_build_object('enabled', NEW.enabled, 'max_age_days', NEW.max_age_days,
            'keep_versions', NEW.keep_versions, 'revision', NEW.revision));
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION tarantula.retention_policies_audit() FROM PUBLIC;
CREATE TRIGGER retention_policies_audit AFTER INSERT OR UPDATE ON tarantula.retention_policies
    FOR EACH ROW EXECUTE FUNCTION tarantula.retention_policies_audit();

-- ---------------------------------------------------------------------------------------------
-- M4: what the purge released (the memory of a report that arrives too late)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.config_artifact_purges (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    representation text NOT NULL CHECK (representation IN ('raw', 'normalized', 'sanitized')),
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    purged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, asset_id, representation, sha256)
);
CREATE INDEX config_artifact_purges_by_age ON tarantula.config_artifact_purges (organization_id, purged_at);
ALTER TABLE tarantula.config_artifact_purges ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_artifact_purges FORCE ROW LEVEL SECURITY;
CREATE POLICY config_artifact_purges_owner_role ON tarantula.config_artifact_purges
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_artifact_purges'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_artifact_purges'::regclass));
REVOKE ALL ON tarantula.config_artifact_purges FROM PUBLIC, tarantula_runtime;

-- The ingestion routine of 0151 becomes the core; the routine the application calls wraps it. When
-- the core says an artifact is not committed (PTA23) and the purge had released it, the collection
-- is recorded as a FAILURE with the visible reason `artifact_purged` (the AGENT has no copy any more:
-- waiting could never help). Any other missing artifact stays retryable.
ALTER FUNCTION tarantula.ingest_config_collection(text, text, text, bytea, bytea, text, bigint, integer, text, bytea, bytea, bytea, bytea, jsonb)
    RENAME TO ingest_config_collection_core;
REVOKE ALL ON FUNCTION tarantula.ingest_config_collection_core(text, text, text, bytea, bytea, text, bigint, integer, text, bytea, bytea, bytea, bytea, jsonb)
    FROM PUBLIC, tarantula_runtime;

CREATE FUNCTION tarantula.ingest_config_collection(
    p_organization_id text,
    p_asset_id text,
    p_report_id text,
    p_report_sha256 bytea,
    p_agent_id bytea,
    p_job_id text,
    p_observed_unix bigint,
    p_duration_ms integer,
    p_error_code text,
    p_model_sha256 bytea,
    p_raw_sha256 bytea,
    p_normalized_sha256 bytea,
    p_sanitized_sha256 bytea,
    p_facts jsonb
)
RETURNS TABLE (
    r_collection_id bytea,
    r_outcome text,
    r_version_id bytea,
    r_sequence_number bigint,
    r_late boolean,
    r_replayed boolean,
    r_became_current boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    RETURN QUERY SELECT * FROM tarantula.ingest_config_collection_core(
        p_organization_id, p_asset_id, p_report_id, p_report_sha256, p_agent_id, p_job_id,
        p_observed_unix, p_duration_ms, p_error_code, p_model_sha256, p_raw_sha256,
        p_normalized_sha256, p_sanitized_sha256, p_facts);
EXCEPTION WHEN SQLSTATE 'PTA23' THEN
    -- Released by the purge, and not uploaded again since (a committed row of the same content wins).
    IF p_error_code IS NOT NULL OR NOT EXISTS (
        SELECT 1
        FROM (VALUES ('raw', p_raw_sha256), ('normalized', p_normalized_sha256), ('sanitized', p_sanitized_sha256))
            AS wanted(representation, content)
        WHERE EXISTS (SELECT 1 FROM tarantula.config_artifact_purges gone
                WHERE gone.organization_id = p_organization_id AND gone.asset_id = p_asset_id
                    AND gone.representation = wanted.representation AND gone.sha256 = wanted.content)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_artifacts kept
                WHERE kept.organization_id = p_organization_id AND kept.asset_id = p_asset_id
                    AND kept.representation = wanted.representation AND kept.sha256 = wanted.content
                    AND kept.state = 'committed')
    ) THEN
        RAISE;
    END IF;
    RETURN QUERY SELECT * FROM tarantula.ingest_config_collection_core(
        p_organization_id, p_asset_id, p_report_id, p_report_sha256, p_agent_id, p_job_id,
        p_observed_unix, p_duration_ms, 'artifact_purged', NULL, NULL, NULL, NULL, '{}'::jsonb);
END
$$;
REVOKE ALL ON FUNCTION tarantula.ingest_config_collection(text, text, text, bytea, bytea, text, bigint, integer, text, bytea, bytea, bytea, bytea, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.ingest_config_collection(text, text, text, bytea, bytea, text, bigint, integer, text, bytea, bytea, bytea, bytea, jsonb) TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- M2: purge of deleted assets, active organizations only
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.purge_deleted_assets(batch_size integer DEFAULT 500) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text := current_setting('tarantula.global_administrator', true);
    retention_days integer;
    cutoff timestamptz;
    candidate record;
    organizations text[] := '{}';
    assets text[] := '{}';
    purged bigint := 0;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid purge batch size' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT settings.asset_purge_after_days INTO retention_days
    FROM tarantula.inventory_settings settings WHERE settings.singleton;
    IF retention_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    -- A fixed number of seconds: calendar days would shift with the session time zone.
    cutoff := clock_timestamp() - make_interval(secs => retention_days::double precision * 86400);

    -- An asset with configuration history (collections, versions, projection, facts, artifacts or
    -- upload tickets) stays: those rows reference it without cascade and leave only by retention
    -- (03-T16). Skipping it keeps one such asset from failing the purge of every other one. The
    -- assets of a suspended organization stay too: it takes no destructive work (DEC-067).
    FOR candidate IN
        SELECT asset.organization_id, asset.id
        FROM tarantula.assets asset
        WHERE asset.deleted_at IS NOT NULL AND asset.deleted_at <= cutoff
            AND EXISTS (SELECT 1 FROM tarantula.organizations owner_organization
                WHERE owner_organization.id = asset.organization_id AND owner_organization.status = 'active')
            AND NOT EXISTS (SELECT 1 FROM tarantula.asset_configuration_state kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_collections kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.asset_facts kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_artifacts kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
            AND NOT EXISTS (SELECT 1 FROM tarantula.artifact_upload_tickets kept
                WHERE kept.organization_id = asset.organization_id AND kept.asset_id = asset.id)
        ORDER BY asset.deleted_at, asset.id
        LIMIT batch_size
        FOR UPDATE OF asset SKIP LOCKED
    LOOP
        organizations := organizations || candidate.organization_id;
        assets := assets || candidate.id;
    END LOOP;

    IF cardinality(assets) > 0 THEN
        DELETE FROM tarantula.agent_status_schedules schedule
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE schedule.organization_id = picked.organization_id AND schedule.asset_id = picked.asset_id;
        DELETE FROM tarantula.agent_asset_status_events status_event
        USING unnest(organizations, assets) AS picked(organization_id, asset_id)
        WHERE status_event.organization_id = picked.organization_id AND status_event.asset_id = picked.asset_id;
        WITH gone AS (
            DELETE FROM tarantula.assets asset
            USING unnest(organizations, assets) AS picked(organization_id, asset_id)
            WHERE asset.organization_id = picked.organization_id AND asset.id = picked.asset_id
                AND asset.deleted_at IS NOT NULL
            RETURNING asset.organization_id, asset.id, asset.deleted_at
        ), audited AS (
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            SELECT NULL, gone.organization_id, 'asset.purged', 'completed', gen_random_uuid()::text,
                   jsonb_build_object('asset_id', gone.id,
                                      'deleted_at_unix_seconds', floor(extract(epoch FROM gone.deleted_at))::bigint,
                                      'retention_days', retention_days)
            FROM gone
            RETURNING 1
        )
        SELECT count(*) INTO purged FROM gone;
    END IF;

    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    RETURN purged;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- M5: the assets that can have a due version, by asset id. A NECESSARY condition only: the
-- decision itself is `retention_candidates`.
-- ---------------------------------------------------------------------------------------------

CREATE INDEX config_versions_by_asset_age ON tarantula.config_versions (organization_id, asset_id, created_at);

CREATE FUNCTION tarantula.retention_candidate_assets(
    p_organization_id text,
    p_after text DEFAULT NULL,
    p_limit integer DEFAULT NULL,
    p_asset_id text DEFAULT NULL
)
RETURNS TABLE (r_asset_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    policy tarantula.retention_policies%ROWTYPE;
    moment timestamptz := clock_timestamp();
    age_cutoff timestamptz;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT * INTO policy FROM tarantula.retention_policies p
    WHERE p.organization_id = p_organization_id AND p.enabled;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- Inside the grace a policy that follows a disabled one removes nothing yet (M1).
    IF policy.updated_at + tarantula.retention_policy_grace() > moment AND NOT policy.previous_enabled THEN
        RETURN;
    END IF;
    IF policy.max_age_days IS NOT NULL THEN
        age_cutoff := moment - make_interval(secs => policy.max_age_days::double precision * 86400);
    END IF;
    RETURN QUERY
    SELECT s.asset_id
    FROM tarantula.asset_configuration_state s
    WHERE s.organization_id = p_organization_id
        AND (p_after IS NULL OR s.asset_id > p_after)
        AND (p_asset_id IS NULL OR s.asset_id = p_asset_id)
        -- A number of versions: an asset with no more than that has nothing outside it.
        AND (policy.keep_versions IS NULL OR s.versions_count > policy.keep_versions)
        -- An age: an asset with no version older than the cutoff has nothing past it.
        AND (policy.max_age_days IS NULL OR EXISTS (
            SELECT 1 FROM tarantula.config_versions old_version
            WHERE old_version.organization_id = s.organization_id AND old_version.asset_id = s.asset_id
                AND old_version.created_at < age_cutoff))
    ORDER BY s.asset_id
    LIMIT p_limit;
END
$$;
REVOKE ALL ON FUNCTION tarantula.retention_candidate_assets(text, text, integer, text) FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- The one decision (A1, M1, M3, M5). Errors: PTA20 the transaction's organization context is not
-- the organization.
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.retention_candidates(p_organization_id text, p_asset_id text DEFAULT NULL)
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
    probation boolean;
    age_cutoff timestamptz;
    previous_age_cutoff timestamptz;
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
    -- M1: while a change of the policy is younger than the grace, a version is due only if it is due
    -- under the new policy AND under the last policy that was in force for the whole grace (which
    -- may be "disabled": then nothing is due). A looser policy loses nothing by this: what it
    -- removes, the previous one removed already.
    probation := policy.updated_at + tarantula.retention_policy_grace() > moment;
    IF probation AND NOT policy.previous_enabled THEN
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
    IF probation AND policy.previous_max_age_days IS NOT NULL THEN
        previous_age_cutoff := moment - make_interval(secs => policy.previous_max_age_days::double precision * 86400);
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
            -- The kept number counts ARRIVAL order (M3): the order the SERVER confirmed the versions,
            -- which a device with a wrong clock cannot change.
            row_number() OVER (PARTITION BY v.asset_id ORDER BY v.sequence_number DESC) AS place,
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
        WHERE v.organization_id = p_organization_id
            AND v.asset_id IN (SELECT a.r_asset_id FROM tarantula.retention_candidate_assets(p_organization_id, NULL, NULL, p_asset_id) a)
    ), judged AS (
        -- DEC-027, for a live and a deleted asset alike (A1): with both criteria a version leaves only
        -- when its age is exceeded AND it is outside the kept number.
        SELECT h.*,
            (NOT h.shielded
                AND (policy.max_age_days IS NULL OR h.created_at < age_cutoff)
                AND (policy.keep_versions IS NULL OR h.place > policy.keep_versions)
                AND (NOT probation OR (
                    (policy.previous_max_age_days IS NULL OR h.created_at < previous_age_cutoff)
                    AND (policy.previous_keep_versions IS NULL OR h.place > policy.previous_keep_versions)))
            ) AS due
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

-- ---------------------------------------------------------------------------------------------
-- Artifacts of removed versions become tombstones (as in 0170) and the purge remembers them (M4).
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.retention_release_artifacts(p_organization_id text, p_artifacts bytea[], p_asset_gone boolean)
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
                AND t.committed_at > moment - tarantula.retention_in_transit_window());
        UPDATE tarantula.config_artifacts SET state = 'purged', purged_at = moment WHERE id = stored.id;
        -- A report that still names this content finds a clear answer (`artifact_purged`) instead of
        -- waiting for an upload that will never come. A gone asset takes no report.
        IF NOT p_asset_gone AND stored.asset_id IS NOT NULL THEN
            INSERT INTO tarantula.config_artifact_purges (organization_id, asset_id, representation, sha256, purged_at)
            VALUES (stored.organization_id, stored.asset_id, stored.representation, stored.sha256, moment)
            ON CONFLICT (organization_id, asset_id, representation, sha256) DO UPDATE SET purged_at = EXCLUDED.purged_at;
        END IF;
        released := released + 1;
        released_bytes := released_bytes + stored.size_bytes;
    END LOOP;
    RETURN QUERY SELECT released, released_bytes;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- What a gone asset leaves behind once its versions are gone (B5: bounded per call). Returns what
-- this call removed and whether the asset is clean now; the caller continues from the database.
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION tarantula.retention_clean_gone_asset(text, text);
CREATE FUNCTION tarantula.retention_clean_gone_asset(p_organization_id text, p_asset_id text, p_limit integer)
RETURNS TABLE (r_collections bigint, r_artifacts bigint, r_artifact_bytes bigint, r_done boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    removed bigint;
    released record;
    batch bytea[];
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid retention request' USING ERRCODE = '22023';
    END IF;
    WITH old AS (
        SELECT c.id FROM tarantula.config_collections c
        WHERE c.organization_id = p_organization_id AND c.asset_id = p_asset_id
        ORDER BY c.id LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    )
    DELETE FROM tarantula.config_collections c USING old WHERE c.id = old.id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    IF EXISTS (SELECT 1 FROM tarantula.config_collections c
            WHERE c.organization_id = p_organization_id AND c.asset_id = p_asset_id) THEN
        RETURN QUERY SELECT removed, 0::bigint, 0::bigint, false;
        RETURN;
    END IF;
    DELETE FROM tarantula.asset_facts f WHERE f.organization_id = p_organization_id AND f.asset_id = p_asset_id;
    DELETE FROM tarantula.asset_configuration_state s WHERE s.organization_id = p_organization_id AND s.asset_id = p_asset_id;
    SELECT array_agg(k.id) INTO batch FROM (
        SELECT a.id FROM tarantula.config_artifacts a
        WHERE a.organization_id = p_organization_id AND a.asset_id = p_asset_id AND a.state = 'committed'
        ORDER BY a.id LIMIT p_limit) k;
    SELECT a.r_count, a.r_bytes INTO released
    FROM tarantula.retention_release_artifacts(p_organization_id, batch, true) a;
    RETURN QUERY SELECT removed, released.r_count, released.r_bytes,
        NOT EXISTS (SELECT 1 FROM tarantula.config_artifacts a
            WHERE a.organization_id = p_organization_id AND a.asset_id = p_asset_id AND a.state = 'committed');
END
$$;
REVOKE ALL ON FUNCTION tarantula.retention_clean_gone_asset(text, text, integer) FROM PUBLIC;

-- Gone assets (restore window over) with no version but with leftovers that block their purge.
CREATE FUNCTION tarantula.retention_gone_leftovers(p_organization_id text, p_limit integer)
RETURNS TABLE (r_asset_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    window_days integer;
    gone_cutoff timestamptz;
    prior_global text;
BEGIN
    IF p_organization_id IS NULL OR tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT s.asset_purge_after_days INTO window_days FROM tarantula.inventory_settings s WHERE s.singleton;
    IF window_days IS NULL THEN
        RAISE EXCEPTION 'inventory settings are missing' USING ERRCODE = '55000';
    END IF;
    gone_cutoff := clock_timestamp() - make_interval(secs => window_days::double precision * 86400);
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT asset.id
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
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
REVOKE ALL ON FUNCTION tarantula.retention_gone_leftovers(text, integer) FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Phase 1 (A1, B2, B4, B5, M1, M3, M5): at most `p_max_versions` versions (and the same number of
-- leftovers of gone assets) per call. Errors: PTA20 wrong organization context.
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION tarantula.purge_config_history(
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
    moment timestamptz := clock_timestamp();
    gone_cutoff timestamptz;
    probation boolean;
    collection_age integer;
    prior_global text;
    remaining integer := p_max_versions;
    more boolean := false;
    next_asset text;
    cursor_asset text := NULL;
    asset_is_gone boolean;
    asset_locked boolean;
    candidate record;
    tentative bytea[];
    locked bytea[];
    doomed bytea[];
    blocked boolean;
    batch_gone boolean;
    touched bytea[];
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
    leftovers text[];
    leftover text;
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
    gone_cutoff := moment - make_interval(secs => window_days::double precision * 86400);
    -- M1 for the records of runs that found nothing new: they leave by the age of the policy, and
    -- inside the grace only by the larger of the two ages (none if either has no age).
    probation := policy.updated_at + tarantula.retention_policy_grace() > moment;
    collection_age := CASE
        WHEN NOT probation THEN policy.max_age_days
        WHEN policy.max_age_days IS NULL OR NOT policy.previous_enabled OR policy.previous_max_age_days IS NULL THEN NULL
        ELSE GREATEST(policy.max_age_days, policy.previous_max_age_days) END;
    PERFORM set_config('tarantula.retention_purge', 'on', true);

    DELETE FROM tarantula.config_artifact_purges m
    WHERE m.organization_id = p_organization_id AND m.purged_at < moment - tarantula.retention_in_transit_window();

    -- The records of runs that found nothing new or failed describe no version of their own (an
    -- unchanged one points at a version that stays), so they leave by age alone, counted from the
    -- central confirmation. A policy with no age leaves them (they would otherwise grow for ever
    -- behind a device that never changes: an hourly collection is 8 760 rows a year).
    IF collection_age IS NOT NULL THEN
        WITH old AS (
            SELECT c.id FROM tarantula.config_collections c
            WHERE c.organization_id = p_organization_id AND c.outcome IN ('unchanged', 'failed')
                AND c.received_at < moment - make_interval(secs => collection_age::double precision * 86400)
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
    IF pruned >= p_max_versions THEN
        more := true;
    END IF;

    -- The assets that can have a due version, by asset id (M5).
    LOOP
        SELECT a.r_asset_id INTO next_asset
        FROM tarantula.retention_candidate_assets(p_organization_id, cursor_asset, 1) a;
        EXIT WHEN next_asset IS NULL;
        IF remaining <= 0 THEN
            more := true;
            EXIT;
        END IF;
        cursor_asset := next_asset;
        -- One writer per asset: the same lock ingestion takes.
        PERFORM 1 FROM tarantula.asset_configuration_state s
        WHERE s.organization_id = p_organization_id AND s.asset_id = next_asset
        FOR UPDATE SKIP LOCKED;
        IF NOT FOUND THEN
            more := true;
            CONTINUE;
        END IF;
        -- A restore of a gone asset takes the row of the asset: it either finishes first (the asset
        -- is live again and the decision below sees that) or the asset is left for the next run.
        prior_global := current_setting('tarantula.global_administrator', true);
        PERFORM set_config('tarantula.global_administrator', 'true', true);
        SELECT COALESCE(a.deleted_at IS NOT NULL AND a.deleted_at <= gone_cutoff, false) INTO asset_is_gone
        FROM tarantula.assets a
        WHERE a.organization_id = p_organization_id AND a.id = next_asset;
        asset_locked := true;
        IF asset_is_gone THEN
            PERFORM 1 FROM tarantula.assets a
            WHERE a.organization_id = p_organization_id AND a.id = next_asset
            FOR NO KEY UPDATE SKIP LOCKED;
            asset_locked := FOUND;
        END IF;
        PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
        IF NOT asset_locked THEN
            more := true;
            CONTINUE;
        END IF;

        -- Lock only the versions about to go. One being protected or referenced right now holds a
        -- share lock on it (the foreign key): it is skipped and left for the next run, never waited
        -- for; one protected after this point fails on the foreign key when the delete wins.
        SELECT array_agg(c.r_version_id) INTO tentative
        FROM tarantula.retention_candidates(p_organization_id, next_asset) c;
        IF tentative IS NULL THEN
            CONTINUE;
        END IF;
        SELECT array_agg(l.id) INTO locked FROM (
            SELECT v.id FROM tarantula.config_versions v
            WHERE v.organization_id = p_organization_id AND v.asset_id = next_asset AND v.id = ANY(tentative)
            ORDER BY v.id
            FOR UPDATE SKIP LOCKED) l;

        -- The decision again, under the locks, over what is held. The current version sorts last, so
        -- neither the limit nor a skipped version lets it go without the others.
        doomed := '{}';
        n_bytes := 0;
        blocked := false;
        batch_gone := false;
        FOR candidate IN
            SELECT c.* FROM tarantula.retention_candidates(p_organization_id, next_asset) c
            ORDER BY c.r_is_current, c.r_created_at, c.r_version_id
        LOOP
            IF NOT (candidate.r_version_id = ANY(COALESCE(locked, '{}'::bytea[]))) THEN
                blocked := true;
                CONTINUE;
            END IF;
            IF candidate.r_is_current AND blocked THEN
                CONTINUE;
            END IF;
            IF cardinality(doomed) >= remaining THEN
                more := true;
                EXIT;
            END IF;
            doomed := doomed || candidate.r_version_id;
            n_bytes := n_bytes + candidate.r_logical_bytes;
            batch_gone := batch_gone OR candidate.r_asset_gone;
        END LOOP;
        IF blocked THEN
            more := true;
        END IF;
        IF cardinality(doomed) = 0 THEN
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
            WHERE s.organization_id = p_organization_id AND s.asset_id = next_asset
                AND s.current_version_id = ANY(doomed);
        END IF;
        DELETE FROM tarantula.config_collections c
        WHERE c.organization_id = p_organization_id AND c.version_id = ANY(doomed);
        GET DIAGNOSTICS n_collections = ROW_COUNT;
        -- B2: a reference that ran out is no shield but still points at the version (foreign key).
        DELETE FROM tarantula.config_version_references r
        WHERE r.organization_id = p_organization_id AND r.version_id = ANY(doomed);
        UPDATE tarantula.config_versions v SET previous_version_id = NULL
        WHERE v.organization_id = p_organization_id AND v.previous_version_id = ANY(doomed)
            AND NOT (v.id = ANY(doomed));
        DELETE FROM tarantula.config_versions v
        WHERE v.organization_id = p_organization_id AND v.id = ANY(doomed);
        UPDATE tarantula.asset_configuration_state s
        SET versions_count = GREATEST(s.versions_count - n_versions, 0)
        WHERE s.organization_id = p_organization_id AND s.asset_id = next_asset;

        SELECT a.r_count, a.r_bytes INTO rel_count, rel_bytes
        FROM tarantula.retention_release_artifacts(p_organization_id, touched, batch_gone) a;
        IF batch_gone AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions v
            WHERE v.organization_id = p_organization_id AND v.asset_id = next_asset) THEN
            SELECT c.r_collections, c.r_artifacts, c.r_artifact_bytes, c.r_done INTO cleaned
            FROM tarantula.retention_clean_gone_asset(p_organization_id, next_asset, GREATEST(remaining, 1)) c;
            n_collections := n_collections + cleaned.r_collections;
            rel_count := rel_count + cleaned.r_artifacts;
            rel_bytes := rel_bytes + cleaned.r_artifact_bytes;
            remaining := remaining - (cleaned.r_collections + cleaned.r_artifacts);
            IF NOT cleaned.r_done THEN
                more := true;
            END IF;
        END IF;

        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'retention.purged', 'completed', gen_random_uuid()::text,
            jsonb_build_object('asset_id', next_asset, 'versions', n_versions, 'bytes', n_bytes,
                'collections', n_collections, 'artifacts', rel_count,
                'revision', policy.revision, 'origin', p_origin));
        total_versions := total_versions + n_versions;
        total_bytes := total_bytes + n_bytes;
        total_collections := total_collections + n_collections;
        total_artifacts := total_artifacts + rel_count;
        total_artifact_bytes := total_artifact_bytes + rel_bytes;
        total_assets := total_assets + 1;
    END LOOP;

    -- Gone assets with no version but with leftovers that block their purge.
    IF remaining <= 0 THEN
        more := more OR EXISTS (SELECT 1 FROM tarantula.retention_gone_leftovers(p_organization_id, 1));
    ELSE
        SELECT array_agg(g.r_asset_id) INTO leftovers
        FROM tarantula.retention_gone_leftovers(p_organization_id, 50) g;
        IF cardinality(leftovers) >= 50 THEN
            more := true;
        END IF;
        FOREACH leftover IN ARRAY COALESCE(leftovers, '{}'::text[]) LOOP
            IF remaining <= 0 THEN
                more := true;
                EXIT;
            END IF;
            prior_global := current_setting('tarantula.global_administrator', true);
            PERFORM set_config('tarantula.global_administrator', 'true', true);
            PERFORM 1 FROM tarantula.assets a
            WHERE a.organization_id = p_organization_id AND a.id = leftover
            FOR NO KEY UPDATE SKIP LOCKED;
            asset_locked := FOUND;
            PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
            IF NOT asset_locked THEN
                more := true;
                CONTINUE;
            END IF;
            SELECT c.r_collections, c.r_artifacts, c.r_artifact_bytes, c.r_done INTO cleaned
            FROM tarantula.retention_clean_gone_asset(p_organization_id, leftover, remaining) c;
            INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
            VALUES (NULL, p_organization_id, 'retention.purged', 'completed', gen_random_uuid()::text,
                jsonb_build_object('asset_id', leftover, 'versions', 0, 'bytes', 0,
                    'collections', cleaned.r_collections, 'artifacts', cleaned.r_artifacts,
                    'revision', policy.revision, 'origin', p_origin));
            total_collections := total_collections + cleaned.r_collections;
            total_artifacts := total_artifacts + cleaned.r_artifacts;
            total_artifact_bytes := total_artifact_bytes + cleaned.r_artifact_bytes;
            total_assets := total_assets + 1;
            remaining := remaining - GREATEST(cleaned.r_collections + cleaned.r_artifacts, 1);
            IF NOT cleaned.r_done THEN
                more := true;
            END IF;
        END LOOP;
    END IF;

    -- References that ran out on versions that stay are only clutter. (Those of the versions that
    -- went were removed with them, above.)
    DELETE FROM tarantula.config_version_references r
    WHERE r.organization_id = p_organization_id AND r.expires_at IS NOT NULL AND r.expires_at <= moment;

    PERFORM set_config('tarantula.retention_purge', 'off', true);
    RETURN QUERY SELECT total_versions, total_bytes, total_collections, total_artifacts,
        total_artifact_bytes, total_assets, more;
END
$$;
