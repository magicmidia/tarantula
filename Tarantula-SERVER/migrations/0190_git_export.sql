-- 03-T17 (DEC-037, DEC-044, DEC-127 P-31): optional Git export of configuration versions, per
-- organization. The central copy (PostgreSQL + the artifact storage) stays the only canonical one;
-- the repository is a downstream copy that may be late, down or diverged without ever undoing a
-- backup that the SERVER already confirmed.
--
--   * `git_destinations`: what an administrator configures (URL, branch, base directory, author of
--     the commits, the credential profile, the pinned SSH host key). OFF by default (`enabled`).
--     The credential is a profile of 03-T9, never copied here and never returned by any API.
--   * `git_destination_status`: how the destination is doing (state, backoff, last error code, the
--     last commit known to be on the remote, which is what divergence is judged against). Written
--     only by the routines below: an administrator cannot forge "everything was exported".
--   * `git_export_items`: the durable queue, one row per (destination, sanitized version). A version
--     is referenced (`config_version_references`, kind `git_export`) from the moment it is queued
--     until it is exported, refused or gone, so the retention (03-T16) cannot take it first.
--
-- Everything the exporter does to those tables, and to the references and the audit trail, goes
-- through SECURITY DEFINER routines with a fixed search_path that require the organization context
-- of the transaction (PTA20), like the retention. The runtime role only SELECTs the queue and the
-- status; the destination row is the administrators' (RLS), the credential is read by ONE routine
-- that returns the ciphertext of the profile linked to a destination of the context organization.

-- ---------------------------------------------------------------------------------------------
-- Destinations
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tarantula.git_destinations (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    name text NOT NULL
        CHECK (char_length(name) BETWEEN 1 AND 120 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    enabled boolean NOT NULL DEFAULT false,
    -- Printable ASCII only, no password in the URL (the credential is a profile). The scheme list is
    -- the widest one the table accepts: the application narrows it (`file` only in tests).
    url text NOT NULL
        CHECK (char_length(url) BETWEEN 8 AND 300 AND url ~ '^(https|ssh|file)://[!-~]+$'
            AND url !~ '^https://[^/]*@'),
    branch text NOT NULL
        CHECK (branch ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$'
            AND branch !~ '(\.\.|//|\.lock$|/$|\.$|/\.|\.lock/)' AND branch <> 'HEAD'),
    -- A relative directory inside the repository ('' = the root), at most 4 safe segments.
    base_dir text NOT NULL DEFAULT ''
        CHECK (base_dir ~ '^([A-Za-z0-9_][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,3})?$'),
    author_name text NOT NULL
        CHECK (char_length(author_name) BETWEEN 1 AND 100 AND author_name = btrim(author_name)
            AND author_name !~ '[[:cntrl:]<>]'),
    author_email text NOT NULL
        CHECK (char_length(author_email) BETWEEN 3 AND 120 AND author_email ~ '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$'),
    credential_id text,
    -- The pinned public key of the SSH server (`type base64`, the part of known_hosts that matters)
    -- and its OpenSSH fingerprint. Required by the application for ssh:// destinations.
    ssh_host_key text
        CHECK (ssh_host_key IS NULL OR (char_length(ssh_host_key) <= 1000 AND ssh_host_key ~ '^[a-z0-9-]+ [A-Za-z0-9+/]+=*$')),
    ssh_host_key_sha256 text
        CHECK (ssh_host_key_sha256 IS NULL OR ssh_host_key_sha256 ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
    -- Versions confirmed before this instant are not exported (the export starts with the destination).
    export_since timestamptz NOT NULL DEFAULT clock_timestamp(),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by text REFERENCES tarantula.users(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, credential_id)
        REFERENCES tarantula.credential_profiles (organization_id, id),
    CONSTRAINT git_destinations_host_key_pair CHECK ((ssh_host_key IS NULL) = (ssh_host_key_sha256 IS NULL))
);
CREATE UNIQUE INDEX git_destinations_name_per_organization
    ON tarantula.git_destinations (organization_id, lower(name));
CREATE INDEX git_destinations_by_credential
    ON tarantula.git_destinations (organization_id, credential_id) WHERE credential_id IS NOT NULL;

CREATE TABLE tarantula.git_destination_status (
    destination_id text PRIMARY KEY,
    organization_id text NOT NULL,
    state text NOT NULL DEFAULT 'idle'
        CHECK (state IN ('idle', 'ok', 'retrying', 'diverged', 'git_unavailable')),
    -- Consecutive failed runs (the backoff exponent); zero after a run that worked.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz,
    last_attempt_at timestamptz,
    last_success_at timestamptz,
    last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    -- The last commit this SERVER pushed and saw accepted: the remote must still contain it, else the
    -- history was rewritten (diverged). NULL until the first export (or after an acknowledged divergence).
    last_exported_sha text CHECK (last_exported_sha IS NULL OR last_exported_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    diverged_at timestamptz,
    -- Scan cursor of the enqueue step (creation instant of the newest version looked at).
    enqueued_through timestamptz,
    FOREIGN KEY (organization_id, destination_id)
        REFERENCES tarantula.git_destinations (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT git_destination_status_diverged CHECK ((state = 'diverged') = (diverged_at IS NOT NULL))
);

CREATE TABLE tarantula.git_export_items (
    seq bigint GENERATED ALWAYS AS IDENTITY,
    destination_id text NOT NULL,
    organization_id text NOT NULL,
    -- No foreign key to `config_versions`: the retention must be able to remove a version that was
    -- already exported (an item that is still pending is protected by the reference instead).
    version_id bytea NOT NULL CHECK (octet_length(version_id) = 16),
    state text NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'exported', 'unchanged', 'refused', 'gone')),
    -- Times the item was handed to a run: above zero means a crash may have left it half done, so the
    -- run looks for its commit on the remote before it commits again.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    error_code text CHECK (error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,47}$'),
    commit_sha text CHECK (commit_sha IS NULL OR commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    PRIMARY KEY (destination_id, version_id),
    UNIQUE (seq),
    FOREIGN KEY (organization_id, destination_id)
        REFERENCES tarantula.git_destinations (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT git_export_items_shape CHECK (
        (state = 'pending') = (finished_at IS NULL)
        AND (state = 'exported') = (commit_sha IS NOT NULL)
        AND (state IN ('refused', 'gone')) = (error_code IS NOT NULL))
);
CREATE INDEX git_export_items_pending ON tarantula.git_export_items (destination_id) WHERE state = 'pending';

-- ---------------------------------------------------------------------------------------------
-- Guards
-- ---------------------------------------------------------------------------------------------

-- At most four destinations per organization (serialized, so two creations cannot both pass).
CREATE FUNCTION tarantula.git_destinations_limit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('git_destinations|' || NEW.organization_id, 0));
    IF (SELECT count(*) FROM tarantula.git_destinations d WHERE d.organization_id = NEW.organization_id) >= 4 THEN
        RAISE EXCEPTION 'too many git destinations' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER git_destinations_limit BEFORE INSERT ON tarantula.git_destinations
    FOR EACH ROW EXECUTE FUNCTION tarantula.git_destinations_limit();

CREATE FUNCTION tarantula.git_destinations_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'the destination revision only advances by one' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER git_destinations_guard BEFORE UPDATE ON tarantula.git_destinations
    FOR EACH ROW EXECUTE FUNCTION tarantula.git_destinations_guard();

-- A new destination starts with an empty status row.
CREATE FUNCTION tarantula.git_destinations_after_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    INSERT INTO tarantula.git_destination_status (destination_id, organization_id)
    VALUES (NEW.id, NEW.organization_id);
    RETURN NEW;
END
$$;
CREATE TRIGGER git_destinations_after_insert AFTER INSERT ON tarantula.git_destinations
    FOR EACH ROW EXECUTE FUNCTION tarantula.git_destinations_after_insert();

-- Changing WHERE the history goes (URL or branch) forgets what was known about the old remote: the
-- "last commit on the remote" would otherwise read as a divergence. Any other change that can fix a
-- failure (credential, host key, turning it on) ends the backoff. Turning it OFF releases the
-- versions held for the pending items (a paused destination must not stop the retention for ever);
-- they are held again when it runs.
CREATE FUNCTION tarantula.git_destinations_after_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.url IS DISTINCT FROM OLD.url OR NEW.branch IS DISTINCT FROM OLD.branch THEN
        UPDATE tarantula.git_destination_status SET state = 'idle', attempts = 0, next_attempt_at = NULL,
            last_error_code = NULL, last_exported_sha = NULL, diverged_at = NULL
        WHERE destination_id = NEW.id;
    ELSIF NEW.credential_id IS DISTINCT FROM OLD.credential_id
        OR NEW.ssh_host_key IS DISTINCT FROM OLD.ssh_host_key
        OR (NEW.enabled AND NOT OLD.enabled) THEN
        UPDATE tarantula.git_destination_status SET attempts = 0, next_attempt_at = NULL,
            state = CASE WHEN state = 'diverged' THEN state ELSE 'idle' END
        WHERE destination_id = NEW.id;
    END IF;
    IF OLD.enabled AND NOT NEW.enabled THEN
        DELETE FROM tarantula.config_version_references r
        USING tarantula.git_export_items i
        WHERE i.destination_id = NEW.id AND i.state = 'pending'
            AND r.organization_id = NEW.organization_id AND r.version_id = i.version_id
            AND r.kind = 'git_export' AND r.ref_id = NEW.id || ':' || encode(i.version_id, 'hex');
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER git_destinations_after_update AFTER UPDATE ON tarantula.git_destinations
    FOR EACH ROW EXECUTE FUNCTION tarantula.git_destinations_after_update();

-- Deleting a destination releases the versions it still holds (the queue and the status go with it).
CREATE FUNCTION tarantula.git_destinations_before_delete() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    DELETE FROM tarantula.config_version_references r
    WHERE r.organization_id = OLD.organization_id AND r.kind = 'git_export'
        AND r.ref_id LIKE OLD.id || ':%';
    RETURN OLD;
END
$$;
CREATE TRIGGER git_destinations_before_delete BEFORE DELETE ON tarantula.git_destinations
    FOR EACH ROW EXECUTE FUNCTION tarantula.git_destinations_before_delete();

-- A credential profile that a destination uses cannot be deleted (same code as an asset link).
CREATE FUNCTION tarantula.credential_profiles_git_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL AND EXISTS (
        SELECT 1 FROM tarantula.git_destinations d
        WHERE d.organization_id = OLD.organization_id AND d.credential_id = OLD.id
    ) THEN
        RAISE EXCEPTION 'the credential profile is used by a git destination' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER credential_profiles_git_guard BEFORE UPDATE ON tarantula.credential_profiles
    FOR EACH ROW EXECUTE FUNCTION tarantula.credential_profiles_git_guard();

-- The finished part of the queue never changes; a pending item only moves forward.
CREATE FUNCTION tarantula.git_export_items_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'a finished export item cannot change' USING ERRCODE = '42501';
    END IF;
    IF NEW.destination_id <> OLD.destination_id OR NEW.organization_id <> OLD.organization_id
        OR NEW.version_id <> OLD.version_id OR NEW.seq <> OLD.seq OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the identity of an export item cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER git_export_items_guard BEFORE UPDATE ON tarantula.git_export_items
    FOR EACH ROW EXECUTE FUNCTION tarantula.git_export_items_guard();

-- ---------------------------------------------------------------------------------------------
-- Row security (FORCE everywhere)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE tarantula.git_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.git_destinations FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.git_destination_status ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.git_destination_status FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.git_export_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.git_export_items FORCE ROW LEVEL SECURITY;

-- The destination is the administrators'; the routines (owner) read and write all three.
CREATE POLICY git_destinations_administrators ON tarantula.git_destinations
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY git_destinations_owner_role ON tarantula.git_destinations
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.git_destinations'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.git_destinations'::regclass));
CREATE POLICY git_destination_status_read ON tarantula.git_destination_status FOR SELECT
    USING (tarantula.is_organization_administrator(organization_id));
CREATE POLICY git_destination_status_owner_role ON tarantula.git_destination_status
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.git_destination_status'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.git_destination_status'::regclass));
CREATE POLICY git_export_items_read ON tarantula.git_export_items FOR SELECT
    USING (tarantula.is_organization_administrator(organization_id));
CREATE POLICY git_export_items_owner_role ON tarantula.git_export_items
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.git_export_items'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.git_export_items'::regclass));

REVOKE ALL ON tarantula.git_destinations, tarantula.git_destination_status, tarantula.git_export_items
    FROM PUBLIC, tarantula_runtime;
GRANT SELECT, DELETE ON tarantula.git_destinations TO tarantula_runtime;
GRANT INSERT (organization_id, name, enabled, url, branch, base_dir, author_name, author_email,
    credential_id, ssh_host_key, ssh_host_key_sha256, created_by) ON tarantula.git_destinations TO tarantula_runtime;
GRANT UPDATE (name, enabled, url, branch, base_dir, author_name, author_email, credential_id,
    ssh_host_key, ssh_host_key_sha256, revision, updated_at) ON tarantula.git_destinations TO tarantula_runtime;
-- Status and queue: read only. Every write is a routine.
GRANT SELECT ON tarantula.git_destination_status, tarantula.git_export_items TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Audit: the system actions of the exporter (no human actor) are written by the owner's routines
-- ---------------------------------------------------------------------------------------------

CREATE POLICY audit_events_git_export_owner_role ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        actor_user_id IS NULL
        AND action IN ('git_export.exported', 'git_export.failed', 'git_export.diverged', 'git_export.item_refused')
        AND outcome IN ('completed', 'failed')
        AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
    );

-- ---------------------------------------------------------------------------------------------
-- Routines. PTA20: the transaction's organization context is not the organization.
-- ---------------------------------------------------------------------------------------------

-- The scheduler asks which destinations are due: on, the organization active (DEC-067), not
-- diverged (a person must look first) and past their backoff.
CREATE FUNCTION tarantula.git_export_due(p_limit integer DEFAULT 100)
RETURNS TABLE (r_organization_id text, r_destination_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT d.organization_id, d.id
    FROM tarantula.git_destinations d
    JOIN tarantula.organizations organization ON organization.id = d.organization_id AND organization.status = 'active'
    JOIN tarantula.git_destination_status s ON s.destination_id = d.id
    WHERE d.enabled AND s.state <> 'diverged'
        AND (s.next_attempt_at IS NULL OR s.next_attempt_at <= clock_timestamp())
    ORDER BY COALESCE(s.last_attempt_at, 'epoch'::timestamptz), d.id
    LIMIT p_limit;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Queues the versions confirmed since the destination started that it has no item for, and holds
-- them (retention). A short overlap with the previous scan covers a version whose transaction
-- committed a little after a newer one.
CREATE FUNCTION tarantula.git_export_enqueue(p_organization_id text, p_destination_id text, p_limit integer DEFAULT 500)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    destination tarantula.git_destinations%ROWTYPE;
    status_row tarantula.git_destination_status%ROWTYPE;
    moment timestamptz := clock_timestamp();
    scan_from timestamptz;
    picked bytea[];
    picked_newest timestamptz;
    queued bigint;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 5000 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    SELECT * INTO destination FROM tarantula.git_destinations d
    WHERE d.id = p_destination_id AND d.organization_id = p_organization_id;
    IF NOT FOUND THEN
        RETURN 0;
    END IF;
    SELECT * INTO status_row FROM tarantula.git_destination_status s
    WHERE s.destination_id = p_destination_id FOR UPDATE;
    scan_from := GREATEST(destination.export_since,
        COALESCE(status_row.enqueued_through, destination.export_since) - interval '10 minutes');
    SELECT array_agg(p.id ORDER BY p.created_at, p.id), max(p.created_at) INTO picked, picked_newest
    FROM (
        SELECT v.id, v.created_at FROM tarantula.config_versions v
        WHERE v.organization_id = p_organization_id AND v.created_at >= scan_from
            AND NOT EXISTS (SELECT 1 FROM tarantula.git_export_items i
                            WHERE i.destination_id = p_destination_id AND i.version_id = v.id)
        ORDER BY v.created_at, v.id
        LIMIT p_limit
    ) p;
    queued := 0;
    IF picked IS NOT NULL THEN
        INSERT INTO tarantula.config_version_references (organization_id, version_id, kind, ref_id)
        SELECT p_organization_id, id, 'git_export', p_destination_id || ':' || encode(id, 'hex')
        FROM unnest(picked) AS u(id)
        ON CONFLICT DO NOTHING;
        INSERT INTO tarantula.git_export_items (destination_id, organization_id, version_id)
        SELECT p_destination_id, p_organization_id, id FROM unnest(picked) WITH ORDINALITY AS u(id, n)
        ORDER BY n
        ON CONFLICT DO NOTHING;
        GET DIAGNOSTICS queued = ROW_COUNT;
    END IF;
    -- More to scan: continue from the newest one queued; otherwise everything up to now was looked at.
    UPDATE tarantula.git_destination_status
    SET enqueued_through = CASE WHEN picked IS NOT NULL AND cardinality(picked) >= p_limit THEN picked_newest ELSE moment END
    WHERE destination_id = p_destination_id;
    RETURN queued;
END
$$;

-- The next pending items in the order the SERVER confirmed them, with what the run needs to read the
-- SANITIZED representation (and nothing of the raw or normalized ones). Each returned item counts a
-- try. An item whose version is gone is closed as such.
CREATE FUNCTION tarantula.git_export_claim(p_organization_id text, p_destination_id text, p_limit integer DEFAULT 50)
RETURNS TABLE (
    r_version_id bytea, r_asset_id text, r_site_id text, r_sequence bigint, r_created_unix bigint,
    r_artifact_id bytea, r_sha256 bytea, r_size bigint, r_attempts integer
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    UPDATE tarantula.git_export_items i
    SET state = 'gone', error_code = 'version_gone', finished_at = clock_timestamp()
    WHERE i.destination_id = p_destination_id AND i.organization_id = p_organization_id AND i.state = 'pending'
        AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions v
                        WHERE v.organization_id = p_organization_id AND v.id = i.version_id);
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    WITH due AS (
        SELECT i.version_id AS version_id, v.created_at AS created_at, v.asset_id AS asset_id,
            v.sequence_number AS sequence_number, v.sanitized_artifact_id AS artifact_id,
            v.sanitized_sha256 AS sha256, asset.site_id AS site_id
        FROM tarantula.git_export_items i
        JOIN tarantula.config_versions v ON v.organization_id = i.organization_id AND v.id = i.version_id
        JOIN tarantula.assets asset ON asset.organization_id = v.organization_id AND asset.id = v.asset_id
        WHERE i.destination_id = p_destination_id AND i.organization_id = p_organization_id AND i.state = 'pending'
        ORDER BY v.created_at, v.id
        LIMIT p_limit
    ), held AS (
        INSERT INTO tarantula.config_version_references (organization_id, version_id, kind, ref_id)
        SELECT p_organization_id, due.version_id, 'git_export', p_destination_id || ':' || encode(due.version_id, 'hex')
        FROM due
        ON CONFLICT DO NOTHING
        RETURNING 1
    ), bumped AS (
        UPDATE tarantula.git_export_items i SET attempts = i.attempts + 1
        FROM due WHERE i.destination_id = p_destination_id AND i.version_id = due.version_id
        RETURNING i.version_id, i.attempts
    )
    SELECT due.version_id, due.asset_id, due.site_id, due.sequence_number,
        floor(extract(epoch FROM due.created_at))::bigint, due.artifact_id, due.sha256,
        COALESCE((SELECT a.size_bytes FROM tarantula.config_artifacts a
                  WHERE a.organization_id = p_organization_id AND a.id = due.artifact_id), 0)::bigint,
        bumped.attempts
    FROM due JOIN bumped ON bumped.version_id = due.version_id
    ORDER BY due.created_at, due.version_id;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- Closes one item and releases its hold. `p_outcome`: exported (needs the commit), unchanged (the
-- sanitized text equals what the repository already had), refused (needs a code; audited) or gone.
CREATE FUNCTION tarantula.git_export_mark(
    p_organization_id text, p_destination_id text, p_version_id bytea,
    p_outcome text, p_commit_sha text, p_error_code text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    changed bigint;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_outcome NOT IN ('exported', 'unchanged', 'refused', 'gone')
        OR ((p_outcome = 'exported') <> (p_commit_sha IS NOT NULL))
        OR ((p_outcome IN ('refused', 'gone')) <> (p_error_code IS NOT NULL)) THEN
        RAISE EXCEPTION 'invalid export outcome' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.git_export_items i
    SET state = p_outcome, commit_sha = p_commit_sha, error_code = p_error_code, finished_at = clock_timestamp()
    WHERE i.destination_id = p_destination_id AND i.organization_id = p_organization_id
        AND i.version_id = p_version_id AND i.state = 'pending';
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed = 0 THEN
        RETURN false;
    END IF;
    DELETE FROM tarantula.config_version_references r
    WHERE r.organization_id = p_organization_id AND r.version_id = p_version_id
        AND r.kind = 'git_export' AND r.ref_id = p_destination_id || ':' || encode(p_version_id, 'hex');
    IF p_outcome = 'refused' THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'git_export.item_refused', 'failed', gen_random_uuid()::text,
            jsonb_build_object('destination_id', p_destination_id, 'version_id', encode(p_version_id, 'hex'),
                'error_code', p_error_code));
    END IF;
    RETURN true;
END
$$;

-- A run worked (it may have had nothing to do): the backoff ends, the tip is remembered.
CREATE FUNCTION tarantula.git_export_succeeded(
    p_organization_id text, p_destination_id text, p_tip text, p_exported integer, p_unchanged integer)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moment timestamptz := clock_timestamp();
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_exported IS NULL OR p_exported < 0 OR p_unchanged IS NULL OR p_unchanged < 0 THEN
        RAISE EXCEPTION 'invalid counts' USING ERRCODE = '22023';
    END IF;
    UPDATE tarantula.git_destination_status s
    SET state = 'ok', attempts = 0, next_attempt_at = NULL, last_attempt_at = moment,
        last_success_at = CASE WHEN p_exported + p_unchanged > 0 THEN moment ELSE s.last_success_at END,
        last_error_code = NULL, diverged_at = NULL,
        last_exported_sha = COALESCE(p_tip, s.last_exported_sha)
    WHERE s.destination_id = p_destination_id AND s.organization_id = p_organization_id;
    IF p_exported > 0 THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, 'git_export.exported', 'completed', gen_random_uuid()::text,
            jsonb_build_object('destination_id', p_destination_id, 'count', p_exported));
    END IF;
END
$$;

-- A run failed. `p_diverged` stops the destination until a person acknowledges it; otherwise the
-- next attempt waits `p_retry_seconds`. Audited when the situation changes (not on every retry).
CREATE FUNCTION tarantula.git_export_failed(
    p_organization_id text, p_destination_id text, p_error_code text, p_retry_seconds integer, p_diverged boolean)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    moment timestamptz := clock_timestamp();
    previous tarantula.git_destination_status%ROWTYPE;
    next_state text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF p_error_code IS NULL OR p_error_code !~ '^[a-z][a-z0-9_]{0,47}$'
        OR p_retry_seconds IS NULL OR p_retry_seconds NOT BETWEEN 1 AND 604800 THEN
        RAISE EXCEPTION 'invalid failure' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO previous FROM tarantula.git_destination_status s
    WHERE s.destination_id = p_destination_id AND s.organization_id = p_organization_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    next_state := CASE WHEN p_diverged THEN 'diverged'
                       WHEN p_error_code = 'git_unavailable' THEN 'git_unavailable' ELSE 'retrying' END;
    UPDATE tarantula.git_destination_status s
    SET state = next_state, attempts = LEAST(s.attempts + 1, 1000),
        next_attempt_at = CASE WHEN p_diverged THEN NULL ELSE moment + make_interval(secs => p_retry_seconds) END,
        last_attempt_at = moment, last_error_code = p_error_code,
        diverged_at = CASE WHEN p_diverged THEN COALESCE(s.diverged_at, moment) ELSE NULL END
    WHERE s.destination_id = p_destination_id;
    IF previous.state IS DISTINCT FROM next_state OR previous.last_error_code IS DISTINCT FROM p_error_code THEN
        INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, p_organization_id, CASE WHEN p_diverged THEN 'git_export.diverged' ELSE 'git_export.failed' END,
            'failed', gen_random_uuid()::text,
            jsonb_build_object('destination_id', p_destination_id, 'error_code', p_error_code, 'status', next_state));
    END IF;
END
$$;

-- An administrator looked at a divergence and accepts the remote as it is: the export resumes on top
-- of the remote tip (never by force). The caller audits who did it.
CREATE FUNCTION tarantula.git_export_acknowledge(p_organization_id text, p_destination_id text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    changed bigint;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    IF NOT tarantula.is_organization_administrator(p_organization_id) THEN
        RAISE EXCEPTION 'only an administrator acknowledges a divergence' USING ERRCODE = '42501';
    END IF;
    UPDATE tarantula.git_destination_status s
    SET state = 'idle', attempts = 0, next_attempt_at = NULL, last_error_code = NULL,
        last_exported_sha = NULL, diverged_at = NULL
    WHERE s.destination_id = p_destination_id AND s.organization_id = p_organization_id AND s.state = 'diverged';
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed > 0;
END
$$;

-- The credential profile of a destination, as stored (the application opens the ciphertext with the
-- credential key). Only the profile linked to a destination of the context organization; a deleted
-- profile answers nothing; an expired one answers with its expiry so the caller refuses it.
CREATE FUNCTION tarantula.git_export_credential(p_organization_id text, p_destination_id text)
RETURNS TABLE (r_kind text, r_username text, r_expired boolean, r_secret_revision bigint, r_nonce bytea, r_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    RETURN QUERY
    SELECT p.kind, p.username, (p.expires_at IS NOT NULL AND p.expires_at <= clock_timestamp()),
        p.secret_revision, s.nonce, s.ciphertext
    FROM tarantula.git_destinations d
    JOIN tarantula.credential_profiles p ON p.organization_id = d.organization_id AND p.id = d.credential_id
    JOIN tarantula.credential_secrets s ON s.organization_id = p.organization_id AND s.credential_id = p.id
    WHERE d.id = p_destination_id AND d.organization_id = p_organization_id AND p.deleted_at IS NULL;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;

-- What a run needs to know about a destination, read as the owner (the exporter is not a person, so
-- the policies of the tables that admit only administrators do not apply to it): the configuration
-- (never a secret: the credential is a reference), how many items wait and where the last export ended.
CREATE FUNCTION tarantula.git_export_state(p_organization_id text, p_destination_id text)
RETURNS TABLE (
    r_id text, r_organization_id text, r_enabled boolean, r_url text, r_branch text, r_base_dir text,
    r_author_name text, r_author_email text, r_credential_id text, r_ssh_host_key text,
    r_pending bigint, r_attempts integer, r_last_exported_sha text, r_state text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    RETURN QUERY
    SELECT d.id, d.organization_id, d.enabled, d.url, d.branch, d.base_dir, d.author_name, d.author_email,
        d.credential_id, d.ssh_host_key,
        (SELECT count(*) FROM tarantula.git_export_items i WHERE i.destination_id = d.id AND i.state = 'pending'),
        s.attempts, s.last_exported_sha, s.state
    FROM tarantula.git_destinations d
    JOIN tarantula.git_destination_status s ON s.destination_id = d.id
    WHERE d.organization_id = p_organization_id AND d.id = p_destination_id;
END
$$;

-- Finished items whose version the retention already removed leave the queue (the history of the
-- queue never outlives the history it describes).
CREATE FUNCTION tarantula.git_export_prune(p_organization_id text, p_destination_id text, p_limit integer DEFAULT 1000)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    removed bigint;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid limit' USING ERRCODE = '22023';
    END IF;
    IF tarantula.current_organization_id() IS DISTINCT FROM p_organization_id THEN
        RAISE EXCEPTION 'the organization context is not the requested organization' USING ERRCODE = 'PTA20';
    END IF;
    DELETE FROM tarantula.git_export_items i
    WHERE (i.destination_id, i.version_id) IN (
        SELECT i2.destination_id, i2.version_id FROM tarantula.git_export_items i2
        WHERE i2.destination_id = p_destination_id AND i2.organization_id = p_organization_id AND i2.state <> 'pending'
            AND NOT EXISTS (SELECT 1 FROM tarantula.config_versions v
                            WHERE v.organization_id = p_organization_id AND v.id = i2.version_id)
        LIMIT p_limit);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;

REVOKE ALL ON FUNCTION tarantula.git_export_due(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_enqueue(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_claim(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_mark(text, text, bytea, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_succeeded(text, text, text, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_failed(text, text, text, integer, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_acknowledge(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_credential(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_state(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_export_prune(text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.git_export_due(integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_enqueue(text, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_claim(text, text, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_mark(text, text, bytea, text, text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_succeeded(text, text, text, integer, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_failed(text, text, text, integer, boolean) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_acknowledge(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_credential(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_state(text, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.git_export_prune(text, text, integer) TO tarantula_runtime;
