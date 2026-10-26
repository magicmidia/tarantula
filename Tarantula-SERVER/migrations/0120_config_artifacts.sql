-- 03-T11 (DEC-023, DEC-044, T-07): configuration artifacts and their upload tickets.
--
-- An artifact is one representation (raw, normalized or sanitized) of one collection of one asset.
-- Its bytes live in the SERVER's local artifact storage (`artifact_store`, AES-256-GCM per block);
-- this schema holds only the facts the SERVER must keep centrally and durably:
--
--   * `config_artifacts`: the committed artifacts (organization, optional asset, representation,
--     SHA-256, size, state, reference count). Deduplication is by content INSIDE the same
--     organization and asset (and representation); never across assets or organizations.
--   * `artifact_upload_tickets`: what the AGENT may upload. The SERVER issues a ticket bound to one
--     organization, one AGENT, the expected content (SHA-256 and size) and a validity; only the
--     SHA-256 of the secret token is stored. The ticket is the unit of the upload: staging on disk,
--     resume, finalization and the COMMIT, which is the only thing that lets the AGENT release its
--     local copy.
--
-- Both tables are reachable only through the SECURITY DEFINER routines below (the runtime has no
-- INSERT/UPDATE/DELETE); the routines run as the table owner, which the owner-role policy admits
-- (the pattern of `agent_certificates`). The runtime may SELECT `config_artifacts` inside its
-- organization context (a reader, once authorized by the application, never sees another
-- organization's rows). Every table has row security FORCED.

CREATE TABLE tarantula.config_artifacts (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    asset_id text,
    representation text NOT NULL CHECK (representation IN ('raw', 'normalized', 'sanitized')),
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    -- `purged` is reserved for the retention phase (03-T14); it never goes back to `committed`.
    state text NOT NULL DEFAULT 'committed' CHECK (state IN ('committed', 'purged')),
    reference_count integer NOT NULL DEFAULT 1 CHECK (reference_count >= 0),
    created_by_agent bytea REFERENCES tarantula.agent_identities(agent_instance_id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Not enforced while asset_id is NULL (MATCH SIMPLE): an organization-level artifact.
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    UNIQUE (organization_id, id)
);
-- Deduplication keys: inside one asset, or inside the organization when there is no asset.
CREATE UNIQUE INDEX config_artifacts_dedupe_asset
    ON tarantula.config_artifacts (organization_id, asset_id, representation, sha256)
    WHERE asset_id IS NOT NULL AND state = 'committed';
CREATE UNIQUE INDEX config_artifacts_dedupe_organization
    ON tarantula.config_artifacts (organization_id, representation, sha256)
    WHERE asset_id IS NULL AND state = 'committed';

CREATE FUNCTION tarantula.config_artifacts_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id
        OR NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.representation <> OLD.representation
        OR NEW.sha256 <> OLD.sha256 OR NEW.size_bytes <> OLD.size_bytes
        OR NEW.created_by_agent IS DISTINCT FROM OLD.created_by_agent OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the identity of an artifact is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state = 'purged' AND NEW.state <> 'purged' THEN
        RAISE EXCEPTION 'a purged artifact stays purged' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER config_artifacts_guard BEFORE UPDATE ON tarantula.config_artifacts
    FOR EACH ROW EXECUTE FUNCTION tarantula.config_artifacts_guard();

CREATE TABLE tarantula.artifact_upload_tickets (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    agent_instance_id bytea NOT NULL REFERENCES tarantula.agent_identities(agent_instance_id),
    asset_id text,
    representation text NOT NULL CHECK (representation IN ('raw', 'normalized', 'sanitized')),
    -- SHA-256 of the 32-byte secret token handed to the AGENT; the token is never stored.
    token_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    -- Identity of the artifact this upload creates; fixed at issue (it is in the AAD of every block).
    artifact_id bytea NOT NULL UNIQUE CHECK (octet_length(artifact_id) = 16),
    expected_sha256 bytea NOT NULL CHECK (octet_length(expected_sha256) = 32),
    expected_size bigint NOT NULL CHECK (expected_size > 0),
    block_size integer NOT NULL CHECK (block_size BETWEEN 4096 AND 1048576),
    state text NOT NULL DEFAULT 'issued' CHECK (state IN ('issued', 'committed', 'failed')),
    -- Failed finalizations (whole-content mismatch); the fifth one fails the ticket.
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    committed_at timestamptz,
    central_commit_id bytea CHECK (central_commit_id IS NULL OR octet_length(central_commit_id) = 16),
    -- The artifact that holds the content: `artifact_id`, or an older one when deduplicated.
    committed_artifact_id bytea REFERENCES tarantula.config_artifacts(id),
    deduplicated boolean NOT NULL DEFAULT false,
    FOREIGN KEY (organization_id, asset_id) REFERENCES tarantula.assets (organization_id, id),
    CONSTRAINT artifact_tickets_commit_marked CHECK (
        (state = 'committed') = (committed_at IS NOT NULL AND central_commit_id IS NOT NULL
                                 AND committed_artifact_id IS NOT NULL))
);
CREATE INDEX artifact_upload_tickets_by_agent ON tarantula.artifact_upload_tickets (agent_instance_id, state);

-- A committed ticket is frozen; an issued one only moves to committed or failed.
CREATE FUNCTION tarantula.artifact_upload_tickets_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.organization_id <> OLD.organization_id
        OR NEW.agent_instance_id <> OLD.agent_instance_id OR NEW.asset_id IS DISTINCT FROM OLD.asset_id
        OR NEW.representation <> OLD.representation OR NEW.token_sha256 <> OLD.token_sha256
        OR NEW.artifact_id <> OLD.artifact_id OR NEW.expected_sha256 <> OLD.expected_sha256
        OR NEW.expected_size <> OLD.expected_size OR NEW.block_size <> OLD.block_size
        OR NEW.expires_at <> OLD.expires_at OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the identity of an upload ticket is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state <> 'issued' AND (NEW.state <> OLD.state OR NEW.attempts <> OLD.attempts) THEN
        RAISE EXCEPTION 'a closed upload ticket is frozen' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER artifact_upload_tickets_guard BEFORE UPDATE ON tarantula.artifact_upload_tickets
    FOR EACH ROW EXECUTE FUNCTION tarantula.artifact_upload_tickets_guard();

ALTER TABLE tarantula.config_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.config_artifacts FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.artifact_upload_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.artifact_upload_tickets FORCE ROW LEVEL SECURITY;

-- The routines below run as the owner and are the only writers.
CREATE POLICY config_artifacts_owner_role ON tarantula.config_artifacts
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_artifacts'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.config_artifacts'::regclass));
CREATE POLICY artifact_upload_tickets_owner_role ON tarantula.artifact_upload_tickets
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.artifact_upload_tickets'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.artifact_upload_tickets'::regclass));
-- The runtime reads artifacts of the organization of its transaction (the application authorizes
-- the reader first; tickets are never readable by the runtime).
CREATE POLICY config_artifacts_scope ON tarantula.config_artifacts FOR SELECT
    USING (organization_id = tarantula.current_organization_id() OR tarantula.is_global_administrator());

REVOKE ALL ON tarantula.config_artifacts, tarantula.artifact_upload_tickets FROM PUBLIC, tarantula_runtime;
GRANT SELECT ON tarantula.config_artifacts TO tarantula_runtime;

-- ---------------------------------------------------------------------------------------------
-- Routines. Error codes: PTA01 identity or organization binding inactive; PTA03 asset not in the
-- organization; PTA11 ticket unknown, foreign or for another AGENT (one answer for all of them);
-- PTA12 ticket expired, failed or otherwise not usable; PTA13 artifact larger than the ceiling.
-- ---------------------------------------------------------------------------------------------

-- Same certificate-to-identity resolution as the control stream (`begin_agent_session`), WITHOUT
-- taking a session epoch: an upload is a call of its own and must not supersede the control stream.
-- Returns the AGENT identity, or NULL for a certificate that does not authenticate (unknown, other
-- PKI mode, revoked, superseded, expired, identity not active).
CREATE FUNCTION tarantula.authenticate_artifact_agent(target_fingerprint bytea, expected_pki_mode text)
RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT identity.agent_instance_id
    FROM tarantula.agent_certificates certificate
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = certificate.agent_instance_id
    WHERE certificate.cert_sha256 = target_fingerprint
        AND certificate.pki_mode = expected_pki_mode
        AND certificate.status = 'active'
        AND (certificate.not_after IS NULL OR certificate.not_after > clock_timestamp())
        AND identity.status = 'active'
$$;

CREATE FUNCTION tarantula.artifact_agent_bound(target_agent_id bytea, target_organization_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.agent_identities identity
        JOIN tarantula.agent_organization_bindings binding ON binding.agent_instance_id = identity.agent_instance_id
        WHERE identity.agent_instance_id = target_agent_id AND identity.status = 'active'
            AND binding.organization_id = target_organization_id AND binding.status = 'active')
$$;

CREATE FUNCTION tarantula.issue_artifact_ticket(
    target_agent_id bytea,
    target_organization_id text,
    target_asset_id text,
    target_representation text,
    target_sha256 bytea,
    target_size bigint,
    target_max_size bigint,
    target_block_size integer,
    target_token_sha256 bytea,
    target_ttl_seconds integer
)
RETURNS TABLE (ticket_id bytea, artifact_id bytea, expires_at_unix bigint, already_committed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    organization_active boolean;
    asset_present boolean := TRUE;
    existing bytea;
    new_ticket bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    new_artifact bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    expires timestamptz;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL
        OR octet_length(convert_to(target_organization_id, 'UTF8')) NOT BETWEEN 1 AND 64
        OR target_representation IS NULL OR target_representation NOT IN ('raw', 'normalized', 'sanitized')
        OR target_sha256 IS NULL OR octet_length(target_sha256) <> 32
        OR target_size IS NULL OR target_size < 1
        OR target_block_size IS NULL OR target_block_size NOT BETWEEN 4096 AND 1048576
        OR target_token_sha256 IS NULL OR octet_length(target_token_sha256) <> 32
        OR target_ttl_seconds IS NULL OR target_ttl_seconds NOT BETWEEN 60 AND 604800 THEN
        RAISE EXCEPTION 'invalid artifact ticket request' USING ERRCODE = '22023';
    END IF;
    IF target_max_size IS NULL OR target_size > target_max_size THEN
        RAISE EXCEPTION 'artifact exceeds the configured ceiling' USING ERRCODE = 'PTA13';
    END IF;
    IF NOT tarantula.artifact_agent_bound(target_agent_id, target_organization_id) THEN
        RAISE EXCEPTION 'agent identity or organization binding is inactive' USING ERRCODE = 'PTA01';
    END IF;
    -- New work needs an ACTIVE organization (DEC-067). A ticket that already exists is accepted work
    -- (DEC-070/071): `open_artifact_ticket` and `commit_artifact_upload` do not look at the status.
    --
    -- Local elevation: `organizations` and `assets` are FORCE-RLS tables whose policies admit only a
    -- member acting as a user or the global administrator; this routine acts for no user (the AGENT
    -- is authenticated by certificate), so it raises `tarantula.global_administrator` for the two
    -- read-only lookups below and restores the previous value BEFORE any write. The setting is
    -- transaction-local, nothing the caller passes decides it, and the lookups are keyed only by
    -- the organization and asset ids already validated above.
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT organization.status = 'active' INTO organization_active
    FROM tarantula.organizations organization WHERE organization.id = target_organization_id;
    IF target_asset_id IS NOT NULL THEN
        SELECT TRUE INTO asset_present FROM tarantula.assets asset
        WHERE asset.organization_id = target_organization_id AND asset.id = target_asset_id
            AND asset.deleted_at IS NULL;
    END IF;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF organization_active IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'the organization is not active' USING ERRCODE = 'PTA01';
    END IF;
    IF target_asset_id IS NOT NULL AND asset_present IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'the asset is not available in the organization' USING ERRCODE = 'PTA03';
    END IF;

    expires := clock_timestamp() + make_interval(secs => target_ttl_seconds);
    PERFORM pg_advisory_xact_lock(hashtextextended(
        'artifact|' || target_organization_id || '|' || COALESCE(target_asset_id, '') || '|'
        || target_representation || '|' || encode(target_sha256, 'hex'), 0));
    -- The same content already exists for this asset (never for another one): no upload is needed.
    SELECT stored.id INTO existing FROM tarantula.config_artifacts stored
    WHERE stored.organization_id = target_organization_id
        AND stored.asset_id IS NOT DISTINCT FROM target_asset_id
        AND stored.representation = target_representation
        AND stored.sha256 = target_sha256 AND stored.state = 'committed' AND stored.size_bytes = target_size;
    IF existing IS NULL THEN
        INSERT INTO tarantula.artifact_upload_tickets (
            id, organization_id, agent_instance_id, asset_id, representation, token_sha256, artifact_id,
            expected_sha256, expected_size, block_size, expires_at)
        VALUES (new_ticket, target_organization_id, target_agent_id, target_asset_id, target_representation,
            target_token_sha256, new_artifact, target_sha256, target_size, target_block_size, expires);
    ELSE
        UPDATE tarantula.config_artifacts SET reference_count = reference_count + 1 WHERE id = existing;
        INSERT INTO tarantula.artifact_upload_tickets (
            id, organization_id, agent_instance_id, asset_id, representation, token_sha256, artifact_id,
            expected_sha256, expected_size, block_size, expires_at, state, committed_at,
            central_commit_id, committed_artifact_id, deduplicated)
        VALUES (new_ticket, target_organization_id, target_agent_id, target_asset_id, target_representation,
            target_token_sha256, new_artifact, target_sha256, target_size, target_block_size, expires,
            'committed', clock_timestamp(), decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
            existing, TRUE);
    END IF;
    RETURN QUERY SELECT new_ticket, new_artifact, floor(extract(epoch FROM expires))::bigint, existing IS NOT NULL;
END
$$;

-- The ticket of THIS agent, organization and token: nothing else is ever visible. An inactive
-- identity or binding sees nothing; an unknown, foreign or other-organization ticket is
-- indistinguishable from a missing one. `ticket_state` folds the expiry in.
CREATE FUNCTION tarantula.open_artifact_ticket(
    target_agent_id bytea,
    target_organization_id text,
    target_token_sha256 bytea
)
RETURNS TABLE (
    ticket_id bytea,
    artifact_id bytea,
    asset_id text,
    representation text,
    expected_sha256 bytea,
    expected_size bigint,
    block_size integer,
    ticket_state text,
    attempts integer,
    committed_artifact_id bytea,
    central_commit_id bytea,
    committed_at_unix bigint,
    deduplicated boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT ticket.id, ticket.artifact_id, ticket.asset_id, ticket.representation, ticket.expected_sha256,
        ticket.expected_size, ticket.block_size,
        CASE WHEN ticket.state = 'issued' AND ticket.expires_at <= clock_timestamp() THEN 'expired'
             ELSE ticket.state END,
        ticket.attempts, ticket.committed_artifact_id, ticket.central_commit_id,
        floor(extract(epoch FROM ticket.committed_at))::bigint, ticket.deduplicated
    FROM tarantula.artifact_upload_tickets ticket
    WHERE ticket.token_sha256 = target_token_sha256
        AND ticket.organization_id = target_organization_id
        AND ticket.agent_instance_id = target_agent_id
        AND tarantula.artifact_agent_bound(target_agent_id, target_organization_id)
$$;

-- A whole-content mismatch: counts the attempt; the fifth fails the ticket for good.
CREATE FUNCTION tarantula.fail_artifact_upload(
    target_agent_id bytea, target_organization_id text, target_ticket_id bytea)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    updated integer;
BEGIN
    UPDATE tarantula.artifact_upload_tickets ticket
    SET attempts = ticket.attempts + 1,
        state = CASE WHEN ticket.attempts + 1 >= 5 THEN 'failed' ELSE ticket.state END
    WHERE ticket.id = target_ticket_id AND ticket.organization_id = target_organization_id
        AND ticket.agent_instance_id = target_agent_id AND ticket.state = 'issued'
    RETURNING ticket.attempts INTO updated;
    IF updated IS NULL THEN
        RAISE EXCEPTION 'upload ticket is not usable' USING ERRCODE = 'PTA12';
    END IF;
    RETURN updated;
END
$$;

-- THE commit: the only step that lets the AGENT release its copy. Idempotent for a committed ticket.
CREATE FUNCTION tarantula.commit_artifact_upload(
    target_agent_id bytea, target_organization_id text, target_ticket_id bytea)
RETURNS TABLE (artifact_id bytea, central_commit_id bytea, committed_at_unix bigint, deduplicated boolean,
               sha256 bytea, size_bytes bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    held tarantula.artifact_upload_tickets%ROWTYPE;
    existing bytea;
    target bytea;
    was_deduplicated boolean := FALSE;
    commit_id bytea := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    moment timestamptz;
BEGIN
    SELECT * INTO held FROM tarantula.artifact_upload_tickets ticket
    WHERE ticket.id = target_ticket_id AND ticket.organization_id = target_organization_id
        AND ticket.agent_instance_id = target_agent_id
    FOR UPDATE;
    IF NOT FOUND OR NOT tarantula.artifact_agent_bound(target_agent_id, target_organization_id) THEN
        RAISE EXCEPTION 'upload ticket is unknown' USING ERRCODE = 'PTA11';
    END IF;
    IF held.state = 'committed' THEN
        RETURN QUERY SELECT held.committed_artifact_id, held.central_commit_id,
            floor(extract(epoch FROM held.committed_at))::bigint, held.deduplicated,
            held.expected_sha256, held.expected_size;
        RETURN;
    END IF;
    IF held.state <> 'issued' OR held.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'upload ticket is not usable' USING ERRCODE = 'PTA12';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
        'artifact|' || held.organization_id || '|' || COALESCE(held.asset_id, '') || '|'
        || held.representation || '|' || encode(held.expected_sha256, 'hex'), 0));
    SELECT stored.id INTO existing FROM tarantula.config_artifacts stored
    WHERE stored.organization_id = held.organization_id
        AND stored.asset_id IS NOT DISTINCT FROM held.asset_id
        AND stored.representation = held.representation
        AND stored.sha256 = held.expected_sha256 AND stored.state = 'committed'
        AND stored.size_bytes = held.expected_size;
    IF existing IS NOT NULL THEN
        UPDATE tarantula.config_artifacts SET reference_count = reference_count + 1 WHERE id = existing;
        target := existing;
        was_deduplicated := TRUE;
    ELSE
        INSERT INTO tarantula.config_artifacts (
            id, organization_id, asset_id, representation, sha256, size_bytes, created_by_agent)
        VALUES (held.artifact_id, held.organization_id, held.asset_id, held.representation,
            held.expected_sha256, held.expected_size, held.agent_instance_id);
        target := held.artifact_id;
    END IF;
    moment := clock_timestamp();
    UPDATE tarantula.artifact_upload_tickets
    SET state = 'committed', committed_at = moment, central_commit_id = commit_id,
        committed_artifact_id = target, deduplicated = was_deduplicated
    WHERE id = held.id;
    RETURN QUERY SELECT target, commit_id, floor(extract(epoch FROM moment))::bigint, was_deduplicated,
        held.expected_sha256, held.expected_size;
END
$$;

-- Orphan sweeping: is this staging file (by ticket) or final file (by artifact) still wanted? A
-- ticket is live while issued and unexpired; a final file is wanted while it is a committed
-- artifact or the target of a live ticket (between the rename and the commit).
CREATE FUNCTION tarantula.artifact_file_is_orphan(file_kind text, file_id bytea)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT CASE file_kind
        WHEN 'staging' THEN NOT EXISTS (
            SELECT 1 FROM tarantula.artifact_upload_tickets ticket
            WHERE ticket.id = file_id AND ticket.state = 'issued' AND ticket.expires_at > clock_timestamp())
        WHEN 'final' THEN NOT EXISTS (
            SELECT 1 FROM tarantula.config_artifacts stored WHERE stored.id = file_id AND stored.state = 'committed')
            AND NOT EXISTS (
            SELECT 1 FROM tarantula.artifact_upload_tickets ticket
            WHERE ticket.artifact_id = file_id AND ticket.state = 'issued' AND ticket.expires_at > clock_timestamp())
        ELSE FALSE
    END
$$;

REVOKE ALL ON FUNCTION tarantula.authenticate_artifact_agent(bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.artifact_agent_bound(bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.issue_artifact_ticket(bytea, text, text, text, bytea, bigint, bigint, integer, bytea, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.open_artifact_ticket(bytea, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.fail_artifact_upload(bytea, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.commit_artifact_upload(bytea, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.artifact_file_is_orphan(text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.authenticate_artifact_agent(bytea, text) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.issue_artifact_ticket(bytea, text, text, text, bytea, bigint, bigint, integer, bytea, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.open_artifact_ticket(bytea, text, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.fail_artifact_upload(bytea, text, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.commit_artifact_upload(bytea, text, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.artifact_file_is_orphan(text, bytea) TO tarantula_runtime;
