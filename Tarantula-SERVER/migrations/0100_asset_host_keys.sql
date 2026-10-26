-- 03-T5 (DEC-127): SSH host keys of an asset, as reported by the AGENT and decided by an
-- administrator. The AGENT hands a credential only to a device whose key is APPROVED here (and
-- copied to it); a different key is a change, never accepted silently.
--
--   * One row per (asset, fingerprint). The fingerprint is the SHA-256 of the public key in the
--     OpenSSH shape (`SHA256:` + 43 base64 characters); the public key itself is not stored.
--   * States: `candidate` (seen, not decided), `approved`, `revoked` (final). At most ONE approved
--     key per asset and algorithm; approving another one revokes the previous in the same
--     transaction (the application does it; the unique index below refuses anything else).
--   * Everything belongs to the administrators of the organization (global, or an active
--     organization administrator of an active organization), exactly as `credential_profiles`.
--   * The runtime can only INSERT candidates and move a key forward through the columns below. The
--     guard trigger keeps the history honest: a revoked key never changes again, the approval
--     record is written once and names the acting administrator.

CREATE TABLE tarantula.asset_host_keys (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    -- Key TYPES only (the AGENT's list, 0008): `rsa-sha2-512` is a signature, not a key type.
    algorithm text NOT NULL CHECK (algorithm IN (
        'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
    state text NOT NULL DEFAULT 'candidate' CHECK (state IN ('candidate', 'approved', 'revoked')),
    approved_by text REFERENCES tarantula.users(id),
    approved_at timestamptz,
    revoked_by text REFERENCES tarantula.users(id),
    revoked_at timestamptz,
    first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen_count bigint NOT NULL DEFAULT 1 CHECK (seen_count > 0),
    -- Moves on decisions only (approve, revoke), never on observations: the ETag of a key that is
    -- merely seen again must not make an administrator's `If-Match` stale.
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, asset_id, fingerprint),
    -- A purged asset takes its keys with it.
    FOREIGN KEY (organization_id, asset_id)
        REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT asset_host_keys_approval_recorded CHECK (
        (state = 'approved') = (approved_by IS NOT NULL AND revoked_by IS NULL)
        OR state = 'revoked'
    ),
    CONSTRAINT asset_host_keys_revocation_recorded CHECK (
        (state = 'revoked') = (revoked_by IS NOT NULL AND revoked_at IS NOT NULL)
    ),
    CONSTRAINT asset_host_keys_approved_at_pair CHECK ((approved_by IS NULL) = (approved_at IS NULL))
);

CREATE UNIQUE INDEX asset_host_keys_one_approved
    ON tarantula.asset_host_keys (organization_id, asset_id, algorithm) WHERE state = 'approved';
CREATE INDEX asset_host_keys_by_asset
    ON tarantula.asset_host_keys (organization_id, asset_id, created_at, id);

-- What a key may become. A revoked key is final (it can still be SEEN again: counters move). The
-- approval record is written once; approving or revoking names the acting administrator, taken
-- from the session context and not from the request.
CREATE FUNCTION tarantula.asset_host_keys_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF OLD.state = 'revoked' AND (
        NEW.state <> 'revoked'
        OR NEW.approved_by IS DISTINCT FROM OLD.approved_by
        OR NEW.approved_at IS DISTINCT FROM OLD.approved_at
        OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by
        OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
    ) THEN
        RAISE EXCEPTION 'a revoked host key is final' USING ERRCODE = '42501';
    END IF;
    IF OLD.state = 'approved' AND NEW.state = 'candidate' THEN
        RAISE EXCEPTION 'an approved host key cannot go back to candidate' USING ERRCODE = '42501';
    END IF;
    IF OLD.approved_at IS NOT NULL AND (
        NEW.approved_by IS DISTINCT FROM OLD.approved_by OR NEW.approved_at IS DISTINCT FROM OLD.approved_at
    ) THEN
        RAISE EXCEPTION 'the approval record is written once' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'approved' AND OLD.state <> 'approved'
        AND NEW.approved_by IS DISTINCT FROM tarantula.current_user_id() THEN
        RAISE EXCEPTION 'the approver must be the acting user' USING ERRCODE = '42501';
    END IF;
    IF NEW.state = 'revoked' AND OLD.state <> 'revoked'
        AND NEW.revoked_by IS DISTINCT FROM tarantula.current_user_id() THEN
        RAISE EXCEPTION 'the revoker must be the acting user' USING ERRCODE = '42501';
    END IF;
    IF NEW.seen_count < OLD.seen_count THEN
        RAISE EXCEPTION 'the seen counter only grows' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_host_keys_guard BEFORE UPDATE ON tarantula.asset_host_keys
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_host_keys_guard();
REVOKE ALL ON FUNCTION tarantula.asset_host_keys_guard() FROM PUBLIC;

-- Candidates are bounded per asset: a hostile device that shows a new key at every attempt cannot
-- fill the table. The application refuses first (409) under an advisory lock; this is the net.
CREATE FUNCTION tarantula.asset_host_keys_candidate_cap() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.state = 'candidate' AND (
        SELECT count(*) FROM tarantula.asset_host_keys key
        WHERE key.organization_id = NEW.organization_id AND key.asset_id = NEW.asset_id
            AND key.state = 'candidate'
    ) >= 8 THEN
        RAISE EXCEPTION 'too many candidate host keys for this asset' USING ERRCODE = '54000';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_host_keys_candidate_cap BEFORE INSERT ON tarantula.asset_host_keys
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_host_keys_candidate_cap();
REVOKE ALL ON FUNCTION tarantula.asset_host_keys_candidate_cap() FROM PUBLIC;

ALTER TABLE tarantula.asset_host_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_host_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY asset_host_keys_read ON tarantula.asset_host_keys FOR SELECT
    USING (tarantula.is_organization_administrator(organization_id));
-- Only candidates are born: approval and revocation are updates, with their own record.
CREATE POLICY asset_host_keys_insert ON tarantula.asset_host_keys FOR INSERT
    WITH CHECK (
        tarantula.is_organization_administrator(organization_id)
        AND state = 'candidate' AND approved_by IS NULL AND revoked_by IS NULL
    );
CREATE POLICY asset_host_keys_update ON tarantula.asset_host_keys FOR UPDATE
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));

REVOKE ALL ON tarantula.asset_host_keys FROM PUBLIC, tarantula_runtime;
-- No DELETE (history), and no UPDATE of organization, asset, algorithm or fingerprint.
GRANT SELECT, INSERT ON tarantula.asset_host_keys TO tarantula_runtime;
GRANT UPDATE (state, approved_by, approved_at, revoked_by, revoked_at, last_seen_at, seen_count, revision, updated_at)
    ON tarantula.asset_host_keys TO tarantula_runtime;
