-- 03-T9 (DEC-021): credential profiles per organization and their link to assets.
--
--   * `credential_profiles` holds only what an administrator may SEE: name, type, description,
--     the non-secret identifier (user name), validity, revisions and the logical deletion mark.
--   * `credential_secrets` holds the secret, encrypted by the SERVER (AES-256-GCM, AAD =
--     organization + profile + secret revision). The runtime may write it but cannot read the
--     ciphertext back: its SELECT is limited to the key columns. Delivery to the AGENT (03-T10)
--     must grant the two columns it needs in ITS migration, so reading stays a visible decision.
--   * `asset_credentials` links an asset to a profile with a priority. Both references are
--     composite (organization, id): a link never crosses organizations. A profile that something
--     still links to cannot be deleted; a deleted profile cannot be linked (guards below, over the
--     locks the handlers take).
--   * Everything is the administrators' (global, or an active organization administrator of an
--     active organization): the same shape as `sites`, but with no read access for other members.

CREATE FUNCTION tarantula.is_organization_administrator(target_organization_id text) RETURNS boolean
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
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
            )
        )
$$;
REVOKE ALL ON FUNCTION tarantula.is_organization_administrator(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.is_organization_administrator(text) TO tarantula_runtime;

CREATE TABLE tarantula.credential_profiles (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    name text NOT NULL
        CHECK (char_length(name) BETWEEN 1 AND 160 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    kind text NOT NULL CHECK (kind IN (
        'ssh_password', 'ssh_key', 'telnet_password', 'snmp_v2c', 'snmp_v3', 'https_token', 'https_basic')),
    description text CHECK (description IS NULL OR (char_length(description) <= 500 AND description !~ '[[:cntrl:]]')),
    -- The identifier that is NOT secret (login, SNMPv3 security name). Required where the protocol
    -- has one, absent where it has none, optional for Telnet (some devices ask only a password).
    username text CHECK (username IS NULL OR (
        char_length(username) BETWEEN 1 AND 128 AND username = btrim(username) AND username !~ '[[:cntrl:]]')),
    expires_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    -- Moves only when the secret is replaced; it is part of the AAD of the ciphertext.
    secret_revision bigint NOT NULL DEFAULT 1 CHECK (secret_revision > 0),
    deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization_id, id),
    CONSTRAINT credential_profiles_username_by_kind CHECK (
        CASE WHEN kind IN ('snmp_v2c', 'https_token') THEN username IS NULL
             WHEN kind IN ('ssh_password', 'ssh_key', 'snmp_v3', 'https_basic') THEN username IS NOT NULL
             ELSE true END)
);

-- Unique per organization without regard to case, among the profiles that exist.
CREATE UNIQUE INDEX credential_profiles_name_per_organization
    ON tarantula.credential_profiles (organization_id, lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE tarantula.credential_secrets (
    credential_id text PRIMARY KEY,
    organization_id text NOT NULL,
    scheme smallint NOT NULL DEFAULT 1 CHECK (scheme = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 17 AND 65536),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id, credential_id)
        REFERENCES tarantula.credential_profiles (organization_id, id) ON DELETE CASCADE
);

CREATE TABLE tarantula.asset_credentials (
    organization_id text NOT NULL,
    asset_id text NOT NULL,
    credential_id text NOT NULL,
    priority integer NOT NULL CHECK (priority BETWEEN 1 AND 100),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, asset_id, credential_id),
    -- A purged asset takes its links with it; the profile is NOT deleted by a link going away.
    FOREIGN KEY (organization_id, asset_id)
        REFERENCES tarantula.assets (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, credential_id)
        REFERENCES tarantula.credential_profiles (organization_id, id)
);
CREATE INDEX asset_credentials_by_credential ON tarantula.asset_credentials (organization_id, credential_id);

-- What the profile may become: identity columns are fixed by the column grants below; here the
-- rules that need the old row. A deleted profile is frozen (no resurrection, no edit); the secret
-- revision only goes forward by one; a profile with links cannot be marked deleted.
CREATE FUNCTION tarantula.credential_profiles_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF OLD.deleted_at IS NOT NULL THEN
        RAISE EXCEPTION 'a deleted credential profile cannot change' USING ERRCODE = '42501';
    END IF;
    IF NEW.secret_revision NOT IN (OLD.secret_revision, OLD.secret_revision + 1) THEN
        RAISE EXCEPTION 'the secret revision only advances by one' USING ERRCODE = '42501';
    END IF;
    IF NEW.deleted_at IS NOT NULL AND EXISTS (
        SELECT 1 FROM tarantula.asset_credentials link
        WHERE link.organization_id = OLD.organization_id AND link.credential_id = OLD.id
    ) THEN
        RAISE EXCEPTION 'the credential profile is linked to assets' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER credential_profiles_guard BEFORE UPDATE ON tarantula.credential_profiles
    FOR EACH ROW EXECUTE FUNCTION tarantula.credential_profiles_guard();

-- Linking takes a share lock on the profile (it conflicts with the update that deletes it), so a
-- deletion and a link cannot both succeed; a deleted profile is refused.
CREATE FUNCTION tarantula.asset_credentials_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    PERFORM 1 FROM tarantula.credential_profiles profile
    WHERE profile.organization_id = NEW.organization_id AND profile.id = NEW.credential_id
        AND profile.deleted_at IS NULL
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the credential profile is not available' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_credentials_guard BEFORE INSERT OR UPDATE OF credential_id ON tarantula.asset_credentials
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_credentials_guard();

ALTER TABLE tarantula.credential_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.credential_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.credential_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.credential_secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.asset_credentials FORCE ROW LEVEL SECURITY;

CREATE POLICY credential_profiles_administrators ON tarantula.credential_profiles
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY credential_secrets_administrators ON tarantula.credential_secrets
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));
CREATE POLICY asset_credentials_administrators ON tarantula.asset_credentials
    USING (tarantula.is_organization_administrator(organization_id))
    WITH CHECK (tarantula.is_organization_administrator(organization_id));

REVOKE ALL ON tarantula.credential_profiles, tarantula.credential_secrets, tarantula.asset_credentials
    FROM PUBLIC, tarantula_runtime;
-- No DELETE on profiles (logical deletion) and no UPDATE of organization, kind or id.
GRANT SELECT, INSERT ON tarantula.credential_profiles TO tarantula_runtime;
GRANT UPDATE (name, description, username, expires_at, revision, secret_revision, deleted_at, updated_at)
    ON tarantula.credential_profiles TO tarantula_runtime;
-- The runtime writes the secret but reads only the key columns (see the header).
GRANT INSERT (credential_id, organization_id, nonce, ciphertext) ON tarantula.credential_secrets TO tarantula_runtime;
GRANT SELECT (credential_id, organization_id, scheme) ON tarantula.credential_secrets TO tarantula_runtime;
GRANT UPDATE (nonce, ciphertext, updated_at) ON tarantula.credential_secrets TO tarantula_runtime;
GRANT DELETE ON tarantula.credential_secrets TO tarantula_runtime;
GRANT SELECT, INSERT, DELETE ON tarantula.asset_credentials TO tarantula_runtime;
GRANT UPDATE (priority, revision, updated_at) ON tarantula.asset_credentials TO tarantula_runtime;

-- Key check value: the first `serve` that has TARANTULA_CREDENTIAL_KEY records HMAC(subkey, "kcv") here;
-- every later start compares and REFUSES to start with a key that does not match (a wrong key would
-- seal new secrets that the old ones' key cannot open, and the other way round). One row, no UPDATE or
-- DELETE for the runtime, which cannot even read it: it goes through the routine below, which only
-- inserts when the row is absent (so the first key stays) and returns the stored value. `scheme`
-- names the derivation of the value; a future key rotation adds a scheme and a re-sealing step in a
-- migration/maintenance command (not here), it never edits this row from the application.
CREATE TABLE tarantula.credential_key_check (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    scheme smallint NOT NULL DEFAULT 1 CHECK (scheme = 1),
    check_value bytea NOT NULL CHECK (octet_length(check_value) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE tarantula.credential_key_check ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.credential_key_check FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_key_check_owner_role ON tarantula.credential_key_check
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.credential_key_check'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.credential_key_check'::regclass));
REVOKE ALL ON tarantula.credential_key_check FROM PUBLIC, tarantula_runtime;

CREATE FUNCTION tarantula.register_credential_key_check(candidate bytea)
RETURNS TABLE(stored_scheme smallint, stored_value bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF candidate IS NULL OR octet_length(candidate) <> 32 THEN
        RAISE EXCEPTION 'invalid credential key check value' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tarantula.credential_key_check (check_value) VALUES (candidate)
        ON CONFLICT (singleton) DO NOTHING;
    RETURN QUERY SELECT check_row.scheme, check_row.check_value
        FROM tarantula.credential_key_check check_row;
END
$$;
REVOKE ALL ON FUNCTION tarantula.register_credential_key_check(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.register_credential_key_check(bytea) TO tarantula_runtime;
