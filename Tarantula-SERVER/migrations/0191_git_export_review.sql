-- 03-T17 review fixes over 0190 (which is integrated and immutable).
--
--   A2  A credential profile has ONE purpose, fixed when it is created: `asset` (the default: the
--       profiles of 03-T9 that an asset links and the AGENT receives) or `git_export` (the key or
--       token of a Git destination). Without it the profile that opens a network switch could be
--       pointed at by a Git destination (and the token of a repository linked to an asset, and so
--       delivered to an AGENT). Now:
--         * a `git_export` profile cannot be linked to an asset (`asset_credentials` guard);
--         * a Git destination takes only a `git_export` profile (`git_destinations` guard);
--         * the routine that hands the ciphertext to the exporter answers only for a `git_export`
--           profile, so a destination that was configured before this migration with an `asset`
--           profile stops with `credential_unavailable` (fail closed) until it is pointed at a
--           profile made for it;
--         * the purpose never changes (the runtime has no UPDATE on the column; the trigger holds
--           for the owner as well).
--       Row security is untouched: the column belongs to a table that already has it.

ALTER TABLE tarantula.credential_profiles
    ADD COLUMN purpose text NOT NULL DEFAULT 'asset'
        CONSTRAINT credential_profiles_purpose_known CHECK (purpose IN ('asset', 'git_export'));

CREATE FUNCTION tarantula.credential_profiles_purpose_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NEW.purpose IS DISTINCT FROM OLD.purpose THEN
        RAISE EXCEPTION 'the purpose of a credential profile cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER credential_profiles_purpose_guard BEFORE UPDATE ON tarantula.credential_profiles
    FOR EACH ROW EXECUTE FUNCTION tarantula.credential_profiles_purpose_guard();

-- Linking an asset to a profile made for the Git export is refused (the profile is read as the
-- caller, like the guard of 0080 does: whoever cannot see it cannot link it either).
CREATE FUNCTION tarantula.asset_credentials_purpose_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.credential_profiles profile
        WHERE profile.organization_id = NEW.organization_id AND profile.id = NEW.credential_id
            AND profile.purpose = 'asset'
    ) THEN
        RAISE EXCEPTION 'a credential profile made for the Git export cannot be linked to an asset'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER asset_credentials_purpose_guard BEFORE INSERT OR UPDATE OF credential_id ON tarantula.asset_credentials
    FOR EACH ROW EXECUTE FUNCTION tarantula.asset_credentials_purpose_guard();

-- A Git destination takes only a profile made for it. The profile is read by the owner, as the
-- routine of the exporter does: the policy of the table admits administrators, and a destination is
-- also written by fixtures and tools that are not one.
CREATE FUNCTION tarantula.git_destinations_purpose_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    prior_global text;
    fits boolean;
BEGIN
    IF NEW.credential_id IS NULL THEN
        RETURN NEW;
    END IF;
    prior_global := current_setting('tarantula.global_administrator', true);
    PERFORM set_config('tarantula.global_administrator', 'true', true);
    SELECT EXISTS (
        SELECT 1 FROM tarantula.credential_profiles profile
        WHERE profile.organization_id = NEW.organization_id AND profile.id = NEW.credential_id
            AND profile.purpose = 'git_export'
    ) INTO fits;
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
    IF NOT fits THEN
        RAISE EXCEPTION 'a Git destination takes only a credential profile made for the Git export'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER git_destinations_purpose_guard BEFORE INSERT OR UPDATE OF credential_id ON tarantula.git_destinations
    FOR EACH ROW EXECUTE FUNCTION tarantula.git_destinations_purpose_guard();

-- The ciphertext for the exporter: only a profile of this purpose (0190 gave it for any profile
-- linked to the destination). Same signature and grants, so it replaces the routine in place.
CREATE OR REPLACE FUNCTION tarantula.git_export_credential(p_organization_id text, p_destination_id text)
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
    WHERE d.id = p_destination_id AND d.organization_id = p_organization_id AND p.deleted_at IS NULL
        AND p.purpose = 'git_export';
    PERFORM set_config('tarantula.global_administrator', COALESCE(prior_global, ''), true);
END
$$;
