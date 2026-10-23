-- DEC-094: installation-wide "Geral" settings. A single row, readable by any active session and
-- changed only by a global administrator, always through the SECURITY DEFINER functions below;
-- the runtime role has no direct table privilege. The time zone is a display default only and
-- never feeds trusted-time decisions.
CREATE TABLE tarantula.instance_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    instance_name text NOT NULL DEFAULT 'Tarantula'
        CHECK (char_length(instance_name) BETWEEN 1 AND 80
            AND instance_name = btrim(instance_name)
            AND instance_name !~ '[[:cntrl:]]'),
    -- Optional, informational. http(s) only, no embedded credentials, no fragment, no whitespace.
    public_url text
        CHECK (public_url IS NULL OR (char_length(public_url) <= 2048
            AND public_url ~ '^https?://[^/?#@[:space:]]+([/?][^#[:space:]]*)?$')),
    -- Membership in pg_timezone_names is checked by update_instance_settings (a CHECK cannot read it).
    timezone text NOT NULL DEFAULT 'America/Sao_Paulo' CHECK (char_length(timezone) BETWEEN 1 AND 64),
    locale text NOT NULL DEFAULT 'pt-BR' CHECK (locale IN ('pt-BR')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by text REFERENCES tarantula.users(id)
);

INSERT INTO tarantula.instance_settings (singleton) VALUES (true);

ALTER TABLE tarantula.instance_settings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.instance_settings FROM PUBLIC, tarantula_runtime;

-- The functions run as the table owner, so forced RLS applies to them as well: the policies
-- re-verify the live session recorded in the transaction context.
CREATE POLICY instance_settings_read ON tarantula.instance_settings
    FOR SELECT
    USING (tarantula.runtime_session_context_matches());
CREATE POLICY instance_settings_write ON tarantula.instance_settings
    FOR UPDATE
    USING (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator())
    WITH CHECK (tarantula.runtime_session_context_matches() AND tarantula.is_global_administrator());
ALTER TABLE tarantula.instance_settings FORCE ROW LEVEL SECURITY;

CREATE FUNCTION tarantula.read_instance_settings()
RETURNS TABLE(instance_name text, public_url text, timezone text, locale text,
    revision bigint, updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
BEGIN
    IF NOT tarantula.runtime_session_context_matches() THEN
        RAISE EXCEPTION 'instance settings denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT s.instance_name, s.public_url, s.timezone, s.locale, s.revision,
        floor(extract(epoch FROM s.updated_at))::bigint, s.updated_by
    FROM tarantula.instance_settings s WHERE s.singleton;
END
$$;

-- NULL for a name/timezone/locale argument leaves the field unchanged; the URL is cleared with
-- set_public_url = true and new_public_url = NULL. `updated` is false on a stale revision.
CREATE FUNCTION tarantula.update_instance_settings(
    expected_revision bigint,
    new_instance_name text,
    set_public_url boolean,
    new_public_url text,
    new_timezone text,
    new_locale text
)
RETURNS TABLE(updated boolean, instance_name text, public_url text, timezone text, locale text,
    revision bigint, updated_at_unix_seconds bigint, updated_by text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
#variable_conflict use_column
DECLARE
    did_update boolean;
BEGIN
    IF NOT tarantula.runtime_session_context_matches() OR NOT tarantula.is_global_administrator() THEN
        RAISE EXCEPTION 'instance settings denied' USING ERRCODE = '42501';
    END IF;
    IF expected_revision IS NULL OR expected_revision < 1 THEN
        RAISE EXCEPTION 'invalid instance settings request' USING ERRCODE = '22023';
    END IF;
    IF new_timezone IS NOT NULL AND (
        new_timezone ~ '^(posix|right)/'
        OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names zone WHERE zone.name = new_timezone)
    ) THEN
        RAISE EXCEPTION 'unknown time zone' USING ERRCODE = '22023';
    END IF;

    UPDATE tarantula.instance_settings AS s
    SET instance_name = COALESCE(new_instance_name, s.instance_name),
        public_url = CASE WHEN set_public_url THEN new_public_url ELSE s.public_url END,
        timezone = COALESCE(new_timezone, s.timezone),
        locale = COALESCE(new_locale, s.locale),
        revision = s.revision + 1,
        updated_at = clock_timestamp(),
        updated_by = tarantula.current_user_id()
    WHERE s.singleton AND s.revision = expected_revision;
    did_update := FOUND;

    RETURN QUERY SELECT did_update, s.instance_name, s.public_url, s.timezone, s.locale, s.revision,
        floor(extract(epoch FROM s.updated_at))::bigint, s.updated_by
    FROM tarantula.instance_settings s WHERE s.singleton;
END
$$;

REVOKE ALL ON FUNCTION tarantula.read_instance_settings() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.update_instance_settings(bigint, text, boolean, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.read_instance_settings() TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.update_instance_settings(bigint, text, boolean, text, text, text) TO tarantula_runtime;
