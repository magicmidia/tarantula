-- 02-T16 (trilha L3): administration of the AGENTs of an organization, read side and label.
--   * `agent_organization_bindings.label`: what THIS organization calls the AGENT (per vinculo, so a
--     shared AGENT carries one label per organization and one organization never sees or changes the
--     other's). The binding `revision` is the ETag of the label.
--   * `agent_identities.reported_*`: what the AGENT itself reports (version, platform). Nothing in
--     the SERVER writes them yet; the hello of the session protocol (trilha L1, proto v1.1) does.
--     They stay NULL until then and the API shows them as absent, never as a guess.
--   * Four SECURITY DEFINER routines are the only way the runtime reaches these tables (it has no
--     privilege on them, 0017). Each one re-checks the caller INSIDE the database from the session
--     context (live session, global administrator or an active vinculo in the organization of the
--     request), so the rule does not rest on the handler alone.
-- `last_seen_at` belongs to the AGENT process, which is one and shared by every organization it is
-- bound to. While the vinculo is ACTIVE the organization sees it as it is. Once the vinculo is not
-- active (revoked, or suspended by the lifecycle) the routines show LEAST(last contact, end of the
-- vinculo), or NULL when the end is not recorded, and nothing the AGENT reported: an organization
-- that left does not learn what the AGENT does for the others afterwards (Revisão Sênior M3).
-- Presence (online / delayed / offline) is NOT stored: it is derived from `last_seen_at` by the
-- SERVER with the injected clock. It says whether the AGENT is talking to the SERVER, nothing
-- about the state of any asset.

ALTER TABLE tarantula.agent_organization_bindings
    ADD COLUMN label text CONSTRAINT agent_binding_label_size
        CHECK (label IS NULL OR char_length(label) BETWEEN 1 AND 80);

ALTER TABLE tarantula.agent_identities
    ADD COLUMN reported_version text CONSTRAINT agent_reported_version_size
        CHECK (reported_version IS NULL OR char_length(reported_version) BETWEEN 1 AND 64),
    ADD COLUMN reported_platform text CONSTRAINT agent_reported_platform_size
        CHECK (reported_platform IS NULL OR char_length(reported_platform) BETWEEN 1 AND 64),
    ADD COLUMN reported_at timestamptz;

-- May the caller read (or, with `require_administrator`, administer) the AGENTs of this
-- organization? A live session first; then the global administrator (any existing organization,
-- suspended included, DEC-060/067) or an active member of an ACTIVE organization, the same one the
-- request names. Not an authorization of its own: `authorization::require` decided before, this
-- keeps a handler mistake from reaching the rows.
CREATE FUNCTION tarantula.agent_admin_access(target_organization_id text, require_administrator boolean)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT target_organization_id IS NOT NULL
       AND tarantula.runtime_session_context_matches()
       AND EXISTS (
            SELECT 1
            FROM tarantula.organizations organization
            WHERE organization.id = target_organization_id
              AND (
                  tarantula.is_global_administrator()
                  OR (
                      organization.status = 'active'
                      AND target_organization_id = tarantula.current_organization_id()
                      AND EXISTS (
                          SELECT 1
                          FROM tarantula.memberships membership
                          WHERE membership.organization_id = target_organization_id
                            AND membership.user_id = tarantula.current_user_id()
                            AND membership.status = 'active'
                            AND (NOT require_administrator OR membership.role = 'organization_administrator')
                      )
                  )
              )
       )
$$;

-- The AGENTs bound (active or revoked) to the organization, by identifier, keyset paged. A binding
-- of ANOTHER organization never appears, whoever asks (DEC-013/030).
CREATE FUNCTION tarantula.list_organization_agents(
    target_organization_id text,
    cursor_agent_instance_id bytea,
    page_limit integer
)
RETURNS TABLE(
    agent_instance_id bytea,
    label text,
    binding_status text,
    binding_revision bigint,
    bound_at_unix_seconds bigint,
    binding_revoked_at_unix_seconds bigint,
    identity_status text,
    last_seen_at_unix_seconds bigint,
    reported_version text,
    reported_platform text,
    reported_at_unix_seconds bigint
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT binding.agent_instance_id,
           binding.label,
           binding.status,
           binding.revision,
           floor(extract(epoch FROM binding.created_at))::bigint,
           floor(extract(epoch FROM binding.revoked_at))::bigint,
           identity.status,
           CASE WHEN binding.status = 'active' THEN floor(extract(epoch FROM identity.last_seen_at))::bigint
                WHEN identity.last_seen_at IS NULL OR binding.revoked_at IS NULL THEN NULL
                ELSE floor(extract(epoch FROM LEAST(identity.last_seen_at, binding.revoked_at)))::bigint
           END,
           CASE WHEN binding.status = 'active' THEN identity.reported_version END,
           CASE WHEN binding.status = 'active' THEN identity.reported_platform END,
           CASE WHEN binding.status = 'active' THEN floor(extract(epoch FROM identity.reported_at))::bigint END
    FROM tarantula.agent_organization_bindings binding
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = binding.agent_instance_id
    WHERE binding.organization_id = target_organization_id
      AND tarantula.agent_admin_access(target_organization_id, false)
      AND (cursor_agent_instance_id IS NULL OR binding.agent_instance_id > cursor_agent_instance_id)
    ORDER BY binding.agent_instance_id
    LIMIT LEAST(GREATEST(page_limit, 1), 101)
$$;

-- One AGENT of the organization; no row for an identifier bound only to another organization (or to
-- none), exactly as for one that does not exist.
CREATE FUNCTION tarantula.get_organization_agent(target_organization_id text, target_agent_instance_id bytea)
RETURNS TABLE(
    agent_instance_id bytea,
    label text,
    binding_status text,
    binding_revision bigint,
    bound_at_unix_seconds bigint,
    binding_revoked_at_unix_seconds bigint,
    identity_status text,
    last_seen_at_unix_seconds bigint,
    reported_version text,
    reported_platform text,
    reported_at_unix_seconds bigint
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT binding.agent_instance_id,
           binding.label,
           binding.status,
           binding.revision,
           floor(extract(epoch FROM binding.created_at))::bigint,
           floor(extract(epoch FROM binding.revoked_at))::bigint,
           identity.status,
           CASE WHEN binding.status = 'active' THEN floor(extract(epoch FROM identity.last_seen_at))::bigint
                WHEN identity.last_seen_at IS NULL OR binding.revoked_at IS NULL THEN NULL
                ELSE floor(extract(epoch FROM LEAST(identity.last_seen_at, binding.revoked_at)))::bigint
           END,
           CASE WHEN binding.status = 'active' THEN identity.reported_version END,
           CASE WHEN binding.status = 'active' THEN identity.reported_platform END,
           CASE WHEN binding.status = 'active' THEN floor(extract(epoch FROM identity.reported_at))::bigint END
    FROM tarantula.agent_organization_bindings binding
    JOIN tarantula.agent_identities identity ON identity.agent_instance_id = binding.agent_instance_id
    WHERE binding.organization_id = target_organization_id
      AND binding.agent_instance_id = target_agent_instance_id
      AND tarantula.agent_admin_access(target_organization_id, false)
$$;

-- Sets (or, with NULL, clears) the label of the binding and moves its revision, if the caller's
-- revision is the current one. Returns `updated`, `not_found`, `binding_not_active` or
-- `revision_conflict`; a caller that
-- is not an administrator of the organization (or the global administrator) gets an error (42501),
-- never a hint about the row. The row is locked first, so two concurrent changes cannot both pass.
CREATE FUNCTION tarantula.set_agent_binding_label(
    target_organization_id text,
    target_agent_instance_id bytea,
    expected_revision bigint,
    new_label text
)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    current_revision bigint;
    current_status text;
BEGIN
    IF NOT tarantula.agent_admin_access(target_organization_id, true) THEN
        RAISE EXCEPTION 'agent administration denied' USING ERRCODE = '42501';
    END IF;
    IF target_agent_instance_id IS NULL OR octet_length(target_agent_instance_id) <> 16
       OR expected_revision IS NULL OR expected_revision < 1
       OR (new_label IS NOT NULL AND char_length(new_label) NOT BETWEEN 1 AND 80) THEN
        RAISE EXCEPTION 'invalid agent label request' USING ERRCODE = '22023';
    END IF;
    SELECT binding.revision, binding.status INTO current_revision, current_status
    FROM tarantula.agent_organization_bindings binding
    WHERE binding.organization_id = target_organization_id
      AND binding.agent_instance_id = target_agent_instance_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_found';
    END IF;
    -- A vinculo that is not active (revoked, or suspended by the lifecycle) is history: no label.
    IF current_status <> 'active' THEN
        RETURN 'binding_not_active';
    END IF;
    IF current_revision <> expected_revision THEN
        RETURN 'revision_conflict';
    END IF;
    UPDATE tarantula.agent_organization_bindings binding
    SET label = new_label, revision = binding.revision + 1
    WHERE binding.organization_id = target_organization_id
      AND binding.agent_instance_id = target_agent_instance_id;
    RETURN 'updated';
END
$$;

REVOKE ALL ON FUNCTION tarantula.agent_admin_access(text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.list_organization_agents(text, bytea, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.get_organization_agent(text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.set_agent_binding_label(text, bytea, bigint, text) FROM PUBLIC;
-- `agent_admin_access` is called only from the routines below (as their owner): the runtime gets no
-- EXECUTE on it.
GRANT EXECUTE ON FUNCTION tarantula.list_organization_agents(text, bytea, integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.get_organization_agent(text, bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.set_agent_binding_label(text, bytea, bigint, text) TO tarantula_runtime;
