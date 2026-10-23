CREATE TABLE tarantula.agent_enrollment_grants (
    grant_id text PRIMARY KEY CHECK (grant_id ~ '^[0-9a-f]{32}$'),
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    token_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    status text NOT NULL DEFAULT 'issued' CHECK (status IN ('issued', 'consumed', 'revoked')),
    issued_by text NOT NULL REFERENCES tarantula.users(id),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    CHECK (expires_at > issued_at),
    CHECK ((status = 'consumed') = (consumed_at IS NOT NULL)),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX agent_enrollment_grants_org_created_idx
    ON tarantula.agent_enrollment_grants (organization_id, issued_at DESC, grant_id DESC);

CREATE TABLE tarantula.agent_enrollment_grant_requests (
    actor_user_id text NOT NULL REFERENCES tarantula.users(id),
    organization_id text NOT NULL REFERENCES tarantula.organizations(id),
    idempotency_key text NOT NULL,
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    grant_id text NOT NULL REFERENCES tarantula.agent_enrollment_grants(grant_id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (actor_user_id, organization_id, idempotency_key)
);

CREATE FUNCTION tarantula.runtime_session_context_matches() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT EXISTS (
        SELECT 1
        FROM tarantula.resolve_session(
            decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
        ) session
        WHERE session.user_id = tarantula.current_user_id()
          AND session.is_global_administrator = tarantula.is_global_administrator()
          AND session.account_status = 'active'
          AND session.expires_at > clock_timestamp()
          AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
    )
$$;
REVOKE ALL ON FUNCTION tarantula.runtime_session_context_matches() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.runtime_session_context_matches() TO tarantula_runtime;

DROP POLICY sessions_scope ON tarantula.sessions;
CREATE POLICY sessions_scope ON tarantula.sessions
    FOR SELECT
    USING (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.sessions'::regclass)
        OR (
            current_user = 'tarantula_runtime'
            AND
            tarantula.runtime_session_context_matches()
            AND (tarantula.is_global_administrator()
                OR user_id = tarantula.current_user_id()
                OR token_hash = decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex'))
        )
    );
CREATE POLICY sessions_update_scope ON tarantula.sessions
    FOR UPDATE
    USING (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.sessions'::regclass)
        OR (current_user = 'tarantula_runtime'
            AND tarantula.runtime_session_context_matches()
            AND (tarantula.is_global_administrator() OR user_id = tarantula.current_user_id()))
    )
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.sessions'::regclass)
        OR (current_user = 'tarantula_runtime'
            AND tarantula.runtime_session_context_matches()
            AND (tarantula.is_global_administrator() OR user_id = tarantula.current_user_id()))
    );
CREATE POLICY sessions_insert_scope ON tarantula.sessions
    FOR INSERT
    WITH CHECK (
        current_user = 'tarantula_runtime'
        AND user_id = tarantula.current_user_id()
        OR current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.sessions'::regclass)
    );

ALTER TABLE tarantula.agent_enrollment_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_enrollment_grant_requests ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON tarantula.agent_enrollment_grants, tarantula.agent_enrollment_grant_requests FROM PUBLIC, tarantula_runtime;

CREATE FUNCTION tarantula.issue_agent_enrollment_grant(
    target_organization_id text,
    target_grant_id text,
    target_token_sha256 bytea,
    target_ttl_seconds integer,
    target_idempotency_key text,
    target_request_sha256 bytea
)
RETURNS TABLE(grant_id text, expires_at_unix_seconds bigint, current_status text, created boolean, request_conflict boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    actor_id text;
    actor_is_global boolean;
    context_user_id text := tarantula.current_user_id();
    context_is_global boolean := tarantula.is_global_administrator();
    session_hash text := NULLIF(current_setting('tarantula.session_token_hash', true), '');
    existing_request tarantula.agent_enrollment_grant_requests%ROWTYPE;
    saved_expiry timestamptz;
    saved_status text;
BEGIN
    IF session_hash IS NOT NULL AND session_hash ~ '^[0-9a-f]{64}$' THEN
        SELECT session.user_id, account.is_global_administrator
        INTO actor_id, actor_is_global
        FROM tarantula.resolve_session(decode(session_hash, 'hex')) session
        JOIN tarantula.users account ON account.id = session.user_id
        WHERE session.account_status = 'active'
          AND session.expires_at > clock_timestamp()
          AND session.last_activity_at > clock_timestamp() - interval '15 minutes';
    END IF;
    IF actor_id IS NULL OR actor_id <> context_user_id OR actor_is_global <> context_is_global
       OR target_organization_id IS NULL
       OR target_grant_id IS NULL OR target_grant_id !~ '^[0-9a-f]{32}$'
       OR target_token_sha256 IS NULL OR octet_length(target_token_sha256) <> 32
       OR target_request_sha256 IS NULL OR octet_length(target_request_sha256) <> 32
       OR target_ttl_seconds IS NULL OR target_ttl_seconds < 60 OR target_ttl_seconds > 86400
       OR target_idempotency_key IS NULL OR length(target_idempotency_key) < 8 OR length(target_idempotency_key) > 128 THEN
        RAISE EXCEPTION 'invalid enrollment grant request' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.organizations organization
        WHERE organization.id = target_organization_id
          AND organization.status = 'active'
          AND (actor_is_global OR (
              target_organization_id = tarantula.current_organization_id()
              AND EXISTS (
                  SELECT 1 FROM tarantula.memberships membership
                  WHERE membership.organization_id = target_organization_id
           AND membership.user_id = actor_id
                    AND membership.status = 'active'
                    AND membership.role = 'organization_administrator'
              )
          ))
    ) THEN
        RAISE EXCEPTION 'organization enrollment grant denied' USING ERRCODE = '42501';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(
        actor_id || ':' || target_organization_id || ':' || target_idempotency_key, 0
    ));
    SELECT * INTO existing_request
    FROM tarantula.agent_enrollment_grant_requests request
    WHERE request.actor_user_id = actor_id
      AND request.organization_id = target_organization_id
      AND request.idempotency_key = target_idempotency_key;
    IF FOUND THEN
        IF existing_request.request_sha256 <> target_request_sha256 THEN
            RETURN QUERY SELECT NULL::text, NULL::bigint, NULL::text, false, true;
            RETURN;
        END IF;
        SELECT enrollment_grant.expires_at,
               CASE WHEN enrollment_grant.status = 'issued' AND enrollment_grant.expires_at <= clock_timestamp()
                    THEN 'expired' ELSE enrollment_grant.status END
        INTO saved_expiry, saved_status
        FROM tarantula.agent_enrollment_grants enrollment_grant
        WHERE enrollment_grant.grant_id = existing_request.grant_id;
        RETURN QUERY SELECT existing_request.grant_id,
            floor(extract(epoch FROM saved_expiry))::bigint, saved_status, false, false;
        RETURN;
    END IF;

    INSERT INTO tarantula.agent_enrollment_grants (
        grant_id, organization_id, token_sha256, issued_by, expires_at
    ) VALUES (
        target_grant_id, target_organization_id, target_token_sha256, actor_id,
        clock_timestamp() + make_interval(secs => target_ttl_seconds)
    );
    INSERT INTO tarantula.agent_enrollment_grant_requests (
        actor_user_id, organization_id, idempotency_key, request_sha256, grant_id
    ) VALUES (
        actor_id, target_organization_id, target_idempotency_key, target_request_sha256, target_grant_id
    );
    RETURN QUERY SELECT target_grant_id,
        floor(extract(epoch FROM enrollment_grant.expires_at))::bigint,
        'issued'::text, true, false
    FROM tarantula.agent_enrollment_grants enrollment_grant
    WHERE enrollment_grant.grant_id = target_grant_id;
END
$$;

CREATE FUNCTION tarantula.list_agent_enrollment_grants(target_organization_id text, cursor_issued_at_micros bigint, cursor_grant_id text, page_limit integer)
RETURNS TABLE(grant_id text, status text, issued_at_unix_seconds bigint, expires_at_unix_seconds bigint, consumed_at_unix_seconds bigint, revoked_at_unix_seconds bigint, issued_at_cursor_micros bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
    SELECT enrollment_grant.grant_id,
           CASE WHEN enrollment_grant.status = 'issued' AND enrollment_grant.expires_at <= statement_timestamp()
                THEN 'expired' ELSE enrollment_grant.status END,
           floor(extract(epoch FROM enrollment_grant.issued_at))::bigint,
           floor(extract(epoch FROM enrollment_grant.expires_at))::bigint,
           floor(extract(epoch FROM enrollment_grant.consumed_at))::bigint,
           floor(extract(epoch FROM enrollment_grant.revoked_at))::bigint,
           floor(extract(epoch FROM enrollment_grant.issued_at) * 1000000)::bigint
    FROM tarantula.agent_enrollment_grants enrollment_grant
    JOIN tarantula.organizations organization ON organization.id = enrollment_grant.organization_id
    WHERE enrollment_grant.organization_id = target_organization_id
      AND (organization.status = 'active' OR EXISTS (
          SELECT 1 FROM tarantula.resolve_session(decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')) session
          WHERE session.is_global_administrator AND session.account_status = 'active'
            AND session.expires_at > clock_timestamp()
            AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
      ))
      AND EXISTS (
          SELECT 1 FROM tarantula.resolve_session(decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')) session
          WHERE session.user_id = tarantula.current_user_id()
            AND session.is_global_administrator = tarantula.is_global_administrator()
            AND session.account_status = 'active'
            AND session.expires_at > clock_timestamp()
            AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
      )
      AND (tarantula.is_global_administrator() OR (
          target_organization_id = tarantula.current_organization_id()
          AND EXISTS (
              SELECT 1 FROM tarantula.memberships membership
              WHERE membership.organization_id = target_organization_id
                AND membership.user_id = tarantula.current_user_id()
                AND membership.status = 'active'
                AND membership.role = 'organization_administrator'
          )
      ))
      AND (cursor_issued_at_micros IS NULL OR
          (enrollment_grant.issued_at, enrollment_grant.grant_id) <
          (to_timestamp(cursor_issued_at_micros::numeric / 1000000), cursor_grant_id))
    ORDER BY enrollment_grant.issued_at DESC, enrollment_grant.grant_id DESC
    LIMIT LEAST(GREATEST(page_limit, 1), 101)
$$;

CREATE FUNCTION tarantula.revoke_agent_enrollment_grant(target_organization_id text, target_grant_id text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
BEGIN
    IF target_organization_id IS NULL OR target_grant_id IS NULL THEN
        RAISE EXCEPTION 'organization enrollment grant denied' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM tarantula.organizations organization
        WHERE organization.id = target_organization_id
          AND EXISTS (
              SELECT 1 FROM tarantula.resolve_session(decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')) session
              WHERE session.user_id = tarantula.current_user_id()
                AND session.is_global_administrator = tarantula.is_global_administrator()
                AND session.account_status = 'active'
                AND session.expires_at > clock_timestamp()
                AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
          )
          AND (organization.status = 'active' OR tarantula.is_global_administrator())
          AND (tarantula.is_global_administrator() OR (
              target_organization_id = tarantula.current_organization_id()
              AND EXISTS (
            SELECT 1 FROM tarantula.memberships membership
            WHERE membership.organization_id = target_organization_id
              AND membership.user_id = tarantula.current_user_id()
              AND membership.status = 'active'
              AND membership.role = 'organization_administrator'
              )
          ))
    ) THEN
        RAISE EXCEPTION 'organization enrollment grant denied' USING ERRCODE = '42501';
    END IF;
    UPDATE tarantula.agent_enrollment_grants enrollment_grant
    SET status = 'revoked', revoked_at = clock_timestamp()
    WHERE enrollment_grant.organization_id = target_organization_id
      AND enrollment_grant.grant_id = target_grant_id
      AND enrollment_grant.status = 'issued'
      AND enrollment_grant.expires_at > clock_timestamp();
    RETURN FOUND;
END
$$;

CREATE POLICY agent_enrollment_grants_owner_scope ON tarantula.agent_enrollment_grants
    USING (
        organization_id = tarantula.current_organization_id()
        AND EXISTS (
            SELECT 1 FROM tarantula.resolve_session(
                decode(NULLIF(current_setting('tarantula.session_token_hash', true), ''), 'hex')
            ) session
            WHERE session.user_id = tarantula.current_user_id()
              AND session.is_global_administrator = tarantula.is_global_administrator()
              AND session.account_status = 'active'
              AND session.expires_at > clock_timestamp()
              AND session.last_activity_at > clock_timestamp() - interval '15 minutes'
        )
    )
    WITH CHECK (organization_id = tarantula.current_organization_id());
CREATE POLICY agent_enrollment_grant_requests_owner_scope ON tarantula.agent_enrollment_grant_requests
    USING (
        organization_id = tarantula.current_organization_id()
        AND actor_user_id = tarantula.current_user_id()
    )
    WITH CHECK (
        organization_id = tarantula.current_organization_id()
        AND actor_user_id = tarantula.current_user_id()
    );
ALTER TABLE tarantula.agent_enrollment_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE tarantula.agent_enrollment_grant_requests FORCE ROW LEVEL SECURITY;

REVOKE ALL ON FUNCTION tarantula.issue_agent_enrollment_grant(text,text,bytea,integer,text,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.list_agent_enrollment_grants(text,bigint,text,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.revoke_agent_enrollment_grant(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.issue_agent_enrollment_grant(text,text,bytea,integer,text,bytea) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.list_agent_enrollment_grants(text,bigint,text,integer) TO tarantula_runtime;
GRANT EXECUTE ON FUNCTION tarantula.revoke_agent_enrollment_grant(text,text) TO tarantula_runtime;
