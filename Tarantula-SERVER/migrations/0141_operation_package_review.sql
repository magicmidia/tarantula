-- 02-T13, review fixes (A2): the package ceiling is measured and each organization's package travels in
-- its own frame (CONTRATO-OND-03, "Pacote de operacao").
--
--   * The body ceiling goes from 1 MiB to 4 MiB (`operation_packages` CHECK and `store_operation_package`):
--     with UUID identifiers an asset with one schedule, one host key and one credential reference weighs
--     ~450 bytes, so 5 000 assets are ~2.2 MiB and did not fit the old ceiling the item caps promised.
--   * A package the SERVER cannot issue (over a ceiling) used to leave no trace. `record_operation_package_too_large`
--     audits it ONCE per (AGENT, organization, revision) in `operation_package_oversize`: a persistent
--     condition is retried at every session and must not flood the audit trail.
--   * The audit policy for routine-written rows accepts the new action.
--
-- Nothing of 0140 is edited (it is integrated and immutable): the function is replaced and the
-- constraint recreated here.

ALTER TABLE tarantula.operation_packages DROP CONSTRAINT operation_packages_body_check;
ALTER TABLE tarantula.operation_packages
    ADD CONSTRAINT operation_packages_body_check CHECK (octet_length(body) BETWEEN 1 AND 4194304);

CREATE TABLE tarantula.operation_package_oversize (
    agent_instance_id bytea NOT NULL CHECK (octet_length(agent_instance_id) = 16),
    organization_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (agent_instance_id, organization_id),
    FOREIGN KEY (agent_instance_id, organization_id)
        REFERENCES tarantula.agent_organization_bindings (agent_instance_id, organization_id)
);
ALTER TABLE tarantula.operation_package_oversize ENABLE ROW LEVEL SECURITY;
ALTER TABLE tarantula.operation_package_oversize FORCE ROW LEVEL SECURITY;
CREATE POLICY operation_package_oversize_owner_role ON tarantula.operation_package_oversize
    USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_package_oversize'::regclass))
    WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.operation_package_oversize'::regclass));
REVOKE ALL ON tarantula.operation_package_oversize FROM PUBLIC, tarantula_runtime;

ALTER POLICY audit_events_operation_packages ON tarantula.audit_events
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND action IN ('operation_package.issued', 'operation_package.acked',
                       'operation_package.rejected_by_agent', 'operation_package.too_large')
        AND outcome IN ('accepted', 'completed', 'failed')
    );

-- Records that the package the SERVER would issue as `target_revision` is over a ceiling. Returns true
-- only the first time for that revision (the caller logs then); false for a repetition or when the
-- AGENT's session/binding no longer authorizes the question.
CREATE FUNCTION tarantula.record_operation_package_too_large(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_revision bigint,
    target_content_sha256 bytea,
    ceiling_kind text,
    asset_count integer,
    schedule_count integer,
    host_key_count integer,
    credential_count integer,
    body_bytes bigint
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    recorded_rows integer;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR target_revision IS NULL OR target_revision NOT BETWEEN 1 AND 4611686018427387903
        OR target_content_sha256 IS NULL OR octet_length(target_content_sha256) <> 32
        OR ceiling_kind IS NULL OR ceiling_kind NOT IN ('items', 'bytes')
        OR asset_count IS NULL OR schedule_count IS NULL OR host_key_count IS NULL
        OR credential_count IS NULL OR body_bytes IS NULL THEN
        RAISE EXCEPTION 'invalid operation package oversize record' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id)) THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.operation_package_oversize AS o
        (agent_instance_id, organization_id, revision, content_sha256)
    VALUES (target_agent_id, target_organization_id, target_revision, target_content_sha256)
    ON CONFLICT (agent_instance_id, organization_id) DO UPDATE
    SET revision = excluded.revision, content_sha256 = excluded.content_sha256,
        recorded_at = clock_timestamp()
    WHERE o.revision <> excluded.revision;
    GET DIAGNOSTICS recorded_rows = ROW_COUNT;
    IF recorded_rows = 0 THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, target_organization_id, 'operation_package.too_large', 'failed',
            encode(target_agent_id, 'hex'),
            jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                               'revision', target_revision, 'reason', ceiling_kind,
                               'assets', asset_count, 'status_schedules', schedule_count,
                               'host_keys', host_key_count, 'credentials', credential_count,
                               'body_bytes', body_bytes));
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION tarantula.record_operation_package_too_large(bytea, bigint, text, bigint, bytea, text, integer, integer, integer, integer, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tarantula.record_operation_package_too_large(bytea, bigint, text, bigint, bytea, text, integer, integer, integer, integer, bigint)
    TO tarantula_runtime;

-- Same routine as 0140 with the new body ceiling (4 MiB) and the affected-rows check kept.
CREATE OR REPLACE FUNCTION tarantula.store_operation_package(
    target_agent_id bytea,
    target_session_epoch bigint,
    target_organization_id text,
    target_revision bigint,
    target_content_sha256 bytea,
    target_issued_at_unix bigint,
    target_valid_until_unix bigint,
    target_body bytea,
    target_signature bytea
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    stored_rows integer;
BEGIN
    IF target_agent_id IS NULL OR octet_length(target_agent_id) <> 16
        OR target_organization_id IS NULL OR char_length(target_organization_id) NOT BETWEEN 1 AND 64
        OR target_revision IS NULL OR target_revision NOT BETWEEN 1 AND 4611686018427387903
        OR target_content_sha256 IS NULL OR octet_length(target_content_sha256) <> 32
        OR target_issued_at_unix IS NULL OR target_valid_until_unix IS NULL
        OR target_valid_until_unix <= target_issued_at_unix
        OR target_body IS NULL OR octet_length(target_body) NOT BETWEEN 1 AND 4194304
        OR target_signature IS NULL OR octet_length(target_signature) <> 64 THEN
        RAISE EXCEPTION 'invalid operation package' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tarantula.operation_package_authority(
        target_agent_id, target_session_epoch, target_organization_id)) THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.operation_packages AS p
        (agent_instance_id, organization_id, revision, content_sha256, issued_at, valid_until, body, signature)
    VALUES (target_agent_id, target_organization_id, target_revision, target_content_sha256,
            to_timestamp(target_issued_at_unix), to_timestamp(target_valid_until_unix),
            target_body, target_signature)
    ON CONFLICT (agent_instance_id, organization_id) DO UPDATE
    SET revision = excluded.revision, content_sha256 = excluded.content_sha256,
        issued_at = excluded.issued_at, valid_until = excluded.valid_until,
        body = excluded.body, signature = excluded.signature,
        acked_revision = NULL, acked_at = NULL, ack_stored = NULL, ack_reason = NULL,
        updated_at = clock_timestamp()
    WHERE p.revision < excluded.revision;
    GET DIAGNOSTICS stored_rows = ROW_COUNT;
    IF stored_rows = 0 THEN
        RETURN false;
    END IF;
    INSERT INTO tarantula.audit_events (actor_user_id, organization_id, action, outcome, correlation_id, details)
    VALUES (NULL, target_organization_id, 'operation_package.issued', 'accepted',
            encode(target_agent_id, 'hex'),
            jsonb_build_object('agent_instance_id', encode(target_agent_id, 'hex'),
                               'revision', target_revision,
                               'valid_until_unix_seconds', target_valid_until_unix));
    RETURN true;
END
$$;
