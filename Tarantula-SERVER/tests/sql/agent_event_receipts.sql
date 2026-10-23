-- Run after migrations as a role allowed to SET ROLE tarantula_runtime.
-- The transaction rolls back all synthetic enrollment and receipt rows.
BEGIN;

INSERT INTO tarantula.organizations (id, name, status)
VALUES ('agent-receipt-fixture', 'Agent receipt fixture', 'suspended');

INSERT INTO tarantula.agent_identities (agent_instance_id, certificate_sha256)
VALUES (decode(repeat('11', 16), 'hex'), decode(repeat('22', 32), 'hex'));

INSERT INTO tarantula.agent_organization_bindings
    (agent_instance_id, organization_id, revision)
VALUES (decode(repeat('11', 16), 'hex'), 'agent-receipt-fixture', 7);

SET ROLE tarantula_runtime;

DO $$
DECLARE
    agent_id bytea := decode(repeat('11', 16), 'hex');
    event_id bytea := decode(repeat('33', 16), 'hex');
    payload_hash bytea := decode(repeat('44', 32), 'hex');
    origin_boot_id bytea := decode(repeat('55', 16), 'hex');
    observed_at bigint := 123456789;
    artifact_key text := encode(sha256(convert_to('agent-receipt-fixture', 'UTF8')), 'hex')
        || repeat('33', 16) || repeat('44', 32);
    first_receipt record;
    repeated_receipt record;
    rejected boolean;
BEGIN
    IF has_table_privilege(current_user, 'tarantula.agent_event_receipts', 'SELECT')
        OR has_table_privilege(current_user, 'tarantula.agent_event_receipts', 'INSERT')
        OR NOT has_function_privilege(current_user,
            'tarantula.commit_agent_event(bytea,bigint,text,bigint,bytea,bytea,bytea,bigint,text)', 'EXECUTE')
        OR NOT has_function_privilege(current_user,
            'tarantula.lock_agent_event(bytea,bigint,text,bigint,bytea,bytea,bytea,bigint)', 'EXECUTE') THEN
        RAISE EXCEPTION 'runtime grants are broader or narrower than expected';
    END IF;

    PERFORM tarantula.lock_agent_event(
        agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
        origin_boot_id, observed_at);
    SELECT * INTO first_receipt FROM tarantula.commit_agent_event(
        agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
        origin_boot_id, observed_at, artifact_key);
    IF first_receipt.organization_id <> 'agent-receipt-fixture'
        OR first_receipt.event_id <> event_id
        OR first_receipt.payload_sha256 <> payload_hash
        OR octet_length(first_receipt.central_commit_id) <> 16
        OR first_receipt.committed_at IS NULL THEN
        RAISE EXCEPTION 'initial receipt is incomplete';
    END IF;

    SELECT * INTO repeated_receipt FROM tarantula.commit_agent_event(
        agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
        origin_boot_id, observed_at, artifact_key);
    IF repeated_receipt.central_commit_id <> first_receipt.central_commit_id
        OR repeated_receipt.committed_at <> first_receipt.committed_at THEN
        RAISE EXCEPTION 'idempotent replay changed the receipt';
    END IF;

    rejected := false;
    BEGIN
        PERFORM * FROM tarantula.commit_agent_event(
            agent_id, 1, 'agent-receipt-fixture', 7, event_id,
            decode(repeat('55', 32), 'hex'),
            origin_boot_id, observed_at,
            encode(sha256(convert_to('agent-receipt-fixture', 'UTF8')), 'hex')
                || repeat('33', 16) || repeat('55', 32));
    EXCEPTION WHEN SQLSTATE 'PTA02' THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'different hash with same event ID was accepted';
    END IF;

    rejected := false;
    BEGIN
        PERFORM tarantula.lock_agent_event(
            agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
            decode(repeat('66', 16), 'hex'), observed_at);
    EXCEPTION WHEN SQLSTATE 'PTA02' THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'same payload with changed origin metadata was accepted';
    END IF;

    rejected := false;
    BEGIN
        PERFORM tarantula.lock_agent_event(
            agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
            origin_boot_id, observed_at + 1);
    EXCEPTION WHEN SQLSTATE 'PTA02' THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'lock accepted changed observation time';
    END IF;

    rejected := false;
    BEGIN
        PERFORM * FROM tarantula.commit_agent_event(
            agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
            decode(repeat('66', 16), 'hex'), observed_at, artifact_key);
    EXCEPTION WHEN SQLSTATE 'PTA02' THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'commit accepted changed boot ID';
    END IF;

    rejected := false;
    BEGIN
        PERFORM * FROM tarantula.commit_agent_event(
            agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
            origin_boot_id, observed_at + 1, artifact_key);
    EXCEPTION WHEN SQLSTATE 'PTA02' THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'commit accepted changed observation time';
    END IF;

    SELECT * INTO repeated_receipt FROM tarantula.commit_agent_event(
        agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
        origin_boot_id, observed_at, artifact_key);
    IF repeated_receipt.payload_sha256 <> first_receipt.payload_sha256
        OR repeated_receipt.central_commit_id <> first_receipt.central_commit_id THEN
        RAISE EXCEPTION 'conflict changed the persisted hash or commit ID';
    END IF;

    SELECT * INTO repeated_receipt FROM tarantula.commit_agent_event(
        agent_id, 1, 'agent-receipt-fixture', 8, event_id, payload_hash,
        origin_boot_id, observed_at, artifact_key);
    IF repeated_receipt.central_commit_id <> first_receipt.central_commit_id THEN
        RAISE EXCEPTION 'idempotent replay after binding revision change changed receipt';
    END IF;

    rejected := false;
    BEGIN
        PERFORM * FROM tarantula.commit_agent_event(
            agent_id, 1, 'agent-receipt-fixture', 7, event_id, payload_hash,
            origin_boot_id, observed_at,
            '../' || artifact_key);
    EXCEPTION WHEN invalid_parameter_value THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'unsafe artifact key was accepted';
    END IF;

    rejected := false;
    BEGIN
        PERFORM 1 FROM tarantula.agent_event_receipts;
    EXCEPTION WHEN insufficient_privilege THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'runtime selected receipts directly';
    END IF;

    rejected := false;
    BEGIN
        INSERT INTO tarantula.agent_event_receipts DEFAULT VALUES;
    EXCEPTION WHEN insufficient_privilege THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'runtime inserted a receipt directly';
    END IF;
END
$$;

RESET ROLE;

DO $$
BEGIN
    IF (SELECT count(*) FROM tarantula.agent_event_receipts
        WHERE organization_id = 'agent-receipt-fixture') <> 1
        OR (SELECT payload_sha256 FROM tarantula.agent_event_receipts
            WHERE organization_id = 'agent-receipt-fixture') <> decode(repeat('44', 32), 'hex') THEN
        RAISE EXCEPTION 'conflicting replay changed persisted content';
    END IF;
END
$$;

UPDATE tarantula.agent_organization_bindings SET status = 'revoked', revision = 8,
    revoked_at = clock_timestamp()
WHERE organization_id = 'agent-receipt-fixture';

SET ROLE tarantula_runtime;

DO $$
DECLARE
    rejected boolean := false;
    repeated_receipt record;
BEGIN
    SELECT * INTO repeated_receipt FROM tarantula.commit_agent_event(
        decode(repeat('11', 16), 'hex'), 1, 'agent-receipt-fixture', 7,
        decode(repeat('33', 16), 'hex'), decode(repeat('44', 32), 'hex'),
        decode(repeat('55', 16), 'hex'), 123456789,
        encode(sha256(convert_to('agent-receipt-fixture', 'UTF8')), 'hex')
            || repeat('33', 16) || repeat('44', 32));
    IF octet_length(repeated_receipt.central_commit_id) <> 16 THEN
        RAISE EXCEPTION 'accepted event could not be reconciled after binding revocation';
    END IF;

    BEGIN
        PERFORM tarantula.lock_agent_event(
            decode(repeat('11', 16), 'hex'), 1, 'agent-receipt-fixture', 8,
            decode(repeat('66', 16), 'hex'), decode(repeat('44', 32), 'hex'),
            decode(repeat('55', 16), 'hex'), 123456789);
    EXCEPTION WHEN SQLSTATE 'PTA01' THEN rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'revoked organization binding replayed a receipt';
    END IF;
END
$$;

RESET ROLE;
ROLLBACK;
