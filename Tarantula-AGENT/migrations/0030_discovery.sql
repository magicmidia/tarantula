-- 05-T3 (DEC-014/025/030): the discovery runs this AGENT holds and the batches of evidence waiting for the SERVER
-- (a database per organization, so nothing here can cross organizations).
--
-- `discovery_jobs` is the run, with the same life as a collection job (`agent_jobs`) but its own table: a run has
-- a SCOPE, not an asset, and a kind of its own, and the table of collections must not be rebuilt by this task.
--
--   * `started`   the SERVER confirmed the start (fencing token) and the run goes on in this process. A `started`
--                 row with no executor in the running process is a run that died with it: it is closed as
--                 UNCERTAIN (a read is harmless to repeat) after its batches are delivered.
--   * `collected` the run ended (completed, cancelled, uncertain): `report` is the summary
--                 (TARANTULA_AGENT_DISCOVERY_V1 + JSON). Waits for a session to deliver its batches and close it.
--   * `reported`  the SERVER accepted the closing (final).
--   * `stopped`   the SERVER said the lease is not ours any more (final, local only; its batches are settled).
--
-- `discovery_result_spool` is the durable queue of batches. A batch is written BEFORE it is sent and is deleted only
-- after the SERVER's OK (DEC-025: a result that was not accepted is never thrown away; a NEW run is what pauses when
-- the disk is short). The payload is SEALED with the key of the organization (it is reconnaissance: addresses,
-- banners, MACs). A batch is re-sent with the same `(run, seq)` until the receipt; the SERVER is idempotent.
-- Nothing here is a secret and there is no table of MACs or evidence beyond the batch in flight.

CREATE TABLE discovery_jobs (
    job_id TEXT PRIMARY KEY CHECK (length(job_id) BETWEEN 1 AND 64),
    scope_id TEXT NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 64),
    scope_revision INTEGER NOT NULL CHECK (scope_revision >= 0),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    fencing_token INTEGER NOT NULL CHECK (fencing_token >= 1),
    state TEXT NOT NULL CHECK (state IN ('started', 'collected', 'reported', 'stopped')),
    outcome TEXT CHECK (outcome IN ('completed', 'failed', 'uncertain', 'cancelled')),
    code TEXT,
    report BLOB CHECK (report IS NULL OR length(report) <= 4096),
    started_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    CHECK ((state IN ('collected', 'reported')) = (outcome IS NOT NULL))
);
CREATE INDEX discovery_jobs_open ON discovery_jobs (state) WHERE state IN ('started', 'collected');

CREATE TABLE discovery_result_spool (
    organization_id TEXT NOT NULL CHECK (length(organization_id) BETWEEN 1 AND 64),
    run_id TEXT NOT NULL CHECK (length(run_id) BETWEEN 1 AND 64),
    seq INTEGER NOT NULL CHECK (seq >= 1),
    payload BLOB NOT NULL CHECK (length(payload) BETWEEN 1 AND 262144),
    created_at_unix INTEGER NOT NULL,
    -- NULL: not settled. The SERVER's OK (or the end of a run the SERVER dropped for good) sets it; only then the
    -- row may be deleted.
    acked_at_unix INTEGER,
    PRIMARY KEY (organization_id, run_id, seq)
);
CREATE INDEX discovery_result_spool_pending ON discovery_result_spool (run_id, seq) WHERE acked_at_unix IS NULL;

-- A batch not settled is never deleted (DEC-025) and a written payload never changes (a re-send is the same bytes).
CREATE TRIGGER discovery_result_spool_keep_unsettled BEFORE DELETE ON discovery_result_spool
WHEN OLD.acked_at_unix IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a discovery batch is kept until the SERVER settles it');
END;

CREATE TRIGGER discovery_result_spool_immutable BEFORE UPDATE OF organization_id, run_id, seq, payload ON discovery_result_spool
BEGIN
    SELECT RAISE(ABORT, 'a discovery batch never changes');
END;
