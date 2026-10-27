-- 03-T13: the jobs this AGENT holds (a database per organization).
--
-- One row per job the SERVER handed out and the AGENT started. The row is what survives a restart and
-- an absent SERVER: the collection runs offline, its result waits here (and its artifacts in
-- `artifacts`, `pending` until the SERVER commits them) until a session can close the job. Nothing here
-- is a secret: the report holds hashes, counters, codes and short facts of the SANITIZED text.
--
--   * `started`   the SERVER confirmed the start (fencing token `fencing_token`) and the collection
--                 runs in this process. A `started` row with no executor in the running process is a
--                 collection that died with it: it is closed as UNCERTAIN, never repeated.
--   * `collected` the executor ended (or the AGENT stopped it): `outcome` says how, `report` is the
--                 TARANTULA_AGENT_COLLECTION_V1 payload of a collection that was attempted, and the
--                 three artifact ids are the local copies to upload. Waits for a session.
--   * `reported`  the SERVER accepted the closing of the job (final).
--   * `stopped`   the SERVER said the lease is not ours any more, or refused the report for good
--                 (final, local only; the job is the SERVER's to settle).
CREATE TABLE agent_jobs (
    job_id TEXT PRIMARY KEY CHECK (length(job_id) BETWEEN 1 AND 64),
    asset_id TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 64),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    fencing_token INTEGER NOT NULL CHECK (fencing_token >= 1),
    state TEXT NOT NULL CHECK (state IN ('started', 'collected', 'reported', 'stopped')),
    outcome TEXT CHECK (outcome IN ('completed', 'failed', 'uncertain', 'cancelled')),
    code TEXT,
    report BLOB,
    raw_artifact BLOB CHECK (raw_artifact IS NULL OR length(raw_artifact) = 16),
    normalized_artifact BLOB CHECK (normalized_artifact IS NULL OR length(normalized_artifact) = 16),
    sanitized_artifact BLOB CHECK (sanitized_artifact IS NULL OR length(sanitized_artifact) = 16),
    started_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    CHECK ((state IN ('collected', 'reported')) = (outcome IS NOT NULL))
);
CREATE INDEX agent_jobs_open ON agent_jobs (state) WHERE state IN ('started', 'collected');
