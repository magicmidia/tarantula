-- 05-T5 (coleta de vizinhos): o AGENT passa a guardar o job `neighbors.collect`. A coluna `kind` de `agent_jobs` nasceu
-- (0014) com um CHECK que so conhece `config.collect` e `facts.collect`, e o SQLite nao altera um CHECK: a tabela e
-- recriada com o CHECK novo e as linhas copiadas como estao (nenhuma e perdida; o relatorio e os artefatos locais
-- pendentes ficam). Nada referencia `agent_jobs` por chave estrangeira.
CREATE TABLE agent_jobs_with_neighbors (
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
    kind TEXT NOT NULL DEFAULT 'config.collect'
        CHECK (kind IN ('config.collect', 'facts.collect', 'neighbors.collect')),
    origin TEXT NOT NULL DEFAULT 'server' CHECK (origin IN ('server', 'schedule')),
    adopted INTEGER NOT NULL DEFAULT 1 CHECK (adopted IN (0, 1)),
    schedule_id TEXT,
    schedule_revision INTEGER,
    scheduled_at_unix INTEGER,
    absorbed INTEGER NOT NULL DEFAULT 0,
    refusal TEXT CHECK (refusal IS NULL OR length(refusal) BETWEEN 1 AND 48),
    CHECK ((state IN ('collected', 'reported')) = (outcome IS NOT NULL))
);
INSERT INTO agent_jobs_with_neighbors (
    job_id, asset_id, attempt, fencing_token, state, outcome, code, report, raw_artifact, normalized_artifact,
    sanitized_artifact, started_at_unix, updated_at_unix, kind, origin, adopted, schedule_id, schedule_revision,
    scheduled_at_unix, absorbed, refusal)
SELECT job_id, asset_id, attempt, fencing_token, state, outcome, code, report, raw_artifact, normalized_artifact,
    sanitized_artifact, started_at_unix, updated_at_unix, kind, origin, adopted, schedule_id, schedule_revision,
    scheduled_at_unix, absorbed, refusal
FROM agent_jobs;
DROP TABLE agent_jobs;
ALTER TABLE agent_jobs_with_neighbors RENAME TO agent_jobs;
CREATE INDEX agent_jobs_open ON agent_jobs (state) WHERE state IN ('started', 'collected');
