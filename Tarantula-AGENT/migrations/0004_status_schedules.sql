CREATE TABLE status_schedules (
    schedule_id TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
    next_due_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL,
    config_ciphertext BLOB NOT NULL
);

CREATE INDEX status_schedules_due
    ON status_schedules (next_due_at_unix, schedule_id);

CREATE TABLE status_schedule_runs (
    schedule_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    scheduled_at_unix INTEGER NOT NULL,
    interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0),
    expires_at_unix INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'cancelled')),
    runner_id TEXT,
    config_ciphertext BLOB NOT NULL,
    event_id TEXT UNIQUE,
    PRIMARY KEY (schedule_id, revision, scheduled_at_unix)
);

CREATE INDEX status_schedule_runs_recovery
    ON status_schedule_runs (state, runner_id, scheduled_at_unix);
