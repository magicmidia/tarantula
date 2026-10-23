ALTER TABLE status_schedules
    ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'revoked'));

CREATE INDEX status_schedules_active_due
    ON status_schedules (next_due_at_unix, schedule_id)
    WHERE status = 'active';

CREATE TABLE status_schedule_revocations (
    schedule_id TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0)
);

UPDATE status_schedule_runs
SET state = 'cancelled', runner_id = NULL
WHERE state = 'running'
  AND schedule_id IN (SELECT schedule_id FROM status_schedules WHERE status = 'revoked');
