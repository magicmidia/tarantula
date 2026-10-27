-- 03-T14: collection schedules (config and facts) run from the signed operation package, offline.
--
-- The DEFINITIONS are not stored here: they are in the package (`operation_package.body`, sealed and
-- hash-checked), the single source. What this migration keeps is the state the AGENT needs to run a
-- schedule exactly once per slot across restarts:
--
--   * `schedule_state`    the package revision the cursors were last synchronized with (one row).
--   * `schedule_floor`    the highest revision ever seen of a schedule and whether it was REMOVED
--                         (a tombstone): a revision below it, or any revision after a removal, is
--                         refused ("a revision never goes back; a removed schedule is final").
--   * `schedule_cursors`  per (schedule, revision, asset): the instant up to which the slots are
--                         accounted for (executed, or coalesced into the execution that was) and the
--                         next slot, so that a tick looks only at what is due.
--   * `schedule_occurrences`  the occurrences materialized from the cursors, with the deterministic
--                         id (organization, asset, schedule, revision, slot). `due` waits for an
--                         executor; `taken` has its job row in `agent_jobs`.
--
-- The result of an occurrence is an `agent_jobs` row (the job IS the occurrence: same id) that the
-- SERVER adopts at the next session (`ScheduleOccurrenceClaim`) and then closes like any job.

CREATE TABLE schedule_state (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    package_revision INTEGER NOT NULL CHECK (package_revision >= 0)
);

CREATE TABLE schedule_floor (
    schedule_id TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    removed INTEGER NOT NULL CHECK (removed IN (0, 1))
);

CREATE TABLE schedule_cursors (
    schedule_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    asset_id TEXT NOT NULL,
    covered_until_unix INTEGER NOT NULL,
    -- 0: evaluate at the next tick; 9223372036854775807: no slot ahead inside what the package knows.
    next_slot_unix INTEGER NOT NULL,
    PRIMARY KEY (schedule_id, revision, asset_id)
);
CREATE INDEX schedule_cursors_due ON schedule_cursors (next_slot_unix);

CREATE TABLE schedule_occurrences (
    occurrence_id TEXT PRIMARY KEY NOT NULL CHECK (length(occurrence_id) = 32),
    schedule_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    asset_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('config', 'facts')),
    scheduled_at_unix INTEGER NOT NULL,
    absorbed INTEGER NOT NULL DEFAULT 0 CHECK (absorbed >= 0),
    state TEXT NOT NULL CHECK (state IN ('due', 'taken')),
    created_at_unix INTEGER NOT NULL
);
CREATE INDEX schedule_occurrences_due ON schedule_occurrences (state, scheduled_at_unix, occurrence_id);

-- A job held by the AGENT knows what it is (a facts job reports facts, not artifacts) and where it came
-- from. A job of a schedule is `adopted = 0` until the SERVER answered its claim with a fencing token;
-- until then it has no lease and no token, and the session does not renew or close it.
ALTER TABLE agent_jobs ADD COLUMN kind TEXT NOT NULL DEFAULT 'config.collect'
    CHECK (kind IN ('config.collect', 'facts.collect'));
ALTER TABLE agent_jobs ADD COLUMN origin TEXT NOT NULL DEFAULT 'server'
    CHECK (origin IN ('server', 'schedule'));
ALTER TABLE agent_jobs ADD COLUMN adopted INTEGER NOT NULL DEFAULT 1 CHECK (adopted IN (0, 1));
ALTER TABLE agent_jobs ADD COLUMN schedule_id TEXT;
ALTER TABLE agent_jobs ADD COLUMN schedule_revision INTEGER;
ALTER TABLE agent_jobs ADD COLUMN scheduled_at_unix INTEGER;
ALTER TABLE agent_jobs ADD COLUMN absorbed INTEGER NOT NULL DEFAULT 0;
