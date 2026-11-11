-- 04-T6 (DEC-019/020/025/071; ARQUITETURA: "registro local de inicio precede efeito externo"): the durable
-- INTENT of every change the AGENT writes to equipment (a database per organization).
--
-- A change is written to the equipment ONLY after its intent is here (`intent_recorded`, WAL with
-- `synchronous = FULL`, so the row is durable before the first byte of a write leaves). Before EACH command
-- the row says `sending` with the index (`commands_attempted = index + 1`); after the reply `acked`
-- (`commands_acked`) or `rejected`. A process that dies leaves the row where it was: on the next start every
-- row that is not final becomes `uncertain` (a crash after the bytes left proves neither failure nor success)
-- and the AGENT NEVER sends the commands again. A final state never changes.
--
--   * `intent_recorded` the intent is durable; no byte was sent yet.
--   * `sending`         command `commands_attempted - 1` was handed to the transport (it may or may not have
--                       arrived).
--   * `acked`           the last command was answered by the prompt with no error pattern.
--   * `done`            every command was acknowledged.            (final)
--   * `rejected`        the equipment answered with an error pattern at `first_failed_index`.  (final)
--   * `uncertain`       timeout, closed session, restart, doubt.    (final; only a person or a read decides)
--   * `refused`         the gate or a precondition refused BEFORE any byte: nothing was written.  (final)
--
-- No column holds a command, a parameter value, a credential or the equipment's answer: only identifiers,
-- counters (`step_commands` is the number of commands of each step, "3,2,1"), hashes of the NORMALIZED
-- configuration (administrators only, index rule 12) and the report that is sent. The report is written
-- BEFORE it is sent and kept until the SERVER's receipt (DEC-025: a result is never discarded before it is
-- synchronized).
CREATE TABLE change_intents (
    change_id TEXT PRIMARY KEY CHECK (length(change_id) BETWEEN 1 AND 64),
    job_id TEXT NOT NULL UNIQUE CHECK (length(job_id) BETWEEN 1 AND 64),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
    authorization_id TEXT NOT NULL CHECK (length(authorization_id) = 32),
    asset_id TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 64),
    state TEXT NOT NULL CHECK (state IN ('intent_recorded', 'sending', 'acked', 'done', 'rejected', 'uncertain', 'refused')),
    step_commands TEXT NOT NULL CHECK (length(step_commands) BETWEEN 1 AND 200),
    steps_total INTEGER NOT NULL CHECK (steps_total BETWEEN 1 AND 20),
    commands_total INTEGER NOT NULL CHECK (commands_total >= 0),
    commands_attempted INTEGER NOT NULL DEFAULT 0 CHECK (commands_attempted >= 0),
    commands_acked INTEGER NOT NULL DEFAULT 0 CHECK (commands_acked >= 0),
    first_failed_index INTEGER CHECK (first_failed_index IS NULL OR first_failed_index >= 0),
    base_sha256 TEXT CHECK (base_sha256 IS NULL OR length(base_sha256) = 64),
    post_sha256 TEXT CHECK (post_sha256 IS NULL OR length(post_sha256) = 64),
    refusal_code TEXT CHECK (refusal_code IS NULL OR length(refusal_code) BETWEEN 1 AND 48),
    offline INTEGER NOT NULL CHECK (offline IN (0, 1)),
    started_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    report BLOB CHECK (report IS NULL OR length(report) <= 16384),
    -- `declined`: the SERVER answered the report with a final no (stale token, another AGENT): kept (it is a
    -- result, DEC-025), never offered again.
    report_state TEXT NOT NULL DEFAULT 'none' CHECK (report_state IN ('none', 'pending', 'receipted', 'declined')),
    CHECK (commands_acked <= commands_attempted AND commands_attempted <= commands_total),
    CHECK ((state = 'refused') = (refusal_code IS NOT NULL)),
    CHECK ((report_state = 'none') = (report IS NULL))
);

-- At most ONE open intent per asset: a second write on an asset whose earlier change is not final is refused.
CREATE UNIQUE INDEX change_intents_one_open_per_asset ON change_intents (asset_id)
    WHERE state IN ('intent_recorded', 'sending', 'acked');
CREATE INDEX change_intents_report ON change_intents (report_state) WHERE report_state = 'pending';

-- A final state never changes, a counter never goes back, and a row is never deleted before the SERVER's
-- receipt of its report (DEC-025). The code checks the same with conditional UPDATEs; these are the second layer.
CREATE TRIGGER change_intents_final BEFORE UPDATE OF state ON change_intents
WHEN OLD.state IN ('done', 'rejected', 'uncertain', 'refused') AND NEW.state <> OLD.state
BEGIN
    SELECT RAISE(ABORT, 'change intent is final');
END;

CREATE TRIGGER change_intents_monotonic BEFORE UPDATE ON change_intents
WHEN NEW.commands_attempted < OLD.commands_attempted OR NEW.commands_acked < OLD.commands_acked
BEGIN
    SELECT RAISE(ABORT, 'change intent counters never go back');
END;

CREATE TRIGGER change_intents_keep_until_receipt BEFORE DELETE ON change_intents
WHEN OLD.report_state IN ('none', 'pending')
BEGIN
    SELECT RAISE(ABORT, 'a change result is kept until the SERVER receipts it');
END;

-- The use of a write authorization (04-T7: ONE use). Written in the same transaction as the intent.
CREATE TABLE write_authorization_uses (
    authorization_id TEXT PRIMARY KEY CHECK (length(authorization_id) = 32),
    change_id TEXT NOT NULL,
    used_at_unix INTEGER NOT NULL
);
