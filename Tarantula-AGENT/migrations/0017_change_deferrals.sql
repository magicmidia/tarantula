-- 04-T6 (review M4, mandatory before enabling `offline_ok`; DEC-020/025/036): the change jobs whose gate said
-- to WAIT (time not proven, disk paused, or no session yet), kept here so that a restart does not lose them.
--
-- Nothing was written to the equipment for a row of this table: a deferral is decided BEFORE the connection
-- and BEFORE the intent (`change_intents`). On the next start the row is loaded and the gate decides again,
-- with the same signed authorization: the validity is judged again (a proof of time that returns after
-- `valid_until` is `expired`, the wait gains no time), and a change that already has an intent is never
-- resumed (the AGENT does not run a change twice; an intent that was `sending` is `uncertain` and stays so).
--
-- `assignment` is the `JobAssignment` the SERVER handed out (the model, the steps with the literal value of
-- each parameter, the signed envelope). It holds no credential: those come from the vault when the change
-- starts. The row is deleted as soon as the change is no longer waiting (started, refused, expired or
-- dropped), so a parameter value never outlives the decision.
CREATE TABLE change_deferrals (
    change_id TEXT PRIMARY KEY CHECK (length(change_id) BETWEEN 1 AND 64),
    assignment BLOB NOT NULL CHECK (length(assignment) BETWEEN 1 AND 1048576),
    deferred_at_unix INTEGER NOT NULL
);
