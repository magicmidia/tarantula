-- 04-T11 (DEC-025/030, P-46): the ring of the AGENT's structured log, one per organization store.
--
-- A BOUNDED ring (at most 10 000 entries and 8 MiB; the oldest is overwritten and counted in
-- `dropped`), separate from the spool of results: a log may be lost, a result never (DEC-025). An entry
-- is already SANITIZED (closed vocabulary, `tarantula_contracts::agent_log`) before it gets here; it
-- holds no secret and no equipment output. The AGENT-level entries (partida, tempo, disco) have no
-- organization and are written to EVERY store, so what an organization ships never names another one.
--
-- `log_ring_state` is the counter of what was lost since the last batch (`dropped`, shipped and then
-- subtracted), the instant of the last shipment (at most one batch per 10 s) and the window of the
-- rate (at most 600 entries per minute enter the ring). The instants are the AGENT's wall clock, used
-- only for the rate; they prove nothing about time (DEC-036).

CREATE TABLE log_ring (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix INTEGER NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('error', 'warn', 'info')),
    component TEXT NOT NULL,
    code TEXT NOT NULL CHECK (length(code) BETWEEN 1 AND 48),
    organization_id TEXT,
    fields TEXT NOT NULL CHECK (length(fields) <= 512),
    size INTEGER NOT NULL CHECK (size BETWEEN 1 AND 512)
);

CREATE TABLE log_ring_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    dropped INTEGER NOT NULL DEFAULT 0 CHECK (dropped >= 0),
    last_ship_unix_ms INTEGER NOT NULL DEFAULT 0,
    window_start_unix_ms INTEGER NOT NULL DEFAULT 0,
    window_count INTEGER NOT NULL DEFAULT 0 CHECK (window_count >= 0)
);
INSERT INTO log_ring_state (singleton) VALUES (1);
