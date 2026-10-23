CREATE TABLE organization_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    organization_id TEXT NOT NULL,
    key_check BLOB NOT NULL
);

CREATE TABLE pending_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    organization_id TEXT NOT NULL,
    payload_hash BLOB NOT NULL CHECK (length(payload_hash) = 32),
    payload_ciphertext BLOB NOT NULL,
    created_at_unix INTEGER NOT NULL
);

CREATE INDEX pending_events_unconfirmed
    ON pending_events (created_at_unix, event_id);
