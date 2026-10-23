CREATE TABLE event_receipts (
    event_id TEXT PRIMARY KEY NOT NULL
        REFERENCES pending_events(event_id) ON DELETE RESTRICT,
    receipt_ciphertext BLOB NOT NULL
);
