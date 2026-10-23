ALTER TABLE pending_events
    ADD COLUMN origin_boot_id BLOB
    CHECK (origin_boot_id IS NULL OR length(origin_boot_id) = 16);

ALTER TABLE pending_events
    ADD COLUMN binding_revision INTEGER
    CHECK (binding_revision IS NULL OR binding_revision > 0);

CREATE TRIGGER pending_events_origin_pair_insert
BEFORE INSERT ON pending_events
WHEN (NEW.origin_boot_id IS NULL) <> (NEW.binding_revision IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'event origin fields must be present together');
END;

CREATE TRIGGER pending_events_origin_pair_update
BEFORE UPDATE OF origin_boot_id, binding_revision ON pending_events
WHEN (NEW.origin_boot_id IS NULL) <> (NEW.binding_revision IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'event origin fields must be present together');
END;
