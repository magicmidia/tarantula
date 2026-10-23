ALTER TABLE tarantula.assets
    ADD COLUMN observed_status text NOT NULL DEFAULT 'unknown'
        CHECK (observed_status IN ('unknown', 'reachable', 'unreachable', 'degraded', 'auth_failed', 'collection_failed'));
