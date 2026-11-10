-- 03-T13: `GET /organizations/{o}/collections?asset_id=` lists the requests that have a job for one
-- asset. Without this index the lookup scans every job of every organization (the table only grows);
-- with it the cost follows the jobs of that asset. Measured on a scratch PostgreSQL 18.6 with 150 000
-- jobs / 30 000 requests (EXPLAIN ANALYZE, 75 jobs of the asset): sequential scan 13.5 ms and 3 406
-- buffers; with the index 1.1 ms and 303 buffers.
CREATE INDEX jobs_by_asset ON tarantula.jobs (organization_id, asset_id, collection_id)
    WHERE collection_id IS NOT NULL;
