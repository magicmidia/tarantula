-- 01R-T4 (DEC-121): organization names are unique regardless of case and surrounding spaces, and an
-- organization can be renamed (`PATCH /organizations/{id}`).
--
-- Existing rows are never renamed or deleted. If ANY name is blank, longer than 160 characters
-- (after trimming) or collides with another once trimmed and lowercased, the whole migration
-- aborts (one transaction) with ONE message listing every problem, and leaves every organization
-- untouched. Rename the organizations listed (as the schema owner, in global-administrator
-- context: `SELECT set_config('tarantula.global_administrator','true',true);` inside a
-- transaction) and run the migration again. Names only differing by surrounding spaces are
-- trimmed in place (new revision) once there is no collision.
--
-- The runtime may update only the four columns the API writes: `name`, `status`, `revision` and
-- `updated_at` (it could update every column before, `id` and `created_at` included).
--
-- `organizations` has forced RLS: the owner only sees and updates rows in global-administrator
-- context.
SELECT set_config('tarantula.global_administrator', 'true', true);

DO $$
DECLARE
    invalid_names text;
    collisions text;
BEGIN
    SELECT string_agg(quote_literal(name), ', ' ORDER BY name COLLATE "C") INTO invalid_names
    FROM tarantula.organizations
    WHERE char_length(btrim(name)) NOT BETWEEN 1 AND 160;

    SELECT string_agg(format('%s <- %s', quote_literal(grouped.normalized), grouped.originals), '; ' ORDER BY grouped.normalized COLLATE "C")
    INTO collisions
    FROM (
        SELECT lower(btrim(name)) AS normalized,
               string_agg(quote_literal(name), ', ' ORDER BY name COLLATE "C") AS originals
        FROM tarantula.organizations
        GROUP BY lower(btrim(name))
        HAVING count(*) > 1
    ) grouped;

    IF invalid_names IS NOT NULL OR collisions IS NOT NULL THEN
        RAISE EXCEPTION E'migration 0042 aborted; no organization was changed or deleted. Fix every item below (rename the organizations) and run the migration again.\n%\n%',
            CASE WHEN invalid_names IS NULL THEN '' ELSE
                'Organization names that are blank or longer than 160 characters after trimming: ' || invalid_names END,
            CASE WHEN collisions IS NULL THEN '' ELSE
                'Organization names that collide once trimmed and lowercased (rename all but one organization of each group): ' || collisions END
            USING ERRCODE = CASE WHEN invalid_names IS NULL THEN '23505' ELSE '23514' END;
    END IF;
END
$$;

UPDATE tarantula.organizations
SET name = btrim(name),
    revision = revision + 1,
    updated_at = clock_timestamp()
WHERE name <> btrim(name);

ALTER TABLE tarantula.organizations
    ADD CONSTRAINT organizations_name_length
    CHECK (char_length(btrim(name)) BETWEEN 1 AND 160);

CREATE UNIQUE INDEX organizations_name_unique
    ON tarantula.organizations (lower(btrim(name)));

REVOKE UPDATE ON tarantula.organizations FROM tarantula_runtime;
GRANT UPDATE (name, status, revision, updated_at) ON tarantula.organizations TO tarantula_runtime;
