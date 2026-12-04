-- A2 (DEC-019): the restore of a configuration version is a manual change whose type of action is `restore` (it takes the
-- ceiling of validity of that type, DEC-035). The type is decided by the SERVER when it saves the preview, never by the
-- body of the request that creates the change: `change_previews` is frozen (no UPDATE), so the type a person confirmed
-- cannot move. `changes.action_type` already accepts `restore` (0230); nothing else changes.
ALTER TABLE tarantula.change_previews
    ADD COLUMN action_type text NOT NULL DEFAULT 'manual' CHECK (action_type IN ('manual', 'restore'));
GRANT INSERT (action_type) ON tarantula.change_previews TO tarantula_runtime;
