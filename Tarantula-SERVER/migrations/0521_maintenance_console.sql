-- 07-T6 (correção da revisão do Sênior, A3): saída de emergência da manutenção pelo console. Um Administrador global que deve
-- trocar a senha ou está em recuperação (DEC-062) não tem sessão que passe pelo portão; `tarantula-server maintenance off`
-- (credencial de manutenção do banco, a mesma do `migrate`) só DESLIGA: a política abaixo exige `enabled = false` na linha nova,
-- então nem esta rotina nem o dono, por este caminho, ligam a manutenção. A 0520 não muda (checksum).
CREATE POLICY maintenance_state_console_read ON tarantula.maintenance_state
    FOR SELECT
    USING (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.maintenance_state'::regclass)
        AND current_setting('tarantula.maintenance_console', true) IS NOT DISTINCT FROM 'on'
    );
CREATE POLICY maintenance_state_console_off ON tarantula.maintenance_state
    FOR UPDATE
    USING (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.maintenance_state'::regclass)
        AND current_setting('tarantula.maintenance_console', true) IS NOT DISTINCT FROM 'on'
    )
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.maintenance_state'::regclass)
        AND current_setting('tarantula.maintenance_console', true) IS NOT DISTINCT FROM 'on'
        AND NOT enabled
    );

-- A trilha da saída de emergência: sem usuário (não há sessão), ator `console`, só a ação de desligar.
CREATE POLICY audit_events_maintenance_console ON tarantula.audit_events FOR INSERT
    WITH CHECK (
        current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.audit_events'::regclass)
        AND actor_user_id IS NULL
        AND organization_id IS NULL
        AND action = 'maintenance.disabled'
        AND outcome = 'completed'
        AND details ->> 'actor' = 'console'
    );

-- Já desligada: nada muda (sem revisão nova nem auditoria) e `was_enabled` é falso.
CREATE FUNCTION tarantula.console_disable_maintenance()
RETURNS TABLE(was_enabled boolean, current_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tarantula AS $$
DECLARE
    new_revision bigint;
    changed boolean;
BEGIN
    PERFORM set_config('tarantula.maintenance_console', 'on', true);
    UPDATE tarantula.maintenance_state AS s
    SET enabled = false,
        revision = s.revision + 1,
        updated_at = clock_timestamp(),
        updated_by = NULL
    WHERE s.singleton AND s.enabled
    RETURNING s.revision INTO new_revision;
    changed := FOUND;
    IF changed THEN
        INSERT INTO tarantula.audit_events(actor_user_id, organization_id, action, outcome, correlation_id, details)
        VALUES (NULL, NULL, 'maintenance.disabled', 'completed', gen_random_uuid()::text,
                jsonb_build_object('actor', 'console', 'revision', new_revision, 'fields', jsonb_build_array('enabled')));
    ELSE
        SELECT s.revision INTO new_revision FROM tarantula.maintenance_state AS s WHERE s.singleton;
    END IF;
    PERFORM set_config('tarantula.maintenance_console', '', true);
    was_enabled := changed;
    current_revision := new_revision;
    RETURN NEXT;
END
$$;

-- Só o dono (a credencial de manutenção): nem o runtime nem o console de recuperação.
REVOKE ALL ON FUNCTION tarantula.console_disable_maintenance() FROM PUBLIC, tarantula_runtime;
