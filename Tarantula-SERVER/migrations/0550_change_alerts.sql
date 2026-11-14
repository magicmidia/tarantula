-- 04-T8b (CONTRATO-OND-04, `04-T8b-alertas-de-mudanca.md`): `change_failed` and `change_uncertain` have a source.
--
-- The source is the consumer of the alerts (`alerts::AlertConsumer`): the events a change announces when it moves
-- (`change.failed`, `change.uncertain`, `change.verifying`, `change.completed`) make it read the change and raise or
-- close its alerts through the routines of 0260, in a transaction of its own. Nothing else in the database changes:
-- what was missing was the catalog saying so (`c_source` was false with the gap `awaiting_04_t5`, so the settings
-- showed the two types as unavailable). `alert_catalog` is redefined WITH THE BODY OF 0260 (its only definition:
-- no later migration replaced it) and only those two rows change; `remediation_cycle_exhausted` and
-- `change_offline_unverified` stay without a source.
CREATE OR REPLACE FUNCTION tarantula.alert_catalog()
RETURNS TABLE (c_type text, c_severity text, c_resolution text, c_required boolean, c_unit text,
               c_default integer, c_min integer, c_max integer, c_source boolean, c_gap text)
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, tarantula AS $$
    SELECT * FROM (VALUES
        ('agent_offline', 'critical', 'auto', false, 'minutes', 15, 5, 1440, true, NULL::text),
        ('collection_failing', 'medium', 'auto', false, 'failures', 3, 2, 100, true, NULL),
        ('auth_failure', 'critical', 'auto', false, 'failures', 1, 1, 10, true, NULL),
        ('host_key_changed', 'critical', 'auto', true, NULL, NULL, NULL, NULL, true, NULL),
        ('credential_expiring', 'medium', 'auto', false, 'days', 14, 1, 90, true, NULL),
        ('agent_certificate_expiring', 'medium', 'auto', false, 'days', 14, 1, 90, true, NULL),
        ('agent_disk_full', 'critical', 'auto', false, NULL, NULL, NULL, NULL, false, 'agent_does_not_report_storage'),
        ('time_untrusted', 'medium', 'auto', true, 'minutes', 5, 1, 60, false, 'agent_does_not_report_time_trust'),
        ('critical_violation', 'critical', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('evaluation_error', 'medium', 'auto', false, 'evaluations', 3, 1, 20, false, 'no_consecutive_evaluation_counter'),
        ('change_outside_window', 'medium', 'manual', false, NULL, NULL, NULL, NULL, false, 'awaiting_04_t12'),
        ('git_export_failed', 'medium', 'auto', false, 'minutes', 60, 15, 1440, true, NULL),
        ('retention_error', 'medium', 'auto', false, NULL, NULL, NULL, NULL, true, NULL),
        ('package_expiring', 'medium', 'auto', false, 'days', 7, 1, 45, true, NULL),
        ('artifact_backend_unavailable', 'critical', 'auto', true, 'minutes', 5, 1, 60, false, 'no_storage_health_signal'),
        ('change_failed', 'critical', 'manual', true, NULL, NULL, NULL, NULL, true, NULL),
        ('change_uncertain', 'critical', 'auto', true, NULL, NULL, NULL, NULL, true, NULL),
        ('remediation_cycle_exhausted', 'critical', 'auto', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t5'),
        ('change_offline_unverified', 'medium', 'manual', true, NULL, NULL, NULL, NULL, false, 'awaiting_04_t7')
    ) AS catalog (c_type, c_severity, c_resolution, c_required, c_unit, c_default, c_min, c_max, c_source, c_gap)
$$;
