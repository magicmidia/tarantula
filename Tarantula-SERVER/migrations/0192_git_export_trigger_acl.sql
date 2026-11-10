-- 0192 (03-T17, review): the SECURITY DEFINER trigger functions of 0190/0191 were left executable
-- by PUBLIC (the routines called by the exporter were revoked, these were not). A trigger function
-- cannot be called directly, but the rule of the schema is that no SECURITY DEFINER routine is
-- executable by PUBLIC, and the test `no_security_definer_routine_is_executable_by_public` holds it.
-- Triggers run as the function owner's privilege on the table, so no grant to a role is needed.
REVOKE ALL ON FUNCTION tarantula.git_destinations_after_insert() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_destinations_after_update() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_destinations_before_delete() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.credential_profiles_git_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION tarantula.git_destinations_purpose_guard() FROM PUBLIC;
