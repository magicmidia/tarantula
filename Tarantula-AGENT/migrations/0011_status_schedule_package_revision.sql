-- 02-T13, review fix B1: the revision of the operation package that sealed a status schedule.
--
-- The SERVER does not change a schedule's `revision` when only the asset's address changes, so the
-- operation package is AUTHORITATIVE for the schedules it carries: installing a package replaces the
-- configuration even at the same schedule revision. That would let an old row (old address, valid seal)
-- be put back over a newer one, so the package revision enters the AAD of the seal, as it already does
-- for the host keys: a schedule is claimed only when `package_revision` is the package floor (the
-- revision of the installed package; 0 while no package was ever installed, which is also the value of
-- every row written before this migration, whose seal stays valid). `status_schedule_runs` keeps the
-- value its configuration was sealed with.
ALTER TABLE status_schedules
    ADD COLUMN package_revision INTEGER NOT NULL DEFAULT 0 CHECK (package_revision >= 0);
ALTER TABLE status_schedule_runs
    ADD COLUMN package_revision INTEGER NOT NULL DEFAULT 0 CHECK (package_revision >= 0);
