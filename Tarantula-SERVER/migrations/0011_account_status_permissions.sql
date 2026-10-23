-- The runtime may alter only account lifecycle fields; identity and credential fields
-- remain writable only through their dedicated controlled paths.
GRANT UPDATE (status, revision, updated_at) ON tarantula.users TO tarantula_runtime;
