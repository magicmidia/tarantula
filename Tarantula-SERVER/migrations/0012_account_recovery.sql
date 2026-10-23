-- Recovery changes credentials only through the authenticated SERVER console flow.
GRANT UPDATE (encrypted_totp_secret, last_totp_step) ON tarantula.users TO tarantula_runtime;
