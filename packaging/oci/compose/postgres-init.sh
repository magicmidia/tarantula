#!/bin/sh
# Provisionamento do PostgreSQL do exemplo de composição (07-T4). Roda UMA vez, no primeiro start do volume vazio
# (/docker-entrypoint-initdb.d da imagem oficial), como superusuário local. Cria o que o SERVER exige e NÃO cria sozinho
# (README do SERVER: papéis `tarantula_runtime`/`tarantula_recovery`, dono do schema, login do runtime e do console):
# nenhum papel com SUPERUSER/BYPASSRLS/CREATEROLE. Senhas só por arquivo; vão ao psql por stdin (nunca por argv).
set -eu

read_password() {
    value=$(cat "$1")
    case $value in
        '' | *[!A-Za-z0-9._~+=/-]*) echo "postgres-init: senha de $1 vazia ou com caracteres fora de [A-Za-z0-9._~+=/-]" >&2; exit 64 ;;
    esac
    printf '%s' "$value"
}

owner_password=$(read_password "${TARANTULA_DB_OWNER_PASSWORD_FILE:?defina TARANTULA_DB_OWNER_PASSWORD_FILE}")
app_password=$(read_password "${TARANTULA_DB_APP_PASSWORD_FILE:?defina TARANTULA_DB_APP_PASSWORD_FILE}")
recovery_password=$(read_password "${TARANTULA_DB_RECOVERY_PASSWORD_FILE:?defina TARANTULA_DB_RECOVERY_PASSWORD_FILE}")

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -q <<SQL
CREATE ROLE tarantula_runtime NOLOGIN;
CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- Dono do schema: TARANTULA_MIGRATION_DATABASE_URL (só o contêiner de migração o usa).
CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '${owner_password}';
-- Login do serviço: TARANTULA_DATABASE_URL.
CREATE ROLE tarantula_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '${app_password}' IN ROLE tarantula_runtime;
-- Login do console de recuperação: TARANTULA_RECOVERY_DATABASE_URL (não registra parâmetros de SQL).
CREATE ROLE tarantula_console LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${recovery_password}' IN ROLE tarantula_recovery;
ALTER ROLE tarantula_console SET log_statement = 'none';
ALTER ROLE tarantula_console SET log_parameter_max_length = 0;
ALTER ROLE tarantula_console SET log_parameter_max_length_on_error = 0;
ALTER DATABASE "${POSTGRES_DB}" OWNER TO tarantula_owner;
GRANT CREATE, CONNECT ON DATABASE "${POSTGRES_DB}" TO tarantula_owner;
SQL
