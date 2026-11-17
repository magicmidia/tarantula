#!/usr/bin/env python3
"""Verificação determinística do Tarântula (substitui o agente Júnior). Somente biblioteca padrão.

    python -X utf8 tools/verificar.py up | status | env | down
    python -X utf8 tools/verificar.py run [--afetados [--base REF] | --completo | --suites a,b,c] [--sem-banco] [--web] [--nextest]
    python -X utf8 tools/verificar.py selftest | comparar A.json B.json

`up` sobe (idempotente, compartilhado por máquina) um PostgreSQL e um NATS descartáveis em Podman, com o prefixo
`tarantula_vfy_`, só em 127.0.0.1, usando imagens JÁ presentes (nunca `pull`), cria os papéis exigidos pela
QUALIDADE.md e UM banco-modelo migrado; cada execução de `run` clona dele os bancos de que as suítes precisam
(`CREATE DATABASE ... TEMPLATE`, nome com sufixo único) e os apaga ao fim. Segredos aleatórios ficam em
`<raiz do repositório principal>/.local/verificar/env.json` (gitignorado, nunca impressos). O relatório da
última execução fica em `.local/verificar/ultimo.md` e `ultimo.json` do worktree atual.

Resultado: exit 0 = nada falhou; 1 = alguma etapa/teste falhou; 2 = uso ou ambiente. "Pulado" e "impedido" são
listados à parte e NUNCA contam como "passou".
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


# =====================================================================================================
# 1. Constantes e tabelas (tudo que um humano precisa revisar fica nesta seção)
# =====================================================================================================

PREFIX = "tarantula_vfy_"  # contêineres, volume e bancos-modelo; `down` só toca no que tem este prefixo
LABEL = "tarantula.vfy=1"
PG_CONTAINER, NATS_CONTAINER, PG_VOLUME = PREFIX + "pg", PREFIX + "nats", PREFIX + "pgdata"
PG_IMAGE = "docker.io/library/postgres:18.6"  # a mesma do laboratório visual (up.ps1)
NATS_IMAGE = "docker.io/library/nats:2.15.1"  # a mesma do laboratório de simuladores
SUPERUSER, OWNER, APP, RECOVERY = "vfy_super", "tarantula_owner", "vfy_app", "vfy_recovery"
LOOPBACK = "127.0.0.1"
LAB_CORE_PORTS = [16230, 16231, 16232, 16233, 16443]  # SSH das personas principais + REST FortiOS
LAB_TELNET_PORTS = [16323, 16324, 16325]

# Crates Rust: chave -> (pacote, diretório). A ordem de dependência é lida dos Cargo.toml em tempo de execução.
CRATES = {
    "server": ("tarantula-server", "Tarantula-SERVER"),
    "contracts": ("tarantula-contracts", "Tarantula-SERVER/crates/contracts"),
    "device-model": ("tarantula-device-model", "Tarantula-SERVER/crates/device-model"),
    "agent": ("tarantula-agent", "Tarantula-AGENT"),
    "api-client": ("tarantula-api-client", "Tarantula-SERVER/crates/api-client"),
    "cli": ("tarantula-cli", "Tarantula-SERVER/crates/cli"),
}

# Variáveis lidas pelos testes, por classe de provisionamento. As classes são DETECTADAS no código-fonte de
# cada suíte (arquivo + módulos `mod x;`), então uma suíte nova entra sozinha na classe certa.
MAIN_VARS = {
    "TARANTULA_TEST_DATABASE_URL", "TARANTULA_TEST_MIGRATION_DATABASE_URL", "TARANTULA_TEST_RECOVERY_DATABASE_URL",
    "TARANTULA_TEST_SUPERUSER_DATABASE_URL", "TARANTULA_TEST_EXPECTED_DATABASE", "TARANTULA_TEST_REQUIRE_DB",
}
BOOT_VARS = {"TARANTULA_TEST_BOOTSTRAP_DATABASE_URL", "TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL"}
UPGRADE_VARS = {"TARANTULA_TEST_UPGRADE_DATABASE_URL", "TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL", "TARANTULA_TEST_UPGRADE_"}
ABORT_VARS = {"TARANTULA_TEST_MIGRATION_ABORT_DATABASE_URL"}
NATS_VARS = {"TARANTULA_TEST_NATS_URL", "TARANTULA_TEST_NATS_CONTAINER"}
LAB_VARS = {"TARANTULA_LAB_SIM_RUNTIME", "TARANTULA_LAB_SIM_DIR", "TARANTULA_TEST_REQUIRE_LAB", "TARANTULA_TEST_LAB_TELNET"}
SNMP_VARS = {"TARANTULA_TEST_REQUIRE_SNMP", "TARANTULA_TEST_SNMP_", "TARANTULA_TEST_SNMP_TARGET"}
# Suítes que, por desenho, precisam de um banco SEM administrador/material de recuperação (um por execução),
# além das detectadas por BOOT/UPGRADE/ABORT (QUALIDADE.md, "Verificação determinística"). `terminal_boot` sobe o `serve` real e roda o ciclo de
# retenção, que fecham/expurgam em TODO o banco (05-FIA): num banco compartilhado derrubariam a fixture de outra suíte.
ISOLATED_EXTRA = {"recovery_material", "terminal_boot"}
# Suítes que criam/removem papéis do cluster (`probe_*`) ou param o NATS compartilhado: nunca rodam ao mesmo
# tempo em duas execuções (trava `exclusive`).
EXCLUSIVE_VARS = {"TARANTULA_TEST_SUPERUSER_DATABASE_URL", "TARANTULA_TEST_NATS_CONTAINER"}

# --- Mapa arquivo -> suítes (`run --afetados`) ----------------------------------------------------------
# Regras: (1) caminho -> regra explícita abaixo; (2) arquivo de dados -> suítes/módulos que o citam pelo nome;
# (3) SEM regra -> o crate inteiro (nunca "nada"). Não é o portão final: `run --completo` é. Os testes de
# SERVER importam, via `tests/common`, os módulos de infraestrutura abaixo; mexer neles afeta tudo.
SERVER_HUBS = {
    "lib", "main", "http", "auth", "console", "credentials", "runtime_guard", "blocked_passwords",
    "password_check", "password_policy", "sessions", "users",
}
# Módulo do SERVER -> suítes do SERVER além das que o IMPORTAM diretamente (isso é somado em tempo de execução).
# Aqui entram os testes que alcançam o módulo pelo HTTP (roteador) ou pelo banco e portanto não o importam.
SERVER_MODULE_SUITES = {
    "agent_admin": ["agent_admin", "authorization_matrix"],
    "agent_enroll_http": ["agent_pki", "agent_lifecycle", "agent_enrollment", "authorization_matrix"],
    "agent_enrollment": ["agent_enrollment", "agent_lifecycle", "agent_pki", "migration_agent_certificates"],
    "agent_lifecycle": ["agent_lifecycle", "agent_pki", "migration_agent_lifecycle", "migration_agent_certificates"],
    "agents": ["agent_admin", "agent_enrollment", "agent_lifecycle", "agent_pki", "jobs", "dispatch", "status_agents_page"],
    "artifact_service": ["artifacts", "authorization_matrix", "collections_api", "config_ingest", "dispatch", "git_export", "retention", "schedules"],
    "artifact_store": ["artifacts", "authorization_matrix", "collections_api", "config_ingest", "dispatch", "git_export", "retention", "schedules"],
    "artifacts": ["artifacts", "authorization_matrix"],
    "assets": ["assets_api", "assets_csv", "assets_lifecycle", "assets_summary", "collections_api", "credential_policy",
               "credential_profiles", "host_keys", "operator_grants", "retention", "sites", "transport_policy", "authorization_matrix"],
    "assets_csv": ["assets_csv", "assets_api"],
    "audit_read": ["audit_read", "administration_without_web"],
    "authorization": ["authorization", "authorization_matrix", "operations_require_grant", "operator_grants", "roles", "sites",
                      "jobs", "transport_policy", "artifacts", "dispatch", "outbox"],
    "bootstrap": ["bootstrap", "bootstrap_race", "console_bootstrap", "username", "users_profile"],
    "bus": ["outbox", "config_ingest", "jobs"],
    "changelog": ["changelog"],
    "collections_api": ["collections_api", "authorization_matrix"],
    "config_ingest": ["config_ingest", "retention", "git_export", "dispatch", "schedules", "collections_api", "artifacts"],
    "config_versions": ["config_ingest", "diff_api", "retention", "git_export", "artifacts", "collections_api"],
    "credential_delivery": ["credential_delivery", "credential_profiles", "operation_package", "schedules_flow"],
    "credential_policy": ["credential_policy", "credential_profiles", "credential_delivery"],
    "credential_profiles": ["credential_profiles", "credential_delivery", "credential_policy", "git_export"],
    "diff": ["diff", "diff_api"],
    "diff_api": ["diff_api", "diff"],
    "dispatch": ["dispatch", "jobs", "outbox", "collections_api", "schedules", "schedules_flow", "operation_package"],
    "git_export": ["git_export"],
    "host_keys": ["host_keys"],
    "instance": ["instance_settings"],
    "jobs": ["jobs", "dispatch", "outbox", "operations_require_grant"],
    "models": ["models"],
    "operation_package": ["operation_package", "credential_delivery", "schedules_flow"],
    "operator_grants": ["operator_grants", "operations_require_grant", "authorization_matrix", "roles"],
    "organizations": ["organization_rename", "membership_lookup", "users_profile", "organization_capabilities"],
    "outbox": ["outbox", "config_ingest", "jobs", "dispatch"],
    "pki": ["pki_cli", "agent_pki", "agent_lifecycle", "migration_agent_lifecycle"],
    "recovery": ["account_recovery", "recovery_material", "console_bootstrap"],
    "recovery_material": ["recovery_material", "console_bootstrap", "account_recovery"],
    "remote_password_check": ["password_check", "migration_remote_password_check"],
    "rest_trust": ["assets_api", "credential_profiles", "collections_api"],
    "retention": ["retention", "config_ingest", "assets_lifecycle", "git_export"],
    "roles": ["roles", "authorization_matrix", "operations_require_grant", "operator_grants", "users_profile", "membership_lookup", "sessions_api"],
    "schedules": ["schedules", "schedules_flow", "dispatch"],
    "schedules_api": ["schedules", "schedules_flow", "authorization_matrix"],
    "sites": ["sites", "authorization_matrix"],
    "transport_policy": ["transport_policy", "authorization_matrix"],
    "agent_logs": ["agent_logs", "agent_logs_api", "authorization_matrix"],
    "agent_logs_api": ["agent_logs", "agent_logs_api", "authorization_matrix"],
    "alerts": ["alerts", "alerts_api", "alerts_review", "alerts_sources", "authorization_matrix"],
    "alerts_api": ["alerts", "alerts_api", "alerts_review", "authorization_matrix"],
    "change_windows": ["change_windows", "schedules_server", "authorization_matrix"],
    "changes": ["changes", "changes_guard", "changes_review", "write_authorizations", "authorization_matrix", "dispatch"],
    "changes_api": ["changes", "changes_guard", "changes_review", "write_authorizations", "authorization_matrix"],
    "collections_cli": ["collections_api", "dispatch"],
    "egress": ["notifications_egress", "notifications"],
    "evaluation": ["evaluation", "evaluation_api", "evaluation_followup", "evaluation_guards", "evaluation_review", "evaluation_runs", "policy_simulation", "alerts_sources"],
    "evaluation_api": ["evaluation_api", "evaluation", "authorization_matrix"],
    "notifications": ["notifications", "notifications_egress", "authorization_matrix"],
    "notifications_api": ["notifications", "authorization_matrix"],
    "notifications_send": ["notifications", "notifications_egress"],
    "notifications_inapp": ["notifications_inapp", "authorization_matrix"],
    "notifications_inapp_api": ["notifications_inapp", "authorization_matrix"],
    "policies": ["policies", "policy_simulation", "evaluation", "authorization_matrix"],
    "policies_api": ["policies", "policy_simulation", "authorization_matrix"],
    "policy_simulation": ["policy_simulation", "policy_simulation_tick", "authorization_matrix"],
    "policy_simulation_api": ["policy_simulation", "policy_simulation_tick", "authorization_matrix"],
    "problem_reports": ["problem_reports", "authorization_matrix"],
    "problem_reports_api": ["problem_reports", "authorization_matrix"],
    "schedules_server": ["schedules_server", "change_windows", "schedules"],
    "search_api": ["search_api", "service_access_contract", "authorization_matrix"],
    "automation": ["automation", "administration_without_web", "migrations_checksums", "migration_routine_regression"],
    "automation_api": ["automation", "administration_without_web", "service_access_contract", "authorization_matrix"],
    "backup": ["backup", "recovery_material", "migrations_checksums"],
    "maintenance": ["maintenance", "maintenance_proof", "maintenance_console", "maintenance_enroll", "maintenance_gate", "maintenance_plan", "service_access_contract"],
    "metrics": ["metrics"],
    "restore_hold": ["backup", "recovery_material"],
    "write_authorizations": ["write_authorizations", "changes", "authorization_matrix"],
    "write_authorizations_api": ["write_authorizations", "changes", "authorization_matrix"],
    "artifact_s3": ["artifact_s3", "artifacts", "retention"],
    "service_accounts": ["service_accounts", "service_access_contract", "authorization_matrix", "roles"],
    "service_accounts_api": ["service_accounts", "service_access_contract", "authorization_matrix", "roles"],
    "service_routes": ["service_accounts", "service_access_contract", "authorization_matrix"],
    "discovery": ["discovery", "discovery_runs", "discovery_candidates", "discovery_agent", "discovery_credential_delivery", "authorization_matrix"],
    "discovery_api": ["discovery", "discovery_runs", "discovery_candidates", "service_access_contract", "authorization_matrix"],
    "doctor": ["doctor"],
    "server_config": ["doctor"],
    "port_checks": ["port_checks", "discovery_runs", "authorization_matrix"],
    "port_checks_api": ["port_checks", "service_access_contract", "authorization_matrix"],
    "topology": ["topology", "dispatch", "authorization_matrix"],
    "topology_api": ["topology", "service_access_contract", "authorization_matrix"],
    "terminal": ["terminal", "terminal_relay", "terminal_recording", "terminal_ws", "terminal_ws_e2e", "terminal_package", "authorization_matrix"],
    "terminal_api": ["terminal", "terminal_relay", "service_access_contract", "authorization_matrix"],
    "terminal_recording": ["terminal_recording", "terminal"],
    "terminal_ws": ["terminal_ws", "terminal_ws_e2e", "terminal_relay"],
}
AGENT_E2E = ["artifacts_e2e", "credential_delivery_e2e", "enroll_e2e", "jobs_e2e", "lifecycle_e2e", "managed_pki_e2e",
             "package_e2e", "schedule_e2e", "server_mtls_e2e"]
ENROLL_E2E = ["enroll_e2e", "lifecycle_e2e", "managed_pki_e2e", "server_mtls_e2e"]
# O AGENT tem o SERVER como dev-dependency (os *_e2e sobem o SERVER de verdade): módulo do SERVER -> e2e do AGENT.
SERVER_MODULE_AGENT = {
    "agent_enroll_http": ENROLL_E2E, "agent_enrollment": ENROLL_E2E, "agent_lifecycle": ENROLL_E2E, "agents": AGENT_E2E,
    "pki": ENROLL_E2E, "jobs": ["jobs_e2e", "schedule_e2e", "package_e2e"], "dispatch": ["jobs_e2e", "schedule_e2e", "package_e2e"],
    "schedules": ["schedule_e2e", "package_e2e"], "operation_package": ["package_e2e", "schedule_e2e"],
    "credential_delivery": ["credential_delivery_e2e", "jobs_e2e"], "credential_profiles": ["credential_delivery_e2e"],
    "artifact_service": ["artifacts_e2e", "jobs_e2e"], "artifact_store": ["artifacts_e2e", "jobs_e2e"],
    "artifacts": ["artifacts_e2e"], "config_ingest": ["jobs_e2e", "artifacts_e2e"],
    "http": AGENT_E2E, "lib": AGENT_E2E, "main": AGENT_E2E, "runtime_guard": AGENT_E2E,
}
SERVER_MIGRATION_SUITES = [  # uma migração muda o esquema de tudo: guardas de esquema/RLS/papéis/contrato + upgrade
    "migrations_checksums", "contract", "rls", "roles", "authorization", "authorization_matrix", "runtime_guard",
    "migration_agent_certificates", "migration_agent_lifecycle", "migration_normalized_usernames", "migration_remote_password_check",
]
SERVER_PROTOCOL_SUITES = ["contract", "authorization", "authorization_matrix", "roles"]
AGENT_HUBS = {"lib", "spool", "session", "key_provider", "trusted_time"}
# Módulos do AGENT que os testes alcançam sem importar (processo real, binário).
AGENT_MODULE_SUITES = {
    "main": ["agent_process"], "supervisor": ["agent_process"], "runtime": ["agent_process", "lifecycle_e2e"],
    "config": ["agent_process", "enroll_flow"], "jobs": ["jobs_e2e", "schedule_e2e", "package_e2e"],
    "package": ["package", "package_e2e", "schedule_e2e", "jobs_e2e"], "renewal": ["identity", "lifecycle_e2e"],
}
# Efeito entre crates quando contracts / device-model mudam (suítes do SERVER/AGENT que os consomem).
CROSS_CRATE = {
    "contracts": {"server": ["contract", "lib"], "agent": ["proto_in_sync", "artifacts_proto_in_sync", "session_protocol", "server_mtls_e2e", "lib"]},
    "device-model": {"server": ["models", "lib"], "agent": ["collector_engine", "collector_fixtures", "collector_inject", "lib"]},
}
# Caminhos sem efeito em teste: aparecem no relatório como "ignorado por regra", nunca em silêncio.
IGNORED_PREFIXES = (
    "docs/", ".claude/", ".codex/", ".superpowers/", ".local/", "graphify-out/", "temp/", "Tarantula-SERVER/provas/",
    "Tarantula-SERVER/tools/", "tools/gen-proto.py", "tools/agent-linux-test.py", "tools/podman_rust.py",
)
IGNORED_NAMES = {".gitignore", ".gitattributes", ".graphifyignore", ".mcp.json", "AGENTS.md", "CLAUDE.md", "DESIGN.md", "PRODUCT.md", "README.md"}
SELFTEST_PATHS = ("tools/verificar.py", ".config/nextest.toml")
# Paridade OpenAPI <-> CLI <-> TUI (06-T7): mexer nestes arquivos roda `check_parity.py --estrito --verificar-doc` (em qualquer modo).
PARITY_TOOL = "Tarantula-SERVER/tools/check_parity.py"
PARITY_PATHS = (PARITY_TOOL, "Tarantula-SERVER/tools/test_check_parity.py", "Tarantula-SERVER/protocol/admin.openapi.yaml",
                "Tarantula-SERVER/crates/cli/parity.json", "docs/arquitetura/ond06/06-T4-cli.md")
SNMP_REAL_SUITE = "collector_snmp_real"  # exige a rede interna do Podman (agent-snmp.md): impedida neste host


# =====================================================================================================
# 2. Utilitários: shell, locks, redação de segredos, estado compartilhado
# =====================================================================================================

class EnvError(RuntimeError):
    """Ambiente indisponível (Podman, imagem, banco): a execução continua sem banco e declara o impedimento."""


_SECRETS: set[str] = set()


def scrub(text: str) -> str:
    for secret in _SECRETS:
        text = text.replace(secret, "***")
    return text


def say(message: str = "") -> None:
    print(scrub(message), flush=True)


def which(name: str) -> str | None:
    return shutil.which(name)


def run_quiet(cmd: list[str], cwd: Path | None = None, input: str | None = None, timeout: int = 300,
              env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, input=input, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, env=env)


def git(*args: str) -> str:
    result = run_quiet(["git", "-c", "core.quotepath=off", *args], cwd=ROOT)
    if result.returncode != 0:
        raise EnvError(f"git {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


@lru_cache
def common_root() -> Path:
    """Raiz do repositório principal (os worktrees compartilham o ambiente em `.local/verificar`)."""
    try:
        common = Path(git("rev-parse", "--git-common-dir").strip())
        common = common if common.is_absolute() else (ROOT / common)
        return common.resolve().parent
    except (EnvError, OSError, FileNotFoundError):
        return ROOT


def state_dir() -> Path:
    path = common_root() / ".local" / "verificar"
    path.mkdir(parents=True, exist_ok=True)
    return path


def report_dir() -> Path:
    path = ROOT / ".local" / "verificar"
    path.mkdir(parents=True, exist_ok=True)
    return path


@contextlib.contextmanager
def file_lock(name: str, timeout: float = 3600, stale: float = 1800):
    """Trava entre processos por arquivo `O_EXCL`; uma trava com mais de `stale` s é tratada como órfã."""
    path = state_dir() / f"{name}.lock"
    deadline = time.time() + timeout
    while True:
        try:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            break
        except FileExistsError:
            with contextlib.suppress(OSError):
                if time.time() - path.stat().st_mtime > stale:
                    path.unlink()
                    continue
            if time.time() > deadline:
                raise TimeoutError(f"trava {name} ocupada por mais de {timeout:.0f}s")
            time.sleep(0.5)
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            path.unlink()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def tcp_open(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((LOOPBACK, port), timeout=timeout):
            return True
    except OSError:
        return False


def is_ours(name: str, label_ok: bool = True) -> bool:
    """Único critério para `down`: prefixo `tarantula_vfy_` (e rótulo, quando aplicável)."""
    return label_ok and name.startswith(PREFIX)


# =====================================================================================================
# 3. Ambiente: Podman, PostgreSQL, NATS, banco-modelo e bancos por execução
# =====================================================================================================

PODMAN = which("podman")


def podman(*args: str, input: str | None = None, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    if not PODMAN:
        raise EnvError("podman não encontrado no PATH")
    result = run_quiet([PODMAN, *args], input=input, timeout=timeout)
    if check and result.returncode != 0:
        raise EnvError(scrub(f"podman {' '.join(args[:3])} falhou: {(result.stderr or result.stdout).strip()[:400]}"))
    return result


def podman_ready() -> None:
    if not PODMAN:
        raise EnvError("podman não encontrado no PATH")
    if podman("info", check=False, timeout=90).returncode == 0:
        return
    if sys.platform in ("win32", "darwin"):
        say("podman indisponível: iniciando a máquina virtual (podman machine start)...")
        podman("machine", "start", check=False, timeout=300)
        if podman("info", check=False, timeout=90).returncode == 0:
            return
    raise EnvError("Podman indisponível; inicie a máquina (`podman machine start`) e repita")


def load_state() -> dict | None:
    path = state_dir() / "env.json"
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    register_secrets(state)
    return state


def save_state(state: dict) -> None:
    (state_dir() / "env.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
    register_secrets(state)


def register_secrets(state: dict) -> None:
    for key in ("super", "owner", "app", "recovery"):
        value = state.get("pg", {}).get(key)
        if value:
            _SECRETS.add(value)


def containers() -> dict[str, str]:
    """Nome -> estado, só os nossos (prefixo + rótulo)."""
    result = podman("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}\t{{.State}}", check=False)
    found = {}
    for line in result.stdout.splitlines():
        name, _, status = line.partition("\t")
        if is_ours(name):
            found[name] = status.strip().lower()
    return found


def image_present(image: str) -> bool:
    return podman("image", "exists", image, check=False).returncode == 0


def psql(sql: str, database: str = "postgres", check: bool = True) -> str:
    result = podman("exec", "-i", PG_CONTAINER, "psql", "-U", SUPERUSER, "-d", database,
                    "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A", input=sql, check=False)
    if check and result.returncode != 0:
        raise EnvError(scrub(f"psql falhou: {(result.stderr or result.stdout).strip()[:400]}"))
    return result.stdout.strip() if result.returncode == 0 else "\0" + (result.stderr or result.stdout)


def wait_pg(seconds: int = 120) -> None:
    for _ in range(seconds * 2):
        if podman("exec", PG_CONTAINER, "pg_isready", "-h", LOOPBACK, "-p", "5432", check=False).returncode == 0:
            return
        time.sleep(0.5)
    raise EnvError("PostgreSQL não aceitou conexões no prazo")


def wait_nats(port: int, seconds: int = 30) -> None:
    for _ in range(seconds * 4):
        try:
            with socket.create_connection((LOOPBACK, port), timeout=1) as sock:
                sock.settimeout(1)
                if sock.recv(64).startswith(b"INFO"):
                    return
        except OSError:
            pass
        time.sleep(0.25)
    raise EnvError("NATS não respondeu no prazo")


ROLES_SQL = """
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_runtime') THEN CREATE ROLE tarantula_runtime NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_recovery') THEN
    CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_owner') THEN
    CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vfy_app') THEN
    CREATE ROLE vfy_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE tarantula_runtime; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vfy_recovery') THEN
    CREATE ROLE vfy_recovery LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS IN ROLE tarantula_recovery; END IF;
END $$;
ALTER ROLE vfy_app PASSWORD '{app}';
ALTER ROLE vfy_recovery PASSWORD '{recovery}';
ALTER ROLE tarantula_owner PASSWORD '{owner}';
-- O login do console de recuperação não registra parâmetros de SQL (DEC-097), como no laboratório visual.
ALTER ROLE vfy_recovery SET log_statement = 'none';
ALTER ROLE vfy_recovery SET log_parameter_max_length = 0;
ALTER ROLE vfy_recovery SET log_parameter_max_length_on_error = 0;
"""


PROJECT_PACKAGES = [pkg for pkg, _ in CRATES.values()]


def claim_target(force: bool = False, log=say) -> None:
    """O `target/` é compartilhado entre worktrees e o cargo (1.97) reaproveita os artefatos dos crates do projeto
    entre eles quando o mtime dos fontes é MAIS ANTIGO que o artefato: um binário de teste pode então rodar com o
    código (e o CARGO_MANIFEST_DIR) de OUTRO worktree. Por isso o último worktree que compilou deixa uma marca; se
    for outro (ou `--recompilar`), os 4 pacotes do projeto são limpos (`cargo clean -p`; as dependências ficam)."""
    cargo = which("cargo") or "cargo"
    meta = run_quiet([cargo, "metadata", "--offline", "--no-deps", "--format-version", "1"], cwd=ROOT)
    try:
        target = Path(json.loads(meta.stdout)["target_directory"])
    except (ValueError, KeyError):
        return
    stamp = target / ".verificar-owner"
    owner = stamp.read_text(encoding="utf-8").strip() if stamp.exists() else ""
    if owner == str(ROOT) and not force:
        return
    log(f"  [alvo] artefatos dos crates do projeto em {target} pertencem a {owner or 'ninguém registrado'}: recompilando só os 4 pacotes (cargo clean -p)")
    clean = run_quiet([cargo, "clean", "--offline", *[a for pkg in PROJECT_PACKAGES for a in ("-p", pkg)]], cwd=ROOT, timeout=600)
    if clean.returncode != 0:
        raise EnvError(f"cargo clean -p falhou: {clean.stderr.strip()[-300:]}")
    stamp.write_text(str(ROOT), encoding="utf-8")


def migrations_hash() -> tuple[str, int]:
    """SHA-256 dos BYTES dos arquivos de migração + contagem. Sem normalizar CRLF: o sqlx confere o checksum dos
    bytes, então um banco-modelo construído por uma árvore com outro fim de linha (worktree LF x principal CRLF)
    não pode ser reaproveitado (VersionMismatch)."""
    files = sorted((ROOT / "Tarantula-SERVER" / "migrations").glob("*.sql"))
    digest = hashlib.sha256()
    for file in files:
        digest.update(file.name.encode())
        digest.update(file.read_bytes())
    return digest.hexdigest()[:12], len(files)


def model_name() -> str:
    return f"{PREFIX}model_{migrations_hash()[0]}"


def ensure_up(log=say) -> dict:
    """Idempotente e seguro com vários agentes ao mesmo tempo (trava `up`). Devolve o estado (portas/segredos)."""
    with file_lock("up", timeout=1800):
        podman_ready()
        for image in (PG_IMAGE, NATS_IMAGE):
            if not image_present(image):
                raise EnvError(f"imagem {image} ausente localmente (este script nunca baixa imagens)")
        state, have = load_state(), containers()
        complete = state and PG_CONTAINER in have and NATS_CONTAINER in have
        if not complete:  # estado perdido ou parcial: recomeça limpo (volume antigo guardaria a senha antiga)
            log("ambiente descartável ausente ou incompleto: recriando (PostgreSQL + NATS)")
            _remove_all()
            state = {"version": 1, "pg": {"port": free_port(), "super": secrets.token_hex(20), "owner": secrets.token_hex(20),
                                          "app": secrets.token_hex(20), "recovery": secrets.token_hex(20)},
                     "nats": {"port": free_port()}, "created": time.time()}
            while state["nats"]["port"] == state["pg"]["port"]:
                state["nats"]["port"] = free_port()
            save_state(state)
            _create_pg(state)
            _create_nats(state)
        else:
            for name, status in have.items():
                if status != "running":
                    log(f"iniciando {name}")
                    podman("start", name)
        wait_pg()
        wait_nats(state["nats"]["port"])
        pg = state["pg"]
        psql(ROLES_SQL.format(app=pg["app"], recovery=pg["recovery"], owner=pg["owner"]))
        _ensure_model(state, log)
        _collect_garbage()
        return state


def _create_pg(state: dict) -> None:
    pg = state["pg"]
    envfile = state_dir() / "pg.env.tmp"
    envfile.write_text(f"POSTGRES_USER={SUPERUSER}\nPOSTGRES_PASSWORD={pg['super']}\nPOSTGRES_DB=postgres\n", encoding="ascii")
    try:
        # Disposable: sem fsync, muitas conexões (as suítes abrem vários pools). Nada disso vale para produção.
        podman("run", "-d", "--pull=never", "--name", PG_CONTAINER, "--label", LABEL, "--shm-size=256m",
               "-p", f"{LOOPBACK}:{pg['port']}:5432", "-v", f"{PG_VOLUME}:/var/lib/postgresql", "--env-file", str(envfile),
               PG_IMAGE, "-c", "max_connections=600", "-c", "fsync=off", "-c", "synchronous_commit=off",
               "-c", "full_page_writes=off")
    finally:
        envfile.unlink(missing_ok=True)


def _create_nats(state: dict) -> None:
    podman("run", "-d", "--pull=never", "--name", NATS_CONTAINER, "--label", LABEL,
           "-p", f"{LOOPBACK}:{state['nats']['port']}:4222", NATS_IMAGE, "-js", "-sd", "/data")


def _remove_all() -> None:
    for name in containers():
        podman("rm", "-f", "-t", "2", name, check=False)
    listing = podman("volume", "ls", "--format", "{{.Name}}", check=False).stdout.split()
    for volume in listing:
        if is_ours(volume):
            podman("volume", "rm", "-f", volume, check=False)


ROLE_KEY = {OWNER: "owner", APP: "app", RECOVERY: "recovery", SUPERUSER: "super"}


def url(state: dict, user: str, database: str) -> str:
    return f"postgres://{user}:{state['pg'][ROLE_KEY[user]]}@{LOOPBACK}:{state['pg']['port']}/{database}"


def _ensure_model(state: dict, log) -> None:
    digest, count = migrations_hash()
    name = model_name()
    marker = psql(f"SELECT coalesce(shobj_description(oid,'pg_database'),'') FROM pg_database WHERE datname='{name}'")
    if marker.startswith(f"vfy-ready:{digest}:"):
        return
    log(f"construindo o banco-modelo {name} ({count} migrações, uma vez por conjunto de migrações)")
    started = time.time()
    psql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE);')
    psql(f'CREATE DATABASE "{name}" OWNER {OWNER};')
    cargo = which("cargo")
    if not cargo:
        raise EnvError("cargo não encontrado no PATH (necessário para `tarantula-server migrate`)")
    claim_target(log=log)
    env = child_env({"TARANTULA_MIGRATION_DATABASE_URL": url(state, OWNER, name)})
    result = run_quiet([cargo, "run", "-q", "--offline", "-p", "tarantula-server", "--", "migrate"], cwd=ROOT, env=env, timeout=1800)
    if result.returncode != 0:
        psql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE);', check=False)
        raise EnvError(scrub(f"`tarantula-server migrate` falhou: {(result.stderr or result.stdout).strip()[-600:]}"))
    # O binário embute as migrações na compilação: confere o SHA-384 de cada uma contra os ARQUIVOS desta árvore.
    applied = psql("SELECT version || ':' || encode(checksum,'hex') FROM _sqlx_migrations WHERE success ORDER BY version", database=name, check=False).split()
    expected = [f"{int(f.name.split('_')[0])}:{hashlib.sha384(f.read_bytes()).hexdigest()}" for f in sorted((ROOT / 'Tarantula-SERVER' / 'migrations').glob('*.sql'))]
    if applied != expected:
        psql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE);', check=False)
        raise EnvError(f"banco-modelo com migrações diferentes dos arquivos desta árvore ({len(applied)} aplicadas, {count} esperadas): binário desatualizado? rode `run --recompilar`")
    psql(f"COMMENT ON DATABASE \"{name}\" IS 'vfy-ready:{digest}:{int(time.time())}'; ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS false;")
    log(f"banco-modelo pronto em {time.time() - started:.0f}s")
    for row in psql("SELECT datname || '|' || coalesce(shobj_description(oid,'pg_database'),'') FROM pg_database "
                    f"WHERE datname LIKE '{PREFIX}model\\_%' AND datname <> '{name}'").splitlines():
        old, _, comment = row.partition("|")
        stamp = comment.rsplit(":", 1)[-1]
        if not stamp.isdigit() or time.time() - int(stamp) > 7 * 86400:  # modelos de outros worktrees duram 7 dias
            psql(f'DROP DATABASE IF EXISTS "{old}" WITH (FORCE);', check=False)


RUN_DB_PATTERN = re.compile(r"^tarantula_(test_[0-9a-f]{8}_\d+_[a-z]+|vfy_[0-9a-f]{8}\d+_[a-z]+_migration)$")


def _collect_garbage() -> None:
    """Apaga bancos de execuções mortas (mais de 6 h)."""
    rows = psql("SELECT datname || '|' || coalesce(shobj_description(oid,'pg_database'),'') FROM pg_database "
                "WHERE datname LIKE 'tarantula\\_%'", check=False)
    for row in rows.splitlines():
        name, _, comment = row.partition("|")
        stamp = comment.rpartition(":")[2]
        if RUN_DB_PATTERN.match(name) and comment.startswith("vfy-run:") and stamp.isdigit() and time.time() - int(stamp) > 6 * 3600:
            psql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE);', check=False)


def down() -> int:
    """Remove contêineres, volume (e portanto todos os bancos) com o prefixo. Nunca toca em outro recurso."""
    if not PODMAN:
        say("podman não encontrado: nada a remover")
        return 0
    if podman("info", check=False, timeout=60).returncode != 0:
        say("Podman indisponível: nada foi removido (inicie a máquina para executar `down`)")
        return 2
    with file_lock("up", timeout=600):
        before = containers()
        _remove_all()
    for path in state_dir().glob("*"):
        if path.name in ("env.json", "pg.env.tmp"):
            path.unlink(missing_ok=True)
    left = containers()
    volumes = [v for v in podman("volume", "ls", "--format", "{{.Name}}", check=False).stdout.split() if is_ours(v)]
    say(f"removidos: {len(before)} contêiner(es) ({', '.join(sorted(before)) or '-'}); restam {len(left)} contêiner(es) e {len(volumes)} volume(s) com o prefixo {PREFIX}")
    return 0 if not left and not volumes else 1


class RunDatabases:
    """Bancos de UMA execução: clonados do modelo (ou vazios) com sufixo único; todos apagados em `close`."""

    def __init__(self, state: dict):
        self.state, self.run_id, self.created, self.counter = state, secrets.token_hex(4), [], 0

    def _create(self, name: str, template: str) -> str:
        sql = f'CREATE DATABASE "{name}" OWNER {OWNER} TEMPLATE "{template}"; ' \
              f"COMMENT ON DATABASE \"{name}\" IS 'vfy-run:{int(time.time())}';"
        for attempt in range(30):
            with file_lock("clone", timeout=300, stale=300):
                result = psql(sql, check=False)
            if not result.startswith("\0"):
                self.created.append(name)
                return name
            if "being accessed" not in result and "ocupado" not in result.lower():
                raise EnvError(scrub(f"CREATE DATABASE {name} falhou: {result.strip()[:300]}"))
            time.sleep(1)
        raise EnvError(f"CREATE DATABASE {name}: modelo ocupado")

    def clone(self, kind: str) -> str:
        self.counter += 1
        return self._create(f"tarantula_test_{self.run_id}_{self.counter}_{kind}", model_name())

    def empty_migration(self, kind: str) -> str:
        self.counter += 1
        return self._create(f"tarantula_vfy_{self.run_id}{self.counter}_{kind}_migration", "template0")

    def close(self) -> None:
        for name in reversed(self.created):
            psql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE);', check=False)
        self.created.clear()


def child_env(extra: dict | None = None) -> dict:
    """Ambiente dos filhos: nada `TARANTULA_*` do chamador vaza (um banco alheio apontado por engano)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("TARANTULA_")}
    env.update({"RUST_BACKTRACE": "0", "NO_COLOR": "1", "CARGO_TERM_COLOR": "never"})
    env.update(extra or {})
    return env


@dataclass
class Lab:
    runtime: Path | None
    up: bool
    telnet: bool
    reason: str = ""


def detect_lab() -> Lab:
    """O laboratório de personas é detectado (nunca iniciado aqui): pasta de segredos + portas das personas."""
    candidates = [os.environ.get("TARANTULA_LAB_SIM_RUNTIME"), ROOT / ".local" / "lab-sim", common_root() / ".local" / "lab-sim"]
    runtime = next((Path(c) for c in candidates if c and (Path(c) / "sim").is_dir()), None)
    if runtime is None:
        return Lab(None, False, False, "pasta de segredos .local/lab-sim ausente (suba com `python -X utf8 docs/desenvolvimento/lab-sim/lab_sim.py up --telnet`)")
    down_ports = [p for p in LAB_CORE_PORTS if not tcp_open(p)]
    if down_ports:
        return Lab(runtime, False, False, f"personas paradas (portas {down_ports})")
    return Lab(runtime, True, all(tcp_open(p) for p in LAB_TELNET_PORTS))


# =====================================================================================================
# 4. Suítes: descoberta, classificação por variáveis e mapa arquivo -> suítes
# =====================================================================================================

@dataclass(frozen=True)
class Suite:
    crate: str
    name: str  # "lib" = testes unitários (lib + bins) do crate
    vars: frozenset = frozenset()

    @property
    def id(self) -> str:
        return f"{self.crate}/{self.name}"

    @property
    def db(self) -> bool:
        return bool(self.vars & (MAIN_VARS | BOOT_VARS | UPGRADE_VARS | ABORT_VARS))

    @property
    def nats(self) -> bool:
        return bool(self.vars & NATS_VARS)

    @property
    def isolated(self) -> bool:
        return bool(self.vars & (BOOT_VARS | UPGRADE_VARS | ABORT_VARS | EXCLUSIVE_VARS)) or self.name in ISOLATED_EXTRA

    @property
    def exclusive(self) -> bool:
        return bool(self.vars & EXCLUSIVE_VARS)

    @property
    def lab_hard(self) -> bool:
        return self.name.endswith("_lab")

    @property
    def lab(self) -> bool:
        return bool(self.vars & LAB_VARS) or self.lab_hard

    @property
    def snmp_real(self) -> bool:
        return self.name == SNMP_REAL_SUITE


def crate_dir(crate: str) -> Path:
    return ROOT / CRATES[crate][1]


@lru_cache
def suite_files(crate: str, name: str) -> tuple[Path, ...]:
    """Arquivo da suíte + tudo que ela inclui com `mod x;` (diretório inteiro ou x.rs)."""
    tests = crate_dir(crate) / "tests"
    main = tests / f"{name}.rs"
    if not main.exists():
        return ()
    files = [main]
    for match in re.finditer(r"^\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?mod\s+(\w+)\s*;", main.read_text(encoding="utf-8", errors="replace"), re.M):
        directory, single = tests / match.group(1), tests / f"{match.group(1)}.rs"
        if directory.is_dir():
            files += sorted(directory.rglob("*.rs"))
        if single.exists():
            files.append(single)
    return tuple(files)


@lru_cache
def suite_text(crate: str, name: str) -> str:
    return "\n".join(f.read_text(encoding="utf-8", errors="replace") for f in suite_files(crate, name))


@lru_cache
def src_text(crate: str, module: str) -> str:
    src = crate_dir(crate) / "src"
    files = [src / f"{module}.rs"] if (src / f"{module}.rs").exists() else sorted((src / module).rglob("*.rs")) if (src / module).is_dir() else []
    return "\n".join(f.read_text(encoding="utf-8", errors="replace") for f in files)


@lru_cache
def all_suites(crate: str) -> tuple[Suite, ...]:
    result = []
    base = crate_dir(crate)
    if (base / "src").is_dir():
        result.append(Suite(crate, "lib"))
    tests = base / "tests"
    for file in sorted(tests.glob("*.rs")) if tests.is_dir() else []:
        names = frozenset(re.findall(r"TARANTULA_[A-Z0-9_]+", suite_text(crate, file.stem)))
        result.append(Suite(crate, file.stem, frozenset(v for v in names if v.startswith(("TARANTULA_TEST_", "TARANTULA_LAB_")))))
    return tuple(result)


def find_suite(token: str) -> list[Suite]:
    """`nome` (todos os crates) ou `crate/nome`."""
    wanted_crate, _, wanted = token.rpartition("/")
    return [s for crate in CRATES for s in all_suites(crate) if s.name == wanted and wanted_crate in ("", crate)]


def dependents(crate: str) -> set[str]:
    """Crates que dependem de `crate` (transitivo), lidos dos Cargo.toml (dependências e dev-dependências)."""
    direct: dict[str, set[str]] = {k: set() for k in CRATES}
    for key in CRATES:
        manifest = (crate_dir(key) / "Cargo.toml").read_text(encoding="utf-8")
        for path in re.findall(r'path\s*=\s*"([^"]+)"', manifest):
            target = (crate_dir(key) / path).resolve()
            for other in CRATES:
                if other != key and crate_dir(other).resolve() == target:
                    direct[other].add(key)
    seen, todo = set(), [crate]
    while todo:
        for nxt in direct[todo.pop()]:
            if nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return seen


def importers(crate: str, module: str, within: str | None = None) -> set[str]:
    """Suítes (de `within` ou do próprio crate) cujo código — com os módulos incluídos — importa `<crate>::module`."""
    lib = CRATES[crate][0].replace("-", "_")
    target = within or crate
    pattern = re.compile(rf"\b{lib}::(?:{module}\b|\{{[^;]*?\b{module}\b)", re.S)
    return {s.name for s in all_suites(target) if s.name != "lib" and pattern.search(suite_text(target, s.name))}


def support_dir_suites(crate: str, path: Path) -> set[str]:
    return {s.name for s in all_suites(crate) if path in suite_files(crate, s.name)}


def data_file_references(crate: str, path: Path) -> tuple[set[str], set[str]]:
    """(módulos de src, suítes) que citam o arquivo de dados pelo nome base."""
    base = path.name
    modules = {m for m in src_modules(crate) if base in src_text(crate, m)}
    suites = {s.name for s in all_suites(crate) if s.name != "lib" and base in suite_text(crate, s.name)}
    return modules, suites


@lru_cache
def src_modules(crate: str) -> tuple[str, ...]:
    src = crate_dir(crate) / "src"
    if not src.is_dir():
        return ()
    return tuple(sorted({p.stem if p.is_file() else p.name for p in src.iterdir() if p.suffix == ".rs" or p.is_dir()}))


@dataclass
class Selection:
    suites: dict[str, Suite] = field(default_factory=dict)
    clippy: set[str] = field(default_factory=set)  # chaves de crate
    web: bool = False
    selftest: bool = False
    parity: bool = False
    notes: list[tuple[str, str]] = field(default_factory=list)  # (arquivo, motivo)

    def add(self, crate: str, names, why: str, file: str) -> None:
        known = {s.name: s for s in all_suites(crate)}
        for name in names:
            if name in known:
                self.suites[known[name].id] = known[name]
        self.clippy.add(crate)
        self.notes.append((file, f"{why} -> {crate}: {', '.join(sorted(n for n in names if n in known)) or '-'}"))

    def add_all(self, crate: str, why: str, file: str) -> None:
        self.add(crate, [s.name for s in all_suites(crate)], why, file)


def owner_crate(path: str) -> str | None:
    best = None
    for key, (_, directory) in CRATES.items():
        if (path == directory or path.startswith(directory + "/")) and (best is None or len(directory) > len(CRATES[best][1])):
            best = key
    return best


def cross_effects(sel: Selection, crate: str, file: str, server_module: str | None = None) -> None:
    for other in dependents(crate):
        sel.clippy.add(other)
    for other, names in CROSS_CRATE.get(crate, {}).items():
        sel.add(other, names, f"dependência {crate}", file)
    if crate == "server" and server_module is not None:
        names = SERVER_MODULE_AGENT.get(server_module)
        if names:
            sel.add("agent", names, f"dev-dependência server::{server_module}", file)


def select(files: list[str]) -> Selection:
    sel = Selection()
    for file in sorted(set(files)):
        if file in PARITY_PATHS:
            sel.parity = True
            sel.selftest = sel.selftest or file == PARITY_TOOL  # a própria ferramenta: o autoteste dela roda no selftest
            sel.notes.append((file, "paridade OpenAPI/CLI/TUI -> check_parity"))
        if file.startswith("Tarantula-WEB/"):
            sel.web = True
            sel.notes.append((file, "WEB -> pint, phpunit, test:unit, typecheck, build"))
        elif file in SELFTEST_PATHS:
            sel.selftest = True
            sel.notes.append((file, "infraestrutura de verificação -> selftest"))
        elif file.startswith(IGNORED_PREFIXES) or file in IGNORED_NAMES or (file.endswith(".md") and "CHANGELOG" not in file):
            sel.notes.append((file, "ignorado por regra (documentação/ferramenta sem teste associado)"))
        elif file.startswith("tools/") or file.startswith(".config/"):
            sel.notes.append((file, "ignorado por regra (ferramenta/configuração sem teste associado)"))
        elif file in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "rust-toolchain"):
            for crate in CRATES:
                sel.add_all(crate, "workspace", file)
        else:
            crate = owner_crate(file)
            if crate is None:
                for key in CRATES:
                    sel.add_all(key, "sem regra (arquivo fora dos crates)", file)
            else:
                select_in_crate(sel, crate, file)
    return sel


def select_in_crate(sel: Selection, crate: str, file: str) -> None:
    rel = file[len(CRATES[crate][1]) + 1:]
    top = rel.split("/")[0]
    if rel in ("Cargo.toml", "build.rs"):
        sel.add_all(crate, "manifesto do crate", file)
        cross_effects(sel, crate, file)
    elif top == "src":
        module = rel.split("/")[1].removesuffix(".rs") if "/" in rel else rel
        select_src(sel, crate, module, file)
    elif top == "tests":
        select_tests(sel, crate, rel, file)
    elif crate == "server" and top == "migrations":
        sel.add("server", SERVER_MIGRATION_SUITES, "migração", file)
        sel.add("agent", AGENT_E2E, "migração do SERVER (os e2e sobem o SERVER)", file)
    elif crate == "server" and top == "protocol":
        sel.add("server", SERVER_PROTOCOL_SUITES, "contrato OpenAPI/protocolo", file)
    else:
        modules, suites = data_file_references(crate, ROOT / file)
        if modules or suites:
            for module in modules:
                select_src(sel, crate, module, file)
            sel.add(crate, suites, "arquivo de dados citado por teste", file)
        else:
            sel.add_all(crate, "sem regra (arquivo do crate)", file)
            cross_effects(sel, crate, file)


def select_src(sel: Selection, crate: str, module: str, file: str) -> None:
    if crate == "server":
        if module in SERVER_HUBS:
            sel.add_all("server", f"módulo de infraestrutura `{module}` (importado por todos os testes)", file)
        elif module in SERVER_MODULE_SUITES:
            names = set(SERVER_MODULE_SUITES[module]) | importers("server", module) | {"contract", "lib"}
            sel.add("server", names, f"módulo `{module}` (tabela + quem o importa)", file)
        else:
            sel.add_all("server", f"módulo `{module}` sem regra", file)
        cross_effects(sel, "server", file, module)
    elif crate == "agent":
        if module in AGENT_HUBS:
            sel.add_all("agent", f"módulo de infraestrutura `{module}`", file)
        else:
            names = set(AGENT_MODULE_SUITES.get(module, [])) | importers("agent", module) | {"lib"}
            if module not in AGENT_MODULE_SUITES and not importers("agent", module):
                names = {s.name for s in all_suites("agent")}  # módulo que nenhum teste importa: fallback seguro
            sel.add("agent", names, f"módulo `{module}` (tabela + quem o importa)", file)
    else:  # contracts / device-model: crates pequenos, rodam inteiros + quem os consome
        sel.add_all(crate, f"crate `{crate}`", file)
        cross_effects(sel, crate, file)


def select_tests(sel: Selection, crate: str, rel: str, file: str) -> None:
    parts = rel.split("/")
    path = ROOT / file
    if len(parts) == 2 and parts[1].endswith(".rs"):
        sel.add(crate, [parts[1][:-3]], "teste alterado", file)
    elif parts[1] == "common":
        sel.add_all(crate, "suporte compartilhado dos testes (`tests/common`)", file)
    elif parts[1] == "fixtures" and parts[-1] == "migrations.sha256":
        sel.add(crate, ["migrations_checksums"], "manifesto de migrações", file)
    else:
        names = support_dir_suites(crate, path)
        if not names:
            _, names = data_file_references(crate, path)
        if names:
            sel.add(crate, names, "suporte/dados de teste citado por suítes", file)
        else:
            sel.add_all(crate, "sem regra (suporte de teste)", file)


def changed_files(base: str) -> list[str]:
    names: set[str] = set()
    for args in (["diff", "--name-only", f"{base}...HEAD"], ["diff", "--name-only", "HEAD"], ["ls-files", "--others", "--exclude-standard"]):
        names |= {line.strip() for line in git(*args).splitlines() if line.strip()}
    return sorted(names)


# =====================================================================================================
# 5. Execução e leitura de resultados (libtest, nextest/JUnit, PHPUnit)
# =====================================================================================================

@dataclass
class Stage:
    name: str
    status: str = "ok"  # ok | falhou | impedida | nao_executada
    secs: float = 0.0
    passed: int = 0
    failed: int = 0
    ignored: int = 0
    note: str = ""
    cmd: str = ""
    failures: list[dict] = field(default_factory=list)  # {suite, test, where, msg}
    skips: list[dict] = field(default_factory=list)  # {suite, reason, count}
    suites: list[dict] = field(default_factory=list)  # {suite, passed, failed, ignored}
    tests: dict[str, str] = field(default_factory=dict)  # "crate/suite::teste" -> ok|FAILED|ignored


RUNNING = re.compile(r"^\s+(Running|Doc-tests)\s+(.*)$", re.M)
RESULT = re.compile(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored")
TEST_LINE = re.compile(r"test (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)")
PANIC = re.compile(r"thread '([^']+)'(?: \(\d+\))? panicked at ([^\n]+?):(\d+):\d+:\n([^\n]*)")
SKIP_LINE = re.compile(r"^\s*(?:test \S+ \.\.\. )?(skipped:|PULADO:?)\s*(.*)$", re.M)
COMPILE_ERROR = re.compile(r"^(error(?:\[E\d+\])?: .*)$", re.M)
ARROW = re.compile(r"^\s*--> ([^\n]+:\d+):\d+", re.M)


def suite_label(running: str, crate: str) -> str:
    """`tests\\retention.rs (...)` -> retention; `unittests src\\lib.rs` -> lib; `Doc-tests x` -> doc."""
    text = running.strip()
    if text.startswith("unittests"):
        return "lib" if "lib.rs" in text else "bin"
    match = re.search(r"tests[\\/](\w+)\.rs", text)
    return match.group(1) if match else text.split()[0]


def parse_libtest(text: str, crate: str) -> Stage:
    stage = Stage("parse")
    markers = list(RUNNING.finditer(text))
    for index, marker in enumerate(markers):
        end = markers[index + 1].start() if index + 1 < len(markers) else len(text)
        block = text[marker.end():end]
        label = "doc" if marker.group(1) == "Doc-tests" else suite_label(marker.group(2), crate)
        result = RESULT.search(block)
        passed = failed = ignored = 0
        if result:
            passed, failed, ignored = (int(result.group(i)) for i in (2, 3, 4))
        stage.passed += passed
        stage.failed += failed
        stage.ignored += ignored
        stage.suites.append({"suite": f"{crate}/{label}", "passed": passed, "failed": failed, "ignored": ignored})
        panics = {}
        for panic in PANIC.finditer(block):
            panics.setdefault(panic.group(1), (f"{panic.group(2)}:{panic.group(3)}", panic.group(4).strip()))
        for test, status in TEST_LINE.findall(block):
            stage.tests[f"{crate}/{label}::{test}"] = status
            if status == "FAILED":
                where, msg = panics.get(test) or panics.get(test.rsplit("::", 1)[-1]) or ("", "(sem mensagem de pânico capturada)")
                stage.failures.append({"suite": f"{crate}/{label}", "test": test, "where": where, "msg": msg[:200]})
        reasons: dict[str, int] = {}
        for skip in SKIP_LINE.finditer(block):
            reason = skip.group(2).strip() or skip.group(1)
            reasons[reason] = reasons.get(reason, 0) + 1
        for reason, count in reasons.items():
            stage.skips.append({"suite": f"{crate}/{label}", "reason": reason[:160], "count": count})
    return stage


def parse_junit(path: Path, crate: str) -> Stage:
    stage = Stage("parse")
    root = ET.parse(path).getroot()
    for suite in root.iter("testsuite"):
        binary = suite.get("name", "")
        label = "lib" if "::" not in binary else binary.split("::", 1)[1]
        label = "bin" if label.startswith("bin/") else label
        passed = failed = ignored = 0
        reasons: dict[str, int] = {}
        for case in suite.iter("testcase"):
            name = case.get("name", "")
            key = f"{crate}/{label}::{name}"
            failure = case.find("failure")
            error = case.find("error")
            if failure is not None or error is not None:
                node = failure if failure is not None else error
                failed += 1
                stage.tests[key] = "FAILED"
                text = (node.text or "") + (case.findtext("system-err") or "")
                panic = PANIC.search(text)
                stage.failures.append({"suite": f"{crate}/{label}", "test": name,
                                       "where": f"{panic.group(2)}:{panic.group(3)}" if panic else "",
                                       "msg": (panic.group(4) if panic else (node.get("message") or ""))[:200]})
            elif case.find("skipped") is not None:
                ignored += 1
                stage.tests[key] = "ignored"
            else:
                passed += 1
                stage.tests[key] = "ok"
            for skip in SKIP_LINE.finditer((case.findtext("system-err") or "") + (case.findtext("system-out") or "")):
                reason = (skip.group(2).strip() or skip.group(1))[:160]
                reasons[reason] = reasons.get(reason, 0) + 1
        stage.passed += passed
        stage.failed += failed
        stage.ignored += ignored
        stage.suites.append({"suite": f"{crate}/{label}", "passed": passed, "failed": failed, "ignored": ignored})
        stage.skips += [{"suite": f"{crate}/{label}", "reason": r, "count": c} for r, c in reasons.items()]
    return stage


def execute(cmd: list[str], cwd: Path, env: dict, log_name: str, timeout: int = 3600) -> tuple[int, str, float]:
    """Roda e devolve (código, saída redigida, segundos). A saída inteira vai para `.local/verificar/logs/`."""
    logs = report_dir() / "logs"
    logs.mkdir(exist_ok=True)
    started = time.time()
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace")
        try:
            output, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
            proc.kill()
            output = (proc.communicate()[0] or "") + f"\n[verificar] interrompido por tempo excedido ({timeout}s)"
            return 124, scrub(output), time.time() - started
    except FileNotFoundError as error:
        return 127, f"comando não encontrado: {error}", time.time() - started
    output = scrub(output or "")
    (logs / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', log_name)}.log").write_text(output, encoding="utf-8")
    return proc.returncode, output, time.time() - started


def short_errors(output: str) -> str:
    """Primeiras linhas `error:` (com arquivo:linha) ou, sem elas, a última linha da saída."""
    errors = [m.group(1) for m in COMPILE_ERROR.finditer(output)][:3]
    places = ARROW.findall(output)[:3] + [""] * 3
    if errors:
        return "; ".join(f"{e} ({w})" if w else e for e, w in zip(errors, places))
    lines = output.strip().splitlines()
    return lines[-1][:200] if lines else "sem saída"


@dataclass
class Invocation:
    """Um `cargo test` (ou nextest): crate + alvos + ambiente. Suítes do mesmo ambiente rodam juntas."""
    label: str
    crate: str
    suites: list[Suite]
    kind: str = "shared"  # shared | isolated | unit | doc
    exclusive: bool = False


def plan_invocations(suites: list[Suite]) -> tuple[list[Invocation], list[tuple[Suite, str]]]:
    """Agrupa as suítes: unit por crate, 1 lote `shared` por crate, 1 invocação por suíte isolada; separa as impedidas."""
    blocked: list[tuple[Suite, str]] = []
    plan: list[Invocation] = []
    for crate in CRATES:
        mine = [s for s in suites if s.crate == crate]
        unit = [s for s in mine if s.name == "lib"]
        shared, isolated = [], []
        for suite in mine:
            if suite.name == "lib":
                continue
            if suite.snmp_real:
                blocked.append((suite, "exige o snmpd do laboratório pela rede interna do Podman (agent-snmp.md); o UDP publicado não alcança o host Windows"))
            elif suite.isolated:
                isolated.append(suite)
            else:
                shared.append(suite)
        if unit:
            plan.append(Invocation(f"{crate}/lib", crate, unit, "unit"))
        if shared:
            plan.append(Invocation(f"{crate}/compartilhado({len(shared)})", crate, shared, "shared"))
        plan += [Invocation(s.id, crate, [s], "isolated", s.exclusive) for s in isolated]
    return plan, blocked


def cargo_args(inv: Invocation, nextest: bool, doc: bool = False) -> list[str]:
    pkg = CRATES[inv.crate][0]
    if inv.kind == "doc":
        return ["test", "-p", pkg, "--offline", "--no-fail-fast", "--doc"]
    base = ["nextest", "run", "--profile", "ci"] if nextest else ["test"]
    args = [*base, "-p", pkg, "--offline", "--no-fail-fast"] + (["--no-tests=pass"] if nextest else [])
    for suite in inv.suites:
        args += ["--lib", "--bins"] if suite.name == "lib" else ["--test", suite.name]
    if not nextest:
        args += ["--", "--nocapture"]
    return args


# =====================================================================================================
# 6. `run`
# =====================================================================================================

class Runner:
    def __init__(self, options):
        self.options = options
        self.stages: list[Stage] = []
        self.env_state: dict | None = None
        self.env_error = ""
        self.dbs: RunDatabases | None = None
        self.lab = detect_lab()
        self.cargo = which("cargo") or "cargo"

    # -- ambiente ---------------------------------------------------------------------------------
    def need_database(self, suites: list[Suite]) -> bool:
        return not self.options.sem_banco and any(s.db or s.nats for s in suites)

    def bring_up(self) -> None:
        started = time.time()
        try:
            self.env_state = ensure_up(lambda m: say(f"  [up] {m}"))
            self.dbs = RunDatabases(self.env_state)
            say(f"  [up] ambiente pronto em {time.time() - started:.1f}s")
        except (EnvError, TimeoutError, subprocess.TimeoutExpired) as error:
            self.env_error = scrub(str(error))
            say(f"  [up] IMPEDIDO: {self.env_error}")

    def environment_for(self, suites: list[Suite]) -> dict:
        """Cria os bancos que ESTAS suítes pedem e devolve as variáveis do filho."""
        env: dict[str, str] = {}
        if sys.platform == "win32":
            env["TARANTULA_TEST_REQUIRE_PLATFORM"] = "1"  # configuração validada nesta máquina (QUALIDADE.md)
        needs = set().union(*(s.vars for s in suites)) if suites else set()
        state, dbs = self.env_state, self.dbs
        if state and dbs:
            if needs & MAIN_VARS:
                main = dbs.clone("main")
                env.update({"TARANTULA_TEST_DATABASE_URL": url(state, APP, main), "TARANTULA_TEST_MIGRATION_DATABASE_URL": url(state, OWNER, main),
                            "TARANTULA_TEST_RECOVERY_DATABASE_URL": url(state, RECOVERY, main),
                            "TARANTULA_TEST_SUPERUSER_DATABASE_URL": url(state, SUPERUSER, main),
                            "TARANTULA_TEST_EXPECTED_DATABASE": main, "TARANTULA_TEST_REQUIRE_DB": "1"})
            if needs & BOOT_VARS:
                boot = dbs.clone("boot")
                env.update({"TARANTULA_TEST_BOOTSTRAP_DATABASE_URL": url(state, APP, boot),
                            "TARANTULA_TEST_BOOTSTRAP_MIGRATION_DATABASE_URL": url(state, OWNER, boot)})
            if needs & UPGRADE_VARS:
                upg = dbs.empty_migration("upg")
                env.update({"TARANTULA_TEST_UPGRADE_DATABASE_URL": url(state, APP, upg), "TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL": url(state, OWNER, upg)})
            if needs & ABORT_VARS:
                env["TARANTULA_TEST_MIGRATION_ABORT_DATABASE_URL"] = url(state, OWNER, dbs.empty_migration("abt"))
            if needs & NATS_VARS:
                env["TARANTULA_TEST_NATS_URL"] = f"nats://{LOOPBACK}:{state['nats']['port']}"
                if "TARANTULA_TEST_NATS_CONTAINER" in needs:
                    env["TARANTULA_TEST_NATS_CONTAINER"] = NATS_CONTAINER
        if self.lab.up and self.lab.runtime and (needs & LAB_VARS):
            env.update({"TARANTULA_LAB_SIM_RUNTIME": str(self.lab.runtime), "TARANTULA_LAB_SIM_DIR": str(self.lab.runtime),
                        "TARANTULA_TEST_REQUIRE_LAB": "1"})
            if self.lab.telnet:
                env["TARANTULA_TEST_LAB_TELNET"] = "1"
        return env

    # -- etapas -----------------------------------------------------------------------------------
    def stage_command(self, name: str, cmd: list[str], cwd: Path, env: dict | None = None, timeout: int = 3600) -> Stage:
        say(f"  > {name}")
        code, output, secs = execute(cmd, cwd, env or child_env(), name, timeout)
        stage = Stage(name, "ok" if code == 0 else "falhou", secs, cmd=" ".join(cmd))
        if code != 0:
            stage.note = short_errors(output)
            stage.failures.append({"suite": name, "test": "", "where": "", "msg": stage.note[:200]})
        return stage

    def rust_checks(self, crates: set[str] | None) -> None:
        """fmt do workspace + clippy do workspace (completo) ou só dos pacotes afetados."""
        self.stages.append(self.stage_command("fmt", [self.cargo, "fmt", "--all", "--", "--check"], ROOT))
        pkgs = ["--workspace"] if crates is None else [a for key in sorted(crates) for a in ("-p", CRATES[key][0])]
        label = "workspace" if crates is None else ",".join(sorted(crates))
        self.stages.append(self.stage_command(f"clippy({label})", [self.cargo, "clippy", *pkgs, "--all-targets", "--offline", "--", "-D", "warnings"], ROOT, child_env()))

    def run_invocation(self, inv: Invocation) -> Stage:
        nextest = self.options.nextest and inv.kind != "doc"
        db_suites = [s for s in inv.suites if s.db or s.nats]
        if db_suites and self.options.sem_banco:
            stage = Stage(inv.label, "nao_executada", note="--sem-banco: suítes que precisam de PostgreSQL/NATS não foram executadas")
            stage.suites = [{"suite": s.id, "passed": 0, "failed": 0, "ignored": 0} for s in inv.suites]
            return stage
        if db_suites and self.env_error:
            return Stage(inv.label, "impedida", note=f"ambiente de banco indisponível: {self.env_error}")
        lock = file_lock("exclusive", timeout=3600) if inv.exclusive and not self.options.sem_banco else contextlib.nullcontext()
        with lock:
            try:
                env = child_env(self.environment_for(inv.suites))
            except (EnvError, TimeoutError) as error:
                return Stage(inv.label, "impedida", note=scrub(str(error)))
            say(f"  > {inv.label}")
            cmd = [self.cargo, *cargo_args(inv, nextest)]
            self.junit_path().unlink(missing_ok=True)
            code, output, secs = execute(cmd, ROOT, env, inv.label, timeout=3600)
        if nextest:
            junit = self.junit_path()
            stage = parse_junit(junit, inv.crate) if junit.exists() and code in (0, 100) else Stage("parse")
            if junit.exists():
                shutil.copy(junit, report_dir() / "logs" / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', inv.label)}.junit.xml")
        else:
            stage = parse_libtest(output, inv.crate)
        stage.name, stage.secs, stage.cmd = inv.label, secs, " ".join(cmd)
        if code != 0 and not stage.failures:
            stage.failures.append({"suite": inv.label, "test": "", "where": "", "msg": short_errors(output)[:200]})
        if code != 0 or stage.failed:
            stage.status = "falhou"
        return stage

    @staticmethod
    def junit_path() -> Path:
        """O nextest grava o JUnit em `<raiz do workspace>/target/nextest/ci/`, mesmo com `target-dir` configurado."""
        return ROOT / "target" / "nextest" / "ci" / "junit.xml"

    def test_stages(self, suites: list[Suite], with_doc: bool) -> list[tuple[Suite, str]]:
        plan, blocked = plan_invocations(suites)
        lab_blocked = [(s, f"laboratório de personas indisponível: {self.lab.reason}") for s in suites if s.lab_hard and not self.lab.up]
        if with_doc:
            for crate in CRATES:
                if any(s.crate == crate and s.name == "lib" for s in suites) and (crate_dir(crate) / "src" / "lib.rs").exists():
                    plan.append(Invocation(f"{crate}/doc", crate, [], "doc"))
        if self.need_database([s for inv in plan for s in inv.suites]):
            self.bring_up()
        impeded_ids = {s.id for s, _ in lab_blocked}
        for inv in plan:
            if inv.kind == "isolated" and inv.suites[0].id in impeded_ids:
                continue
            inv.suites = [s for s in inv.suites if s.id not in impeded_ids]
            if inv.kind == "shared" and not inv.suites:
                continue
            self.stages.append(self.run_invocation(inv))
        return blocked + lab_blocked

    def web_stages(self) -> None:
        web = ROOT / "Tarantula-WEB"
        php, npm = which("php"), which("npm.cmd") or which("npm")
        steps = [("web/pint", [php or "php", "vendor/bin/pint", "--test"], "vendor"),
                 ("web/phpunit", [php or "php", "vendor/bin/phpunit"], "vendor"),
                 ("web/test:unit", [npm or "npm", "run", "test:unit"], "node_modules"),
                 ("web/typecheck", [npm or "npm", "run", "typecheck"], "node_modules"),
                 ("web/build", [npm or "npm", "run", "build"], "node_modules")]
        for name, cmd, needs in steps:
            if not (web / needs).is_dir():
                self.stages.append(Stage(name, "impedida", note=f"Tarantula-WEB/{needs} ausente neste checkout (ignorado pelo Git): rode `composer install`/`npm ci` aqui ou verifique no checkout principal"))
                continue
            stage = self.stage_command(name, cmd, web)
            if name == "web/phpunit":
                self.parse_phpunit(stage)
            elif name == "web/test:unit":
                text = (report_dir() / "logs" / "web_test_unit.log").read_text(encoding="utf-8", errors="replace")
                counts = {k: int(v) for k, v in re.findall(r"^\S?\s*(pass|fail) (\d+)\s*$", text, re.M)}
                stage.passed, stage.failed = counts.get("pass", 0), counts.get("fail", 0)
            self.stages.append(stage)

    def parse_phpunit(self, stage: Stage) -> None:
        log = report_dir() / "logs" / "web_phpunit.log"
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        ok = re.search(r"OK \((\d+) tests?, (\d+) assertions?\)", text)
        bad = re.search(r"Tests: (\d+), Assertions: (\d+)(?:, Failures: (\d+))?(?:, Errors: (\d+))?", text)
        if ok:
            stage.passed = int(ok.group(1))
        elif bad:
            stage.failed = int(bad.group(3) or 0) + int(bad.group(4) or 0)
            stage.passed = max(0, int(bad.group(1)) - stage.failed)
            stage.failures = [{"suite": "web/phpunit", "test": m.group(1), "where": "", "msg": ""} for m in re.finditer(r"^\d+\) (.+)$", text, re.M)][:20] or stage.failures


def run_command(options) -> int:
    started_at = dt.datetime.now().astimezone()
    started = time.time()
    runner = Runner(options)
    mode, files, selection = "completo", [], None
    say(f"verificar: modo={'nextest' if options.nextest else 'cargo test'}")
    if options.suites:
        mode = "suites"
        chosen: dict[str, Suite] = {}
        options.web = options.web or "web" in [t.strip() for t in options.suites.split(",")]
        for token in [t for t in options.suites.split(",") if t.strip() != "web"]:
            found = find_suite(token.strip())
            if not found:
                say(f"suíte desconhecida: {token!r}. Válidas: {', '.join(sorted({s.name for c in CRATES for s in all_suites(c)}))}")
                return 2
            chosen.update({s.id: s for s in found})
        suites, clippy_crates = list(chosen.values()), {s.crate for s in chosen.values()}
        run_web = options.web
    elif options.afetados:
        mode = "afetados"
        try:
            files = [f.strip() for f in options.arquivos.split(",") if f.strip()] if options.arquivos else changed_files(options.base)
        except EnvError as error:
            say(f"não consegui comparar com a base {options.base!r}: {error}")
            return 2
        selection = select(files)
        suites = sorted(selection.suites.values(), key=lambda s: (s.crate, s.name))
        clippy_crates, run_web = set(selection.clippy), selection.web or options.web
        say(f"verificar: {len(files)} arquivo(s) alterado(s) contra {options.base}")
        for file, why in selection.notes:
            say(f"  {file}: {why}")
        if not suites and not run_web and not selection.selftest and not selection.parity:
            say("nada a verificar (todas as mudanças ignoradas por regra); ver notas acima")
    else:
        suites = [s for crate in CRATES for s in all_suites(crate)]
        clippy_crates, run_web = None, True
    blocked: list[tuple[Suite, str]] = []
    try:
        if suites or clippy_crates is None or clippy_crates:
            claim_target(options.recompilar)
        if clippy_crates is None or clippy_crates:
            runner.rust_checks(clippy_crates)
        blocked = runner.test_stages(suites, with_doc=(mode == "completo"))
        if run_web:
            runner.web_stages()
        if mode == "completo" or (selection and selection.parity):
            tool = [sys.executable, "-X", "utf8", str(ROOT / PARITY_TOOL)]
            runner.stages.append(runner.stage_command("parity", [*tool, "--estrito", "--exigir-decisao", "--verificar-doc"], ROOT))
            # os testes da ferramenta (arquivos reais, mutacoes) tambem sao gate: sem isto test_check_parity.py nunca rodava
            tests = [sys.executable, "-X", "utf8", "-m", "unittest", "discover", "-s", str(ROOT / "Tarantula-SERVER" / "tools"), "-p", "test_check_parity.py"]
            runner.stages.append(runner.stage_command("parity-testes", tests, ROOT))
        if selection and selection.selftest:
            runner.stages.append(runner.stage_command("selftest", [sys.executable, "-X", "utf8", str(Path(__file__).resolve()), "selftest"], ROOT))
    finally:
        if runner.dbs:
            runner.dbs.close()
    return finish(runner, mode, files, selection, blocked, started_at, time.time() - started, options)


def finish(runner: Runner, mode: str, files: list[str], selection: Selection | None, blocked: list[tuple[Suite, str]],
           started_at: dt.datetime, total: float, options) -> int:
    stages = runner.stages
    passed, failed, ignored = (sum(getattr(s, k) for s in stages) for k in ("passed", "failed", "ignored"))
    failed_stages = [s for s in stages if s.status == "falhou"]
    skips = [k for s in stages for k in s.skips if k["count"]]
    impeded = [(s.name, s.note) for s in stages if s.status == "impedida"] + [(s.id, why) for s, why in blocked]
    not_run = [(s.name, s.note) for s in stages if s.status == "nao_executada"]
    failures = [f for s in stages for f in s.failures]
    exit_code = 1 if failed_stages or failed else 0
    verdict = "FALHOU" if exit_code else ("VERDE COM RESSALVAS" if (skips or impeded or not_run) else "VERDE")

    lines = [f"# verificar — {mode}", "", f"Início {started_at.isoformat(timespec='seconds')}; duração {total:.0f}s; resultado **{verdict}**.", ""]
    lines += ["| Etapa | Estado | Passou | Falhou | Ignorado | Tempo |", "|---|---|---:|---:|---:|---:|"]
    for s in stages:
        lines.append(f"| {s.name} | {s.status} | {s.passed} | {s.failed} | {s.ignored} | {s.secs:.1f}s |")
    lines += ["", f"Totais: passou {passed}, falhou {failed}, ignorado (#[ignore]) {ignored}.", ""]
    if failures:
        lines += ["## Falhas", ""] + [f"- `{f['suite']}` {f['test']} — {f['where'] or 'sem arquivo:linha'} — {f['msg']}" for f in failures] + [""]
    if skips:
        lines += ["## Puladas (o teste retornou cedo: NÃO é aprovação)", ""] + [f"- `{k['suite']}` ×{k['count']}: {k['reason']}" for k in skips] + [""]
    if impeded:
        lines += ["## Impedidas (não rodaram)", ""] + [f"- `{n}`: {w}" for n, w in impeded] + [""]
    if not_run:
        lines += ["## Não executadas por opção", ""] + [f"- `{n}`: {w}" for n, w in not_run] + [""]
    if selection:
        lines += ["## Seleção (`--afetados`)", ""] + [f"- `{f}`: {w}" for f, w in selection.notes] + [""]
    text = scrub("\n".join(lines))
    (report_dir() / "ultimo.md").write_text(text, encoding="utf-8")
    data = {"version": 1, "mode": mode, "runner": "nextest" if options.nextest else "cargo-test", "started": started_at.isoformat(timespec="seconds"),
            "seconds": round(total, 1), "verdict": verdict, "files": files,
            "totals": {"passed": passed, "failed": failed, "ignored": ignored},
            "stages": [{k: v for k, v in s.__dict__.items() if k != "tests"} for s in stages],
            "failures": failures, "skipped": skips, "impeded": impeded, "not_run": not_run,
            "tests": {k: v for s in stages for k, v in s.tests.items()}}
    (report_dir() / "ultimo.json").write_text(scrub(json.dumps(data, indent=1, ensure_ascii=False)), encoding="utf-8")

    say("")
    for s in stages:
        counts = f"  passou {s.passed} falhou {s.failed} ignorado {s.ignored}" if (s.passed or s.failed or s.ignored) else ""
        say(f"[{s.status:>13}] {s.name:<34} {s.secs:7.1f}s{counts}{('  ' + s.note[:90]) if s.note and s.status != 'ok' else ''}")
    say(f"\nRESUMO: {verdict} | passou {passed}, falhou {failed}, ignorado {ignored} | puladas {sum(k['count'] for k in skips)} em {len({k['suite'] for k in skips})} suíte(s) | impedidas {len(impeded)} | {total:.0f}s")
    for f in failures[:25]:
        say(f"  FALHA {f['suite']} {f['test']} {f['where']}: {f['msg']}")
    if len(failures) > 25:
        say(f"  ... e mais {len(failures) - 25} falha(s) (ver relatório)")
    for k in skips[:15]:
        say(f"  PULADA {k['suite']} x{k['count']}: {k['reason']}")
    for name, why in impeded[:15]:
        say(f"  IMPEDIDA {name}: {why[:140]}")
    say(f"Relatório: {report_dir() / 'ultimo.md'} (e ultimo.json, logs/)")
    return exit_code


# =====================================================================================================
# 7. Demais comandos: status, env, comparar
# =====================================================================================================

def status_command() -> int:
    state = load_state()
    say(f"estado compartilhado: {state_dir()}")
    try:
        podman_ready_quiet = bool(PODMAN) and podman("info", check=False, timeout=60).returncode == 0
    except EnvError:
        podman_ready_quiet = False
    say(f"podman: {'ativo' if podman_ready_quiet else 'INDISPONÍVEL'}")
    if podman_ready_quiet:
        have = containers()
        for name in (PG_CONTAINER, NATS_CONTAINER):
            say(f"  {name}: {have.get(name, 'ausente')}")
        if state and have.get(PG_CONTAINER) == "running":
            dbs = psql("SELECT datname FROM pg_database WHERE datname LIKE 'tarantula\\_%' ORDER BY 1", check=False)
            models = [d for d in dbs.splitlines() if d.startswith(f"{PREFIX}model_")]
            runs = [d for d in dbs.splitlines() if RUN_DB_PATTERN.match(d)]
            say(f"  PostgreSQL 127.0.0.1:{state['pg']['port']}  NATS 127.0.0.1:{state['nats']['port']}")
            say(f"  modelo atual: {model_name()} ({'pronto' if model_name() in models else 'a construir no próximo `up`/`run`'}); modelos: {len(models)}; bancos de execuções em andamento/órfãos: {len(runs)}")
    lab = detect_lab()
    say(f"laboratório de personas: {'no ar' if lab.up else 'fora do ar'}{' (Telnet ' + ('sim' if lab.telnet else 'não') + ')' if lab.up else ' - ' + lab.reason}")
    return 0


def env_command() -> int:
    """Só os NOMES: os valores (com segredos) são injetados por `run` nos filhos e nunca impressos."""
    names = sorted(MAIN_VARS | BOOT_VARS | (UPGRADE_VARS - {"TARANTULA_TEST_UPGRADE_"}) | ABORT_VARS | NATS_VARS | {"TARANTULA_LAB_SIM_RUNTIME", "TARANTULA_LAB_SIM_DIR", "TARANTULA_TEST_REQUIRE_LAB", "TARANTULA_TEST_LAB_TELNET", "TARANTULA_TEST_REQUIRE_PLATFORM"})
    say("Variáveis que `run` injeta nos filhos (valores ocultos; cada execução usa bancos próprios):")
    for name in names:
        say(f"  {name}")
    say("Use `python -X utf8 tools/verificar.py run --suites <nome>` para rodar com elas.")
    return 0


def comparar_command(first: str, second: str) -> int:
    a, b = (json.loads(Path(p).read_text(encoding="utf-8"))["tests"] for p in (first, second))
    only_a, only_b = sorted(set(a) - set(b)), sorted(set(b) - set(a))
    differ = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    say(f"{first}: {len(a)} testes; {second}: {len(b)} testes; só no primeiro {len(only_a)}; só no segundo {len(only_b)}; resultado diferente {len(differ)}")
    for key in only_a[:20]:
        say(f"  só no primeiro: {key} ({a[key]})")
    for key in only_b[:20]:
        say(f"  só no segundo: {key} ({b[key]})")
    for key in differ[:20]:
        say(f"  difere: {key}: {a[key]} x {b[key]}")
    return 0 if not (only_a or only_b or differ) else 1


# =====================================================================================================
# 8. selftest (sem Podman e sem banco)
# =====================================================================================================

LIBTEST_SAMPLE = """\
     Running tests\\retention.rs (C:\\t\\debug\\deps\\retention-abc.exe)

running 3 tests
skipped: TARANTULA_TEST_SMALL_VOLUME is not set
test a_ok ... ok
test b_bad ... FAILED
test c_ign ... ignored
thread 'b_bad' (123) panicked at tests/retention.rs:42:9:
assertion `left == right` failed
  left: 1
 right: 2

failures:
    b_bad

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src\\lib.rs (C:\\t\\debug\\deps\\tarantula_server-abc.exe)

running 1 test
test x::tests::unit ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""


def selftest_command() -> int:
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    # parser libtest: contagens, falha com arquivo:linha, ignorado e "pulado" separados
    parsed = parse_libtest(LIBTEST_SAMPLE, "server")
    check("libtest: totais", (parsed.passed, parsed.failed, parsed.ignored) == (2, 1, 1), str((parsed.passed, parsed.failed, parsed.ignored)))
    check("libtest: falha com arquivo:linha", parsed.failures and parsed.failures[0]["where"] == "tests/retention.rs:42" and "assertion" in parsed.failures[0]["msg"], str(parsed.failures))
    check("libtest: suítes e pulados", [s["suite"] for s in parsed.suites] == ["server/retention", "server/lib"] and parsed.skips and parsed.skips[0]["suite"] == "server/retention", str(parsed.skips))
    # JUnit do nextest
    junit = ('<testsuites><testsuite name="tarantula-server::retention"><testcase name="a" classname="x"/>'
             '<testcase name="b"><failure message="boom">thread \'b\' panicked at tests/r.rs:7:1:\nboom</failure></testcase>'
             '<testcase name="c"><skipped/></testcase></testsuite></testsuites>')
    path = report_dir() / "selftest.junit.xml"
    path.write_text(junit, encoding="utf-8")
    parsed_junit = parse_junit(path, "server")
    path.unlink()
    check("junit: totais e falha", (parsed_junit.passed, parsed_junit.failed, parsed_junit.ignored) == (1, 1, 1) and parsed_junit.failures[0]["where"] == "tests/r.rs:7", str(parsed_junit.failures))
    # segurança: `down` só toca no prefixo; segredos nunca saem
    check("down: só o prefixo", is_ours("tarantula_vfy_pg") and not any(is_ours(n) for n in ("tarantula_lab", "tarantula-ond01-visual-postgres", "tarantula-sim-nats", "postgres")))
    _SECRETS.add("s3cr3t-value")
    check("redação de segredos", "s3cr3t-value" not in scrub("url=postgres://u:s3cr3t-value@h/db"))
    _SECRETS.discard("s3cr3t-value")
    fake = {"pg": {"port": 1, "super": "S", "owner": "O", "app": "A", "recovery": "R"}}
    check("URL só em loopback", "@127.0.0.1:" in url(fake, APP, "tarantula_test_x") and url(fake, APP, "d").startswith("postgres://vfy_app:A@"))
    check("filhos sem TARANTULA_* herdado", "TARANTULA_TEST_DATABASE_URL" not in child_env() and child_env({"X": "1"})["X"] == "1")
    # tabela do mapa: referências existem; todo módulo tem regra ou é hub; e o que cada suíte importa está coberto
    server = {s.name for s in all_suites("server")}
    agent = {s.name for s in all_suites("agent")}
    missing = sorted({n for names in list(SERVER_MODULE_SUITES.values()) + [SERVER_MIGRATION_SUITES, SERVER_PROTOCOL_SUITES] for n in names} - server)
    check("tabela: suítes do SERVER existem", not missing, str(missing))
    missing = sorted({n for names in list(SERVER_MODULE_AGENT.values()) + list(AGENT_MODULE_SUITES.values()) + [AGENT_E2E] for n in names} - agent)
    check("tabela: suítes do AGENT existem", not missing, str(missing))
    modules = set(src_modules("server"))
    check("tabela: todo módulo do SERVER tem regra ou é hub", not (modules - set(SERVER_MODULE_SUITES) - SERVER_HUBS), str(sorted(modules - set(SERVER_MODULE_SUITES) - SERVER_HUBS)))
    stale = sorted((set(SERVER_MODULE_SUITES) | SERVER_HUBS) - modules)
    check("tabela: nenhum módulo inexistente", not stale, str(stale))
    # 1) Mudança em src/retention.rs: as suítes certas, e não as de autorização
    sel = select(["Tarantula-SERVER/src/retention.rs"])
    got = {s.name for s in sel.suites.values() if s.crate == "server"}
    check("afetados: retention", {"retention", "config_ingest", "assets_lifecycle", "git_export", "contract"} <= got and "authorization_matrix" not in got and "bootstrap" not in got, str(sorted(got)))
    # 2) AGENT jobs
    sel = select(["Tarantula-AGENT/src/jobs.rs"])
    got = {s.name for s in sel.suites.values()}
    check("afetados: agent jobs", {"jobs_e2e", "schedule_e2e", "package_e2e", "lib"} <= {s.name for s in sel.suites.values() if s.crate == "agent"} and not any(s.crate == "server" for s in sel.suites.values()), str(sorted(got)))
    # paridade (06-T7): os arquivos da paridade disparam a verificação; o resto não
    check("afetados: paridade", select(["Tarantula-SERVER/crates/cli/parity.json"]).parity and select(["Tarantula-SERVER/tools/check_parity.py"]).selftest and not select(["docs/x.md"]).parity)
    parity = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / PARITY_TOOL), "--autoteste"], capture_output=True, text=True, encoding="utf-8")
    check("paridade: autoteste da ferramenta", parity.returncode == 0, parity.stdout[-300:])
    # 3) WEB
    sel = select(["Tarantula-WEB/app/Http/Controllers/Foo.php"])
    check("afetados: WEB só WEB", sel.web and not sel.suites and not sel.clippy)
    # fallback: arquivo sem regra roda o crate inteiro; documentação é ignorada MAS listada
    sel = select(["Tarantula-AGENT/algo-desconhecido.bin"])
    check("afetados: fallback = crate inteiro", {s.name for s in sel.suites.values()} == agent | {"lib"}, "")
    sel = select(["docs/x.md"])
    check("afetados: docs ignorados e listados", not sel.suites and sel.notes and "ignorado" in sel.notes[0][1])
    sel = select(["Tarantula-SERVER/migrations/0999_x.sql"])
    check("afetados: migração", {"migrations_checksums", "contract", "rls"} <= {s.name for s in sel.suites.values() if s.crate == "server"} and any(s.name == "jobs_e2e" for s in sel.suites.values()))
    sel = select(["Tarantula-SERVER/src/http.rs"])
    check("afetados: hub = todas as suítes do SERVER", {s.name for s in sel.suites.values() if s.crate == "server"} == server | {"lib"})
    # cobertura: toda suíte que importa um módulo não-hub o tem na seleção desse módulo
    gaps = []
    for module in sorted(modules - SERVER_HUBS):
        chosen = {s.name for s in select([f"Tarantula-SERVER/src/{module}.rs" if (crate_dir("server") / "src" / f"{module}.rs").exists() else f"Tarantula-SERVER/src/{module}/mod.rs"]).suites.values() if s.crate == "server"}
        gaps += [f"{module}:{name}" for name in importers("server", module) - chosen]
    check("afetados: importadores sempre incluídos", not gaps, str(gaps))
    # classificação por variáveis (detectada no código dos testes)
    by_name = {s.name: s for s in all_suites("server")}
    check("classe: bootstrap isolada", by_name["bootstrap"].isolated and by_name["bootstrap"].db)
    check("classe: runtime_guard exclusiva", by_name["runtime_guard"].exclusive and by_name["outbox"].exclusive and by_name["outbox"].nats)
    check("classe: retention compartilhada", by_name["retention"].db and not by_name["retention"].isolated)
    check("classe: sem banco", not by_name["contract"].db and not by_name["authorization"].db)
    agent_by = {s.name: s for s in all_suites("agent")}
    check("classe: lab", agent_by["catalog_lab"].lab_hard and agent_by["jobs_e2e"].lab and not agent_by["jobs_e2e"].lab_hard)
    plan, blocked = plan_invocations(list(by_name.values()) + list(agent_by.values()))
    check("plano: snmp real impedida, nada some", [s.name for s, _ in blocked] == [SNMP_REAL_SUITE] and sum(len(i.suites) for i in plan) + len(blocked) == len(by_name) + len(agent_by))
    # nextest: todo binário de teste com trava em memória (`static ...Mutex|RwLock|Semaphore`) está num test-group
    nextest_text = (ROOT / ".config" / "nextest.toml").read_text(encoding="utf-8")
    grouped = set(re.findall(r"binary\(=(\w+)\)", nextest_text))
    lock_pattern = re.compile(r"static\s+[A-Z_]+\s*:[^;=]*(?:Mutex|RwLock|Semaphore)")
    need_group: set[str] = set()
    for crate in ("server", "agent"):
        for path in sorted((crate_dir(crate) / "tests").rglob("*.rs")):
            if lock_pattern.search(path.read_text(encoding="utf-8", errors="replace")):
                owners = support_dir_suites(crate, path) or {path.stem}
                need_group |= owners
    check("nextest: binários com trava em memória estão nos grupos", need_group <= grouped, str(sorted(need_group - grouped)))
    check("migrações: hash dos bytes das migrações", migrations_hash()[1] > 0)
    check("dependências lidas do Cargo.toml", dependents("contracts") == {"server", "agent", "api-client", "cli"} and dependents("server") == {"agent", "api-client", "cli"} and dependents("agent") == set(), str(dependents("contracts")))
    width = max(len(n) for n, _, _ in checks)
    for name, ok, detail in checks:
        say(f"  {'ok  ' if ok else 'FALHA'} {name:<{width}} {'' if ok else detail}")
    failed = [n for n, ok, _ in checks if not ok]
    say(f"selftest: {len(checks) - len(failed)}/{len(checks)} verificações")
    return 1 if failed else 0


# =====================================================================================================
# 9. CLI
# =====================================================================================================

def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="verificar.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("up", "status", "env", "down", "selftest"):
        sub.add_parser(name)
    cmp_ = sub.add_parser("comparar")
    cmp_.add_argument("a")
    cmp_.add_argument("b")
    run = sub.add_parser("run")
    mode = run.add_mutually_exclusive_group()
    mode.add_argument("--afetados", action="store_true", help="só o que a árvore alterada (contra --base e não commitado) afeta")
    mode.add_argument("--completo", action="store_true", help="tudo (padrão)")
    mode.add_argument("--suites", help="lista separada por vírgula: nome ou crate/nome (ex.: retention,agent/jobs_e2e)")
    run.add_argument("--base", default="main")
    run.add_argument("--arquivos", help="com --afetados: lista de caminhos (relativos à raiz) no lugar do que o Git informa; simula uma mudança")
    run.add_argument("--sem-banco", action="store_true")
    run.add_argument("--web", action="store_true")
    run.add_argument("--nextest", action="store_true")
    run.add_argument("--recompilar", action="store_true", help="limpa os 4 pacotes do projeto no target compartilhado antes de compilar")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "up":
            state = ensure_up()
            say(f"ambiente pronto: PostgreSQL 127.0.0.1:{state['pg']['port']}, NATS 127.0.0.1:{state['nats']['port']}, modelo {model_name()}")
            return 0
        if args.cmd == "down":
            return down()
        if args.cmd == "status":
            return status_command()
        if args.cmd == "env":
            return env_command()
        if args.cmd == "selftest":
            return selftest_command()
        if args.cmd == "comparar":
            return comparar_command(args.a, args.b)
        return run_command(args)
    except (EnvError, TimeoutError) as error:
        say(f"ERRO de ambiente: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
