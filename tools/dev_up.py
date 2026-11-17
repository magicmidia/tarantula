#!/usr/bin/env python3
"""Ambiente de desenvolvimento local do Tarântula: um comando sobe a aplicação para abrir no navegador. Só biblioteca padrão.

    python -X utf8 tools/dev_up.py up [--rebuild]     sobe (ou confirma) PostgreSQL, NATS, SERVER e WEB; idempotente
    python -X utf8 tools/dev_up.py status | logs [server|web|pg|nats] [-n N] | totp | smoke
    python -X utf8 tools/dev_up.py shots [--out P]    login real no navegador + PNG de todas as telas e abas + relatorio.md (ver DEV-LOCAL.md)
    python -X utf8 tools/dev_up.py lab                personas de simulador + organização/ativos de teste, SEM AGENT (opcional; ver DEV-LOCAL.md)
    python -X utf8 tools/dev_up.py agent2 [--rebuild] AGENT Linux em contêiner na rede dos simuladores + descoberta/portas/terminal (o `full` o chama)
    python -X utf8 tools/dev_up.py down [--purge]     para tudo; --purge apaga também os dados (banco, segredos, logs)

Tudo só em 127.0.0.1, com dados de TESTE. PostgreSQL 18 e NATS JetStream em Podman (prefixo `tarantula_dev_`, imagens já
presentes; nunca baixa nada); SERVER e WEB são processos do Windows em segundo plano (PID e log em `.local/dev/`).
Segredos são gerados uma vez em `.local/dev/` (ignorado pelo Git) e nunca impressos; a lista de senhas assinada e a chave
pública são de TESTE (gerada pelo auxiliar do laboratório visual) e NÃO são a lista real do release.
Não toca em outros recursos (`tarantula_lab`, `tarantula-ond01-visual-*`, `tarantula-sim-*` exceto via `lab`, `tarantula_vfy_*`).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from pathlib import Path

# `TARANTULA_DEV_ROOT`: roda estas ferramentas (de outro worktree) sobre o ambiente de um checkout que já tem .local/dev, vendor e node_modules.
ROOT = Path(os.environ.get("TARANTULA_DEV_ROOT") or Path(__file__).resolve().parent.parent).resolve()
DEV = ROOT / ".local" / "dev"
WEB_DIR = ROOT / "Tarantula-WEB"
HELPER_MANIFEST = ROOT / "docs" / "desenvolvimento" / "lab-visual" / "lab-helper" / "Cargo.toml"
LAB_SIM = ROOT / "docs" / "desenvolvimento" / "lab-sim" / "lab_sim.py"

PREFIX = "tarantula_dev_"
LABEL = "tarantula.dev=1"
PG_C, NATS_C = PREFIX + "pg", PREFIX + "nats"
PG_VOL, NATS_VOL = PREFIX + "pgdata", PREFIX + "natsdata"
PG_IMAGE = "docker.io/library/postgres:18.6"
NATS_IMAGE = "docker.io/library/nats:2.15.1"
DB_NAME, PG_SUPER = "tarantula_dev", "dev_super"
OWNER, APP, CONSOLE = "tarantula_owner", "tarantula_app", "tarantula_console"
LOOPBACK = "127.0.0.1"
# `web` é a porta PÚBLICA (proxy: HTTP para o PHP e o WebSocket do terminal para o SERVER); `php` é o `php -S` interno.
DEFAULT_PORTS = {"pg": 17432, "nats": 17422, "server": 17080, "web": 17100, "php": 17101}
ADMIN_LOGIN, ADMIN_NAME = "dev.admin", "Administrador Dev (teste)"
SMOKE_PAGES = ["/", "/organizations", "/users", "/settings/general", "/activity"]
EXES = {"server": "tarantula-server.exe", "web": "php.exe", "nts": "tarantula-lab-nts.exe", "agent": "tarantula-agent.exe",
        "proxy": Path(sys.executable).name.lower(), "fwd": Path(sys.executable).name.lower()}
# Tudo o que este script cria em .local/dev (o `down --purge` apaga só isto).
OWNED = ["estado.json", "segredos.json", "credenciais.txt", "recovery-material.txt", "pg.env.tmp", "web.sqlite", "blocklist", "bin", "logs", "run",
         "tls", "pki", "pki-root", "artifacts", "git-export", "agent", "nts-src", "models"]  # os quatro últimos grupos: `full`


class DevError(Exception):
    """Falha esperada: mensagem em português, sem segredos, código de saída 2."""


# ----------------------------------------------------------------------------------------------------------------
# Estado, segredos e saída
# ----------------------------------------------------------------------------------------------------------------
def say(message: str = "") -> None:
    print(scrub(message), flush=True)


_secret_values: list[str] = []


def scrub(text: str) -> str:
    """Nada que veio de um filho (ou de uma exceção) sai com um segredo gerado aqui."""
    for value in _secret_values:
        text = text.replace(value, "***")
    return text


def read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_estado() -> dict:
    return read_json(DEV / "estado.json") or {}


def save_estado(estado: dict) -> None:
    write_json(DEV / "estado.json", estado)


def load_segredos() -> dict | None:
    seg = read_json(DEV / "segredos.json")
    if seg:
        register_secrets(seg)
    return seg


def register_secrets(seg: dict) -> None:
    flat = list(seg["pg"].values()) + list(seg["keys"].values()) + [seg["app_key"], seg["admin"]["password"], seg["admin"]["totp_base32"], seg.get("pki_root_password"),
                                                                       seg.get("agent2_master_key")]
    for user in seg.get("lab_users", {}).values():  # usuários de teste do `full`
        flat += [user["password"], user["totp_base32"]]
    _secret_values[:] = [v for v in flat if isinstance(v, str) and len(v) >= 8]


def b32_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def new_segredos() -> dict:
    seg = {
        "pg": {"super": secrets.token_hex(20), "owner": secrets.token_hex(20), "app": secrets.token_hex(20), "console": secrets.token_hex(20)},
        # Seis chaves de 64 hex, diferentes entre si (instalacao.md, "Segredos").
        "keys": {k: secrets.token_hex(32) for k in ("totp", "credential", "package_signing", "recording", "artifact", "pki")},
        "app_key": "base64:" + base64.b64encode(secrets.token_bytes(32)).decode(),
        "admin": {"username": ADMIN_LOGIN, "display_name": ADMIN_NAME, "password": secrets.token_urlsafe(18), "totp_base32": b32_secret()},
    }
    write_json(DEV / "segredos.json", seg)
    register_secrets(seg)
    return seg


def totp_code(secret_b32: str, step: int) -> str:
    """RFC 6238: HMAC-SHA1, 30 s, 6 dígitos (parâmetros do SERVER)."""
    digest = hmac.new(base64.b32decode(secret_b32), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def otpauth_url(seg: dict) -> str:
    admin = seg["admin"]
    return (f"otpauth://totp/Tarantula:{admin['username']}?secret={admin['totp_base32']}"
            "&issuer=Tarantula&algorithm=SHA1&digits=6&period=30")


def write_credentials(estado: dict, seg: dict) -> None:
    ports = estado["ports"]
    lines = [
        "Tarantula, ambiente de DESENVOLVIMENTO LOCAL (dados de teste; nunca versionar nem compartilhar este arquivo).",
        "",
        f"WEB (abra no navegador): http://{LOOPBACK}:{ports['web']}",
        f"SERVER (API REST):       http://{LOOPBACK}:{ports['server']}",
        "",
        "Administrador global de teste",
        f"  login:    {seg['admin']['username']}",
        f"  senha:    {seg['admin']['password']}",
        f"  TOTP (base32): {seg['admin']['totp_base32']}",
        f"  otpauth:  {otpauth_url(seg)}",
        "  código atual: python -X utf8 tools/dev_up.py totp   (cada código vale uma vez, janela de 30 s)",
        "",
        "Material de recuperação do administrador: .local/dev/recovery-material.txt",
        f"PostgreSQL: {LOOPBACK}:{ports['pg']}, banco {DB_NAME}; senhas dos papéis em .local/dev/segredos.json",
    ]
    for user in seg.get("lab_users", {}).values():  # usuários de teste do `full` (organização de laboratório)
        lines += ["", f"Usuário de teste {user['username']}", f"  senha:    {user['password']}", f"  TOTP (base32): {user['totp_base32']}",
                  f"  código atual: python -X utf8 tools/dev_up.py totp --user {user['username']}"]
    (DEV / "credenciais.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ----------------------------------------------------------------------------------------------------------------
# Processos, rede e Podman
# ----------------------------------------------------------------------------------------------------------------
PODMAN = shutil.which("podman")


def run(cmd: list[str], env: dict | None = None, cwd: Path | None = None, input: str | None = None, timeout: int = 600,
        check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(cmd, env=env, cwd=cwd, input=input, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=timeout)
    if check and result.returncode != 0:
        tail = (result.stderr or result.stdout).strip()[-500:]
        raise DevError(f"{Path(cmd[0]).name} {' '.join(str(a) for a in cmd[1:3])} falhou (código {result.returncode}): {tail}")
    return result


def podman(*args: str, input: str | None = None, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    if not PODMAN:
        raise DevError("podman não encontrado no PATH")
    return run([PODMAN, *args], input=input, check=check, timeout=timeout)


def port_free(port: int) -> bool:
    with socket.socket() as sock:
        return sock.connect_ex((LOOPBACK, port)) != 0


def pick_ports() -> dict:
    ports, taken = {}, set()
    for name, default in DEFAULT_PORTS.items():
        port = default
        while not port_free(port) or port in taken:
            port += 1
            if port > default + 50:
                raise DevError(f"sem porta livre perto de {default} em {LOOPBACK}")
        ports[name] = port
        taken.add(port)
    return ports


def tcp_up(port: int) -> bool:
    return not port_free(port)


def http_get(url: str, timeout: float = 5) -> tuple[int, str]:
    """GET só em loopback, sem proxy. (0, '') se não conectar."""
    if not url.startswith(f"http://{LOOPBACK}:"):
        raise DevError("só falo com 127.0.0.1")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")
    except OSError:
        return 0, ""


def wait_for(condition, seconds: int, what: str) -> None:
    for _ in range(seconds * 2):
        if condition():
            return
        time.sleep(0.5)
    raise DevError(f"tempo esgotado aguardando: {what}")


def pid_file(name: str) -> Path:
    return DEV / "run" / f"{name}.pid"


def pid_alive(name: str) -> int | None:
    """PID gravado, se o processo ainda existe e é o executável esperado (nunca mata um PID reciclado)."""
    try:
        pid = int(pid_file(name).read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    listing = run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], check=False).stdout.strip()
    return pid if listing.lower().startswith(f'"{EXES[name]}"') else None


def spawn(name: str, cmd: list[str], env: dict, cwd: Path) -> int:
    """Processo do Windows em segundo plano (sobrevive a este script); saída em `.local/dev/logs/<nome>.log`."""
    (DEV / "run").mkdir(parents=True, exist_ok=True)
    log = DEV / "logs" / f"{name}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    if log.exists() and log.stat().st_size > 5_000_000:
        log.replace(log.with_suffix(".log.1"))
    base = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    with log.open("ab") as out:
        for flags in (base | 0x01000000, base):  # CREATE_BREAKAWAY_FROM_JOB primeiro; sem ele se o job não deixar
            try:
                proc = subprocess.Popen(cmd, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, creationflags=flags)
                break
            except OSError:
                proc = None
    if proc is None:
        raise DevError(f"não consegui iniciar {name}")
    pid_file(name).write_text(str(proc.pid), encoding="ascii")
    return proc.pid


def stop_proc(name: str) -> bool:
    pid = pid_alive(name)
    if pid is None:
        pid_file(name).unlink(missing_ok=True)
        return False
    run(["taskkill", "/PID", str(pid), "/T", "/F"], check=False)
    pid_file(name).unlink(missing_ok=True)
    return True


def clean_env(extra: dict) -> dict:
    """Nada `TARANTULA_*` do chamador vaza para os filhos (um banco alheio apontado por engano)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("TARANTULA_")}
    env.update({"RUST_BACKTRACE": "0", "NO_COLOR": "1"})
    env.update(extra)
    return env


def container_state(name: str) -> str | None:
    result = podman("ps", "-a", "--filter", f"name=^{name}$", "--format", "{{.Labels}}\t{{.State}}", check=False)
    line = result.stdout.strip().splitlines()[0] if result.stdout.strip() else ""
    if not line:
        return None
    labels, _, state = line.rpartition("\t")
    if LABEL not in labels:
        raise DevError(f"o contêiner {name} existe mas não é deste ambiente (sem o rótulo {LABEL}); abortando")
    return state


def volume_exists(name: str) -> bool:
    return podman("volume", "exists", name, check=False).returncode == 0


# ----------------------------------------------------------------------------------------------------------------
# Infraestrutura: PostgreSQL e NATS
# ----------------------------------------------------------------------------------------------------------------
ROLES_SQL = """
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_runtime') THEN CREATE ROLE tarantula_runtime NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_recovery') THEN
    CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_owner') THEN
    CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_app') THEN
    CREATE ROLE tarantula_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE tarantula_runtime; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_console') THEN
    CREATE ROLE tarantula_console LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS IN ROLE tarantula_recovery; END IF;
END $$;
ALTER ROLE tarantula_owner PASSWORD '{owner}';
ALTER ROLE tarantula_app PASSWORD '{app}';
ALTER ROLE tarantula_console PASSWORD '{console}';
ALTER ROLE tarantula_console SET log_statement = 'none';
ALTER ROLE tarantula_console SET log_parameter_max_length = 0;
ALTER ROLE tarantula_console SET log_parameter_max_length_on_error = 0;
ALTER DATABASE {db} OWNER TO tarantula_owner;
GRANT CREATE, CONNECT ON DATABASE {db} TO tarantula_owner;
"""


def db_url(estado: dict, seg: dict, role: str) -> str:
    key = {OWNER: "owner", APP: "app", CONSOLE: "console"}[role]
    return f"postgres://{role}:{seg['pg'][key]}@{LOOPBACK}:{estado['ports']['pg']}/{DB_NAME}"


def ensure_infra(estado: dict, seg: dict) -> None:
    for image in (PG_IMAGE, NATS_IMAGE):
        if podman("image", "exists", image, check=False).returncode != 0:
            raise DevError(f"imagem {image} ausente localmente (este script nunca baixa imagens)")
    ports = estado["ports"]
    state = container_state(PG_C)
    if state is None:
        say(f"criando {PG_C} ({LOOPBACK}:{ports['pg']})")
        envfile = DEV / "pg.env.tmp"
        envfile.write_text(f"POSTGRES_USER={PG_SUPER}\nPOSTGRES_PASSWORD={seg['pg']['super']}\nPOSTGRES_DB={DB_NAME}\n", encoding="ascii")
        try:
            podman("run", "-d", "--pull=never", "--name", PG_C, "--label", LABEL, "--shm-size=256m", "-p", f"{LOOPBACK}:{ports['pg']}:5432",
                   "-v", f"{PG_VOL}:/var/lib/postgresql", "--env-file", str(envfile), PG_IMAGE)
        finally:
            envfile.unlink(missing_ok=True)
    elif state != "running":
        say(f"iniciando {PG_C}")
        podman("start", PG_C)
    state = container_state(NATS_C)
    if state is None:
        say(f"criando {NATS_C} ({LOOPBACK}:{ports['nats']})")
        podman("run", "-d", "--pull=never", "--name", NATS_C, "--label", LABEL, "-p", f"{LOOPBACK}:{ports['nats']}:4222",
               "-v", f"{NATS_VOL}:/data", NATS_IMAGE, "-js", "-sd", "/data")
    elif state != "running":
        say(f"iniciando {NATS_C}")
        podman("start", NATS_C)
    wait_for(lambda: podman("exec", PG_C, "pg_isready", "-h", LOOPBACK, "-p", "5432", check=False).returncode == 0, 120, "PostgreSQL aceitar conexões")
    sql = ROLES_SQL.format(owner=seg["pg"]["owner"], app=seg["pg"]["app"], console=seg["pg"]["console"], db=DB_NAME)
    podman("exec", "-i", PG_C, "psql", "-U", PG_SUPER, "-d", DB_NAME, "-v", "ON_ERROR_STOP=1", "-q", input=sql)
    wait_for(lambda: tcp_up(ports["nats"]), 30, "NATS aceitar conexões")


# ----------------------------------------------------------------------------------------------------------------
# Binários, migrações, lista de senhas e primeiro administrador
# ----------------------------------------------------------------------------------------------------------------
def target_dir() -> Path:
    meta = run(["cargo", "metadata", "--offline", "--no-deps", "--format-version", "1"], cwd=ROOT, timeout=120)
    return Path(json.loads(meta.stdout)["target_directory"])


def ensure_binaries(rebuild: bool) -> None:
    """Compila (offline, perfil dev) e COPIA para `.local/dev/bin`: o cargo nunca esbarra num executável em uso."""
    bin_dir = DEV / "bin"
    wanted = ["tarantula-server.exe", "tarantula-lab-helper.exe", "tarantula.exe"]
    if not rebuild and all((bin_dir / n).exists() for n in wanted):
        return
    say("compilando SERVER e auxiliares (offline; a primeira vez leva alguns minutos)")
    bin_dir.mkdir(parents=True, exist_ok=True)
    run(["cargo", "build", "--offline", "-p", "tarantula-server", "-p", "tarantula-cli"], cwd=ROOT, timeout=3000)
    # Mesmo perfil do workspace (sem debuginfo), para o auxiliar reaproveitar os artefatos do SERVER em vez de recompilá-los.
    run(["cargo", "build", "--offline", "--manifest-path", str(HELPER_MANIFEST), "--config", "profile.dev.debug=false",
         "--config", "profile.dev.incremental=false"], cwd=ROOT, timeout=3000)
    debug = target_dir() / "debug"
    for name in wanted:
        shutil.copy2(debug / name, bin_dir / name)


def migrate(estado: dict, seg: dict) -> None:
    env = clean_env({"TARANTULA_MIGRATION_DATABASE_URL": db_url(estado, seg, OWNER)})
    result = run([str(DEV / "bin" / "tarantula-server.exe"), "migrate"], env=env, cwd=DEV, timeout=600)
    say(f"migrate: {result.stdout.strip() or 'ok'}")


def ensure_blocklist(estado: dict) -> None:
    """Lista de senhas assinada com chave Ed25519 DESCARTÁVEL (a privada é destruída): NÃO é a lista real do release."""
    folder = DEV / "blocklist"
    if (folder / "blocklist.txt.sig").exists() and estado.get("blocklist_public_key"):
        return
    result = run([str(DEV / "bin" / "tarantula-lab-helper.exe"), "blocklist", str(folder)], cwd=DEV)
    public = result.stdout.strip()
    if len(public) != 64 or any(c not in "0123456789abcdef" for c in public):
        raise DevError("o auxiliar não devolveu uma chave pública válida para a lista de senhas")
    estado["blocklist_public_key"] = public
    save_estado(estado)


def server_env(estado: dict, seg: dict) -> dict:
    keys = seg["keys"]
    env = {
        "TARANTULA_DATABASE_URL": db_url(estado, seg, APP),
        "TARANTULA_RECOVERY_DATABASE_URL": db_url(estado, seg, CONSOLE),
        "TARANTULA_TOTP_KEY": keys["totp"],
        "TARANTULA_CREDENTIAL_KEY": keys["credential"],
        "TARANTULA_PACKAGE_SIGNING_KEY": keys["package_signing"],
        "TARANTULA_RECORDING_KEY": keys["recording"],
        "TARANTULA_PASSWORD_BLOCKLIST_PATH": str(DEV / "blocklist" / "blocklist.txt"),
        "TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY": estado["blocklist_public_key"],
        "TARANTULA_SERVER_BIND": f"{LOOPBACK}:{estado['ports']['server']}",
        "TARANTULA_NATS_URL": f"nats://{LOOPBACK}:{estado['ports']['nats']}",
        "TARANTULA_PUBLIC_URL": f"http://{LOOPBACK}:{estado['ports']['web']}",
    }
    if estado.get("channel"):  # `full` liga o canal de AGENTs (mTLS gerenciado)
        import dev_full
        env.update(dev_full.channel_env(sys.modules[__name__], estado, seg))
    return clean_env(env)


def ensure_admin(estado: dict, seg: dict) -> None:
    if estado.get("bootstrapped"):
        return
    admin = seg["admin"]
    env = server_env(estado, seg)
    env.update({"LAB_DATABASE_URL": db_url(estado, seg, APP), "LAB_ADMIN_USERNAME": admin["username"],
                "LAB_ADMIN_DISPLAY_NAME": admin["display_name"], "LAB_ADMIN_PASSWORD": admin["password"],
                "LAB_ADMIN_TOTP_BASE32": admin["totp_base32"], "LAB_RECOVERY_MATERIAL_FILE": str(DEV / "recovery-material.txt")})
    result = run([str(DEV / "bin" / "tarantula-lab-helper.exe"), "bootstrap-admin"], env=env, cwd=DEV)
    say(f"administrador: {result.stdout.strip()}")
    estado["bootstrapped"] = True
    estado["last_totp_step"] = int(time.time() // 30)  # o auxiliar consome o passo atual; o SERVER recusa reusar um passo
    save_estado(estado)


# ----------------------------------------------------------------------------------------------------------------
# SERVER e WEB
# ----------------------------------------------------------------------------------------------------------------
def ready_code(estado: dict) -> int:
    return http_get(f"http://{LOOPBACK}:{estado['ports']['server']}/healthz/ready")[0]


def start_server(estado: dict, seg: dict) -> None:
    if pid_alive("server"):
        return
    port = estado["ports"]["server"]
    if not port_free(port):
        raise DevError(f"a porta {port} já está em uso em {LOOPBACK}; libere-a (ou `down --purge` e `up` para escolher outra)")
    say(f"iniciando o SERVER em {LOOPBACK}:{port}")
    spawn("server", [str(DEV / "bin" / "tarantula-server.exe"), "serve"], server_env(estado, seg), DEV)
    wait_for(lambda: pid_alive("server") is not None and ready_code(estado) == 200, 90, "SERVER pronto (/healthz/ready); veja `dev_up.py logs server`")


def web_env(estado: dict, seg: dict) -> dict:
    ports = estado["ports"]
    # Variáveis de ambiente prevalecem sobre Tarantula-WEB/.env: o .env do produto não é lido nem alterado.
    return clean_env({
        "APP_NAME": "Tarantula", "APP_ENV": "local", "APP_DEBUG": "false", "APP_KEY": seg["app_key"],
        "APP_URL": f"http://{LOOPBACK}:{ports['web']}", "TARANTULA_SERVER_URL": f"http://{LOOPBACK}:{ports['server']}",
        "DB_CONNECTION": "sqlite", "DB_DATABASE": str(DEV / "web.sqlite"), "SESSION_DRIVER": "database", "CACHE_STORE": "database",
        "QUEUE_CONNECTION": "sync", "LOG_CHANNEL": "stderr", "LOG_LEVEL": "warning",
        "SESSION_LIFETIME": "15", "SESSION_ABSOLUTE_LIFETIME": "480",  # DEC-102, como em produção
    })


def ensure_php_port(estado: dict) -> int:
    """Porta interna do `php -S`: ambientes criados antes do proxy ganham a próxima livre perto do padrão, gravada uma vez."""
    ports = estado["ports"]
    if "php" not in ports:
        port, taken = DEFAULT_PORTS["php"], set(ports.values())
        while not port_free(port) or port in taken:
            port += 1
        ports["php"] = port
        save_estado(estado)
    return ports["php"]


def start_proxy(estado: dict) -> None:
    """Proxy da WEB na porta pública: HTTP vai ao PHP e o WebSocket do terminal (`/api/v1/terminal/ws`) vai ao SERVER (o `php -S` não faz proxy)."""
    if pid_alive("proxy"):
        return
    ports = estado["ports"]
    if not port_free(ports["web"]):
        raise DevError(f"a porta {ports['web']} já está em uso em {LOOPBACK}")
    say(f"iniciando o proxy da WEB em {LOOPBACK}:{ports['web']} (PHP {ports['php']}, WebSocket do terminal -> SERVER {ports['server']})")
    spawn("proxy", [sys.executable, "-X", "utf8", "-B", str(Path(__file__).resolve().parent / "dev_full.py"), "proxy",
                    str(ports["web"]), str(ports["php"]), str(ports["server"])], clean_env({}), DEV)
    wait_for(lambda: pid_alive("proxy") is not None and tcp_up(ports["web"]), 30, "proxy da WEB escutar; veja `dev_up.py logs proxy`")


def start_web(estado: dict, seg: dict) -> None:
    php = shutil.which("php") or r"C:\laragon\bin\php\php-8.4-Win32-vs17-x64\php.exe"
    manifest = WEB_DIR / "public" / "build" / "manifest.json"
    if not manifest.exists():
        raise DevError("Tarantula-WEB/public/build ausente: rode `npm.cmd run build` em Tarantula-WEB")
    sources = [p for sub in ("resources",) for p in (WEB_DIR / sub).rglob("*") if p.is_file()]
    if any(p.stat().st_mtime > manifest.stat().st_mtime for p in sources):
        say("AVISO: há fontes da WEB mais novas que public/build; rode `npm.cmd run build` em Tarantula-WEB para ver as mudanças")
    env = web_env(estado, seg)
    (DEV / "web.sqlite").touch()
    run([php, "artisan", "migrate", "--force", "--no-interaction"], env=env, cwd=WEB_DIR, timeout=300)
    ports, php_port = estado["ports"], ensure_php_port(estado)
    if estado.get("web_layout") != "proxy" and pid_alive("web"):  # layout antigo: o PHP escutava direto na porta pública
        say("migrando a WEB para o layout com proxy: reiniciando o PHP na porta interna")
        stop_proc("web")
        wait_for(lambda: port_free(ports["web"]), 15, f"a porta {ports['web']} ser liberada")
    if not pid_alive("web"):
        if not port_free(php_port):
            raise DevError(f"a porta {php_port} já está em uso em {LOOPBACK}")
        say(f"iniciando a WEB (PHP) em {LOOPBACK}:{php_port}")
        public = WEB_DIR / "public"
        router = WEB_DIR / "vendor" / "laravel" / "framework" / "src" / "Illuminate" / "Foundation" / "resources" / "server.php"
        spawn("web", [php, "-S", f"{LOOPBACK}:{php_port}", "-t", str(public), str(router)], env, public)
        wait_for(lambda: http_get(f"http://{LOOPBACK}:{php_port}/login")[0] == 200, 60, "WEB responder em /login; veja `dev_up.py logs web`")
    estado["web_layout"] = "proxy"
    save_estado(estado)
    start_proxy(estado)
    wait_for(lambda: http_get(f"http://{LOOPBACK}:{ports['web']}/login")[0] == 200, 30, "o proxy da WEB responder em /login; veja `dev_up.py logs proxy`")


# ----------------------------------------------------------------------------------------------------------------
# Subcomandos
# ----------------------------------------------------------------------------------------------------------------
def need_podman() -> None:
    if podman("info", check=False, timeout=90).returncode != 0:
        raise DevError("Podman indisponível; inicie a máquina (`podman machine start`) e repita")


def bring_up(rebuild: bool, channel: bool = False) -> tuple[dict, dict]:
    need_podman()
    DEV.mkdir(parents=True, exist_ok=True)
    seg, estado = load_segredos(), load_estado()
    if seg is None:
        if volume_exists(PG_VOL) or container_state(PG_C) is not None:
            raise DevError("há dados de um ambiente anterior sem os segredos correspondentes; rode `dev_up.py down --purge` e depois `up`")
        seg = new_segredos()
        estado = {"ports": pick_ports(), "created": int(time.time())}
        save_estado(estado)
    if rebuild:
        stop_proc("web")
        stop_proc("server")
        stop_proc("agent")  # o `full`/`up` o religam com o binário novo (o Windows não deixa sobrescrever um .exe em uso)
    ensure_infra(estado, seg)
    ensure_binaries(rebuild)
    if not pid_alive("server"):
        migrate(estado, seg)
    ensure_blocklist(estado)
    ensure_admin(estado, seg)
    if channel:  # `full`: canal de AGENTs (PKI, certificado, NTS, AGENT); um SERVER já no ar sem o canal é reiniciado com ele
        import dev_full
        had = estado.get("channel")
        dev_full.prepare_channel(sys.modules[__name__], estado, seg, rebuild)
        if not had:
            stop_proc("server")
    start_server(estado, seg)
    start_web(estado, seg)
    write_credentials(estado, seg)
    return estado, seg


def cmd_up(args) -> int:
    estado, seg = bring_up(args.rebuild)
    if estado.get("channel"):  # depois de um `full`: religa o NTS de laboratório e o AGENT (as personas: `full` ou `lab`)
        import dev_full
        dev_full.resume(sys.modules[__name__], estado, seg, args.rebuild)
    ports = estado["ports"]
    say("")
    say("Ambiente de desenvolvimento pronto (dados de TESTE, somente loopback):")
    say(f"  WEB     http://{LOOPBACK}:{ports['web']}  (proxy; PHP interno em {ports.get('php')}; terminal WebSocket -> SERVER)")
    say(f"  SERVER  http://{LOOPBACK}:{ports['server']}  (saúde: /healthz/ready)")
    say(f"  PostgreSQL {LOOPBACK}:{ports['pg']}  NATS {LOOPBACK}:{ports['nats']}")
    say("  Credenciais: .local/dev/credenciais.txt (login, senha, TOTP)  |  código TOTP agora: python -X utf8 tools/dev_up.py totp")
    return 0


def cmd_status(_args) -> int:
    estado = load_estado()
    if not estado.get("ports"):
        say("ambiente não criado (rode `up`)")
        return 1
    load_segredos()
    ports, ok = estado["ports"], True
    rows = []
    for name, c in (("PostgreSQL", PG_C), ("NATS", NATS_C)):
        try:
            state = container_state(c) if podman("info", check=False, timeout=60).returncode == 0 else "podman indisponível"
        except DevError as error:
            state = str(error)
        rows.append((name, f"{LOOPBACK}:{ports['pg' if c == PG_C else 'nats']}", state or "ausente", state == "running"))
    pid = pid_alive("server")
    code = ready_code(estado) if pid else 0
    rows.append(("SERVER", f"{LOOPBACK}:{ports['server']}", f"pid {pid}, /healthz/ready {code}" if pid else "parado", code == 200))
    pid, proxy = pid_alive("web"), pid_alive("proxy")
    code = http_get(f"http://{LOOPBACK}:{ports['web']}/login")[0] if pid and proxy else 0
    rows.append(("WEB", f"{LOOPBACK}:{ports['web']}", f"proxy pid {proxy} -> PHP :{ports.get('php')} pid {pid}, /login {code}" if pid and proxy
                 else f"parada (proxy {'ok' if proxy else 'parado'}, PHP {'ok' if pid else 'parado'})", code == 200))
    if estado.get("channel"):  # `full`
        for label, name, port in (("AGENT", "agent", ports.get("agent")), ("NTS lab", "nts", ports.get("nts_ke"))):
            pid = pid_alive(name)
            rows.append((label, f"{LOOPBACK}:{port}", f"pid {pid}" if pid else "parado", pid is not None))
        if estado.get("agent2", {}).get("enrolled"):  # AGENT 2: contêiner Linux na rede dos simuladores + encaminhador do canal
            import dev_full
            state, pid = container_state(dev_full.A2_NAME), pid_alive("fwd")
            rows.append(("AGENT 2", dev_full.A2_NAME, f"contêiner {state or 'ausente'}; encaminhador {'pid ' + str(pid) if pid else 'parado'}", state == "running" and pid is not None))
    if estado.get("lab"):
        sims = podman("ps", "--filter", "name=^tarantula-sim-", "--format", "{{.Names}}", check=False).stdout.split()
        rows.append(("Personas lab", "127.0.0.1:16xxx", f"{len(sims)} contêiner(es) tarantula-sim-*", len(sims) > 0))
    for name, where, state, good in rows:
        say(f"  {'OK ' if good else 'FALTA'}  {name:<12} {where:<18} {state}")
        ok = ok and good
    return 0 if ok else 1


def fresh_totp(estado: dict, seg: dict, consume: bool) -> tuple[str, int]:
    """Código TOTP atual do administrador. O SERVER recusa reusar um passo: se um login deste script já gastou o passo atual,
    espera o próximo. `consume` grava o passo como gasto (login feito por este script)."""
    now = time.time()
    if int(now // 30) <= estado.get("last_totp_step", -1):
        time.sleep(30 - now % 30 + 0.5)
        now = time.time()
    step = int(now // 30)
    if consume:
        estado["last_totp_step"] = step
        save_estado(estado)
    return totp_code(seg["admin"]["totp_base32"], step), 30 - int(now % 30)


def cmd_totp(args) -> int:
    seg, estado = load_segredos(), load_estado()
    if seg is None:
        raise DevError("ambiente não criado (rode `up`)")
    if args.user:  # usuário de teste do `full`: a conta não passa pelo controle de passo deste script
        found = next((u for u in seg.get("lab_users", {}).values() if u["username"] == args.user), None)
        if found is None:
            raise DevError(f"{args.user} não é um usuário de teste do `full`")
        say(f"{totp_code(found['totp_base32'], int(time.time() // 30))}  (vale até a virada da janela de 30 s)")
        return 0
    code, left = fresh_totp(estado, seg, consume=False)
    say(f"{code}  (vale mais {left} s; cada código serve para um login)")
    return 0


def cmd_mfa(args) -> int:
    """Liga/desliga o segundo fator da conta de teste direto no banco DESCARTÁVEL (só dev; em produção use o Perfil ou `user set-mfa`)."""
    seg = load_segredos()
    if seg is None:
        raise DevError("ambiente não criado (rode `up`)")
    login = seg["admin"]["username"].replace("'", "''")
    sql = f"UPDATE tarantula.users SET mfa_enabled = {'true' if args.state == 'on' else 'false'} WHERE username = '{login}';"
    podman("exec", "-i", PG_C, "psql", "-U", PG_SUPER, "-d", DB_NAME, "-v", "ON_ERROR_STOP=1", "-q", input=sql)
    say(f"segundo fator {'LIGADO' if args.state == 'on' else 'DESLIGADO'} para o login de teste; entre só com a senha" if args.state == "off" else "segundo fator LIGADO; use `totp` para o código")
    return 0


def web_login(estado: dict, seg: dict) -> dict[str, str]:
    """Replica o POST /login do formulário (CSRF pelo cookie XSRF-TOKEN) com o código TOTP atual. Devolve o jar de cookies."""
    port, jar = estado["ports"]["web"], {}

    def request(method, path, body=None, headers=None):
        connection = http.client.HTTPConnection(LOOPBACK, port, timeout=60)
        merged = {"Accept": "text/html", "Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}
        merged.update(headers or {})
        connection.request(method, path, body=body, headers=merged)
        response = connection.getresponse()
        data = response.read().decode("utf-8", "replace")
        for header in response.headers.get_all("Set-Cookie") or []:
            for name, morsel in SimpleCookie(header).items():
                jar[name] = morsel.value
        return response, data

    request("GET", "/login")
    admin = seg["admin"]
    form = urllib.parse.urlencode({"username": admin["username"], "password": admin["password"],
                                   "totp": fresh_totp(estado, seg, consume=True)[0]})
    response, _ = request("POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded",
                                                   "X-XSRF-TOKEN": urllib.parse.unquote(jar.get("XSRF-TOKEN", ""))})
    if response.status != 302 or response.headers.get("Location", "").endswith("/login"):
        raise DevError(f"login do administrador recusado (HTTP {response.status}); veja `dev_up.py logs server`")
    web_login.request = request  # reutilizado por cmd_smoke
    return jar


def cmd_smoke(_args) -> int:
    seg, estado = load_segredos(), load_estado()
    if seg is None:
        raise DevError("ambiente não criado (rode `up`)")
    web_login(estado, seg)
    say("login do administrador pela WEB: OK (302, sessão aberta)")
    bad, pages = 0, list(SMOKE_PAGES)
    org = estado.get("lab", {}).get("org")
    if org and estado.get("channel"):  # `full`: as telas da organização de laboratório, com o que cada uma carrega
        pages += [f"/organizations/{org}/{p}" for p in ("assets", "status-schedules", "schedules", "compliance", "alerts", "agent-logs", "topology",
                                                        "tools", "credentials", "sites", "members", "activity")] + [f"/organizations/{org}/service-accounts", "/settings/maintenance"]
    for path in pages:
        response, body = web_login.request("GET", path)
        page = re.search(r'<script data-page="app" type="application/json">(.*?)</script>', body, re.S)
        props = json.loads(page.group(1)) if page else {}
        component = props.get("component") if page else None
        good = response.status == 200 and component is not None and "Error" not in component
        bad += not good
        lists = {k: len(v) if isinstance(v, list) else len(v["data"]) for k, v in (props.get("props") or {}).items()
                 if isinstance(v, list) or (isinstance(v, dict) and isinstance(v.get("data"), list))}
        say(f"  {'OK ' if good else 'FALHA'}  GET {path} -> {response.status} ({component or 'sem página Inertia'}) {lists or ''}")
    return 0 if bad == 0 else 1


def cmd_logs(args) -> int:
    if args.what in ("pg", "nats", "agent2"):
        import dev_full
        out = podman("logs", "--tail", str(args.n), {"pg": PG_C, "nats": NATS_C, "agent2": dev_full.A2_NAME}[args.what], check=False)
        say(out.stdout + out.stderr)
        return 0
    load_segredos()
    log = DEV / "logs" / f"{args.what}.log"
    if not log.exists():
        say(f"sem log de {args.what}")
        return 1
    say("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-args.n:]))
    return 0


def cmd_down(args) -> int:
    estado = load_estado()
    if estado.get("lab", {}).get("sim_started_by_us") and LAB_SIM.exists() and PODMAN:
        say("personas do laboratório: " + (run([sys.executable, "-X", "utf8", "-B", str(LAB_SIM), "down"], check=False, timeout=300).stdout.strip().splitlines() or ["parado"])[-1])
    for name in ("fwd", "agent", "nts", "proxy", "web", "server"):
        say(f"{name}: {'parado' if stop_proc(name) else 'já estava parado'}")
    if PODMAN and podman("info", check=False, timeout=60).returncode == 0:
        import dev_full
        for c in (dev_full.A2_NAME, PG_C, NATS_C):
            if container_state(c) is not None:
                podman("rm", "-f", "-t", "5", c) if args.purge else podman("stop", "-t", "10", c, check=False)
                say(f"{c}: {'removido' if args.purge else 'parado (dados mantidos)'}")
        if args.purge:
            for volume in (PG_VOL, NATS_VOL, dev_full.A2_VOL, dev_full.A2_TARGET_VOL):
                podman("volume", "rm", "-f", volume, check=False)
    elif args.purge:
        raise DevError("Podman indisponível: não apaguei nada (dados e segredos continuam consistentes entre si)")
    if args.purge:
        # Só o que este script cria: qualquer outro item que já estivesse em .local/dev é mantido.
        for name in OWNED:
            path = DEV / name
            shutil.rmtree(path, ignore_errors=True) if path.is_dir() else path.unlink(missing_ok=True)
        left = len(list(DEV.iterdir())) if DEV.is_dir() else 0
        say("dados apagados (arquivos e pastas deste ambiente em .local/dev e volumes tarantula_dev_*)"
            + (f"; {left} item(ns) em .local/dev que não são deste script foram mantidos" if left else ""))
        if DEV.is_dir() and not left:
            DEV.rmdir()
    return 0


# Personas do laboratório de simuladores (docs/desenvolvimento/lab-sim): (hostname, fornecedor, persona, porta SSH no host).
LAB_ORG = "Laboratório de simuladores (teste)"
LAB_ASSETS = [("sim-cisco-ios", "Cisco", "ssh-cisco-ios", 16230), ("sim-fortios", "Fortinet", "ssh-fortios", 16232),
              ("sim-mikrotik", "MikroTik", "ssh-mikrotik", 16234), ("sim-aruba-aoscx", "Aruba", "ssh-aruba-aoscx", 16235),
              ("sim-huawei-vrp", "Huawei", "ssh-huawei-vrp", 16237), ("sim-lab-write", "Laboratório", "ssh-lab-write", 16240)]


def server_api(estado: dict, method: str, path: str, body=None, token: str | None = None) -> tuple[int, dict | None]:
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if method != "GET":
        headers["Idempotency-Key"] = secrets.token_hex(16)
    connection = http.client.HTTPConnection(LOOPBACK, estado["ports"]["server"], timeout=60)
    connection.request(method, path, body=None if body is None else json.dumps(body), headers=headers)
    response = connection.getresponse()
    raw = response.read()
    try:
        return response.status, (json.loads(raw) if raw else None)
    except ValueError:
        return response.status, None


def api_token(estado: dict, seg: dict) -> str:
    admin = seg["admin"]
    status, payload = server_api(estado, "POST", "/api/v1/auth/login", {
        "username": admin["username"], "password": admin["password"], "totp": fresh_totp(estado, seg, consume=True)[0]})
    if status != 200 or not payload or "token" not in payload:
        raise DevError(f"login do administrador pela API recusado (HTTP {status})")
    return payload["token"]


def cmd_lab(_args) -> int:
    """Personas de simulador (SSH) + uma organização de teste com um ativo por persona. NÃO há AGENT: os ativos ficam sem coleta."""
    estado, seg = bring_up(False)
    before = podman("ps", "-a", "--filter", "name=^tarantula-sim-", "--format", "{{.Names}}", check=False).stdout.split()
    say("subindo as personas do laboratório de simuladores (lab_sim.py up; só 127.0.0.1)")
    result = run([sys.executable, "-X", "utf8", "-B", str(LAB_SIM), "up"], timeout=1800)
    say((result.stdout.strip().splitlines() or ["ok"])[-1])
    token = api_token(estado, seg)
    status, orgs = server_api(estado, "GET", "/api/v1/organizations?limit=100", token=token)
    org = next((o for o in (orgs or {}).get("data", []) if o["name"] == LAB_ORG), None)
    if org is None:
        status, org = server_api(estado, "POST", "/api/v1/organizations", {"name": LAB_ORG}, token)
        if status != 201:
            raise DevError(f"não consegui criar a organização de laboratório (HTTP {status})")
    status, assets = server_api(estado, "GET", f"/api/v1/organizations/{org['id']}/assets?limit=100", token=token)
    have = {a["hostname"] for a in (assets or {}).get("data", [])}
    for hostname, vendor, persona, port in LAB_ASSETS:
        if hostname in have:
            continue
        status, _ = server_api(estado, "POST", f"/api/v1/organizations/{org['id']}/assets", {
            "hostname": hostname, "display_name": f"{hostname} (persona de simulador, SSH em {LOOPBACK}:{port})",
            "management_ip": LOOPBACK, "vendor": vendor, "platform": persona, "status": "active", "tags": ["simulador"]}, token)
        if status != 201:
            raise DevError(f"não consegui cadastrar {hostname} (HTTP {status})")
    estado["lab"] = {"org": org["id"], "sim_started_by_us": estado.get("lab", {}).get("sim_started_by_us", not before)}
    save_estado(estado)
    say(f"organização '{LAB_ORG}' com {len(LAB_ASSETS)} ativos de simulador; veja em http://{LOOPBACK}:{estado['ports']['web']}/organizations")
    say("SEM AGENT: nenhuma coleta nem sonda roda; os ativos ficam 'desconhecidos' (veja docs/desenvolvimento/DEV-LOCAL.md)")
    return 0


def cmd_shots(args) -> int:
    import dev_shots
    return dev_shots.run(sys.modules[__name__], args)


def cmd_agent2(args) -> int:
    import dev_full
    return dev_full.agent2_command(sys.modules[__name__], args)


def cmd_maturity(args) -> int:
    import dev_full
    return dev_full.maturity_command(sys.modules[__name__], args)


def cmd_full(args) -> int:
    import dev_full
    return dev_full.run(sys.modules[__name__], args)


def cmd_selftest(_args) -> int:
    # Vetor RFC 6238 (SHA-1, segredo ASCII "12345678901234567890", T=59 s -> passo 1): 94287082 -> 6 dígitos 287082.
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp_code(secret, 1) == "287082", "TOTP fora do vetor RFC 6238"
    ports = pick_ports()
    assert len(set(ports.values())) == len(ports)
    _secret_values[:] = ["abcdefgh1234"]
    assert scrub("x abcdefgh1234 y") == "x *** y"
    import dev_full
    dev_full.proxy_selftest()
    say("selftest OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ambiente de desenvolvimento local do Tarântula (loopback, dados de teste).")
    sub = parser.add_subparsers(dest="command", required=True)
    up = sub.add_parser("up")
    up.add_argument("--rebuild", action="store_true", help="para SERVER/WEB (e o AGENT do `full`), recompila, migra e sobe de novo")
    sub.add_parser("status")
    logs = sub.add_parser("logs")
    logs.add_argument("what", nargs="?", default="server", choices=["server", "web", "pg", "nats", "agent", "nts", "proxy", "fwd", "agent2"])
    logs.add_argument("-n", type=int, default=50)
    totp = sub.add_parser("totp")
    totp.add_argument("--user", default="", help="login de um usuário de teste do `full` (padrão: o administrador)")
    mfa = sub.add_parser("mfa")
    mfa.add_argument("state", choices=["on", "off"])
    sub.add_parser("smoke")
    shots = sub.add_parser("shots", help="login real no navegador (Playwright) e PNG de todas as telas + relatório (ver DEV-LOCAL.md)")
    shots.add_argument("--out", default=str(ROOT / ".shots"), help="pasta de saída (padrão: .shots/ na raiz do repositório; ignorada pelo Git)")
    shots.add_argument("--terminal-only", action="store_true", help="só o ensaio do terminal remoto")
    sub.add_parser("lab")
    agent2 = sub.add_parser("agent2", help="AGENT Linux em contêiner na rede das personas: ativos, descoberta, portas e terminal (ver DEV-LOCAL.md)")
    agent2.add_argument("--rebuild", action="store_true", help="recompila o AGENT Linux mesmo que o código não tenha mudado")
    full = sub.add_parser("full", help="tudo funcionando e populado: canal de AGENTs, AGENT, personas e dados reais (ver DEV-LOCAL.md)")
    full.add_argument("--only", default="", help="só estas etapas, separadas por vírgula (para depurar)")
    sub.add_parser("maturity", help="`models apply-maturity` no ambiente de dev, com o relatório por entrada (idempotente)")
    down = sub.add_parser("down")
    down.add_argument("--purge", action="store_true", help="apaga também banco, segredos e logs")
    sub.add_parser("selftest")
    args = parser.parse_args(argv)
    handlers = {"up": cmd_up, "status": cmd_status, "logs": cmd_logs, "totp": cmd_totp, "mfa": cmd_mfa, "smoke": cmd_smoke, "shots": cmd_shots, "lab": cmd_lab,
                "full": cmd_full, "maturity": cmd_maturity, "agent2": cmd_agent2, "down": cmd_down, "selftest": cmd_selftest}
    try:
        return handlers[args.command](args)
    except DevError as error:
        say(f"ERRO: {error}")
        return 2
    except subprocess.TimeoutExpired as error:
        say(f"ERRO: tempo esgotado em {Path(str(error.cmd[0])).name}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
