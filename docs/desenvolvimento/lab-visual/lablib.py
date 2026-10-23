"""Biblioteca do laboratório visual (DEC-099). Somente biblioteca padrão; dados 100% sintéticos.

Estado e segredos ficam em .local/lab/lab.json (ignorado pelo Git). Nada aqui imprime segredos.
Uso direto: `python -X utf8 lablib.py init [--pg-port N --server-port N --web-port N]`.
"""
import base64
import hashlib
import hmac
import json
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
LAB = REPO / ".local" / "lab"
STATE_FILE = LAB / "lab.json"
PREFIX = "tarantula-ond01-visual-"
CONTAINER = PREFIX + "postgres"
VOLUME = PREFIX + "pgdata"
DB_NAME = "tarantula_lab"
OWNER = "lab_owner"  # superusuário do contêiner: só para criar papéis/banco (up.ps1)
SCHEMA_OWNER = "tarantula_owner"  # dono do schema tarantula: NOSUPERUSER NOBYPASSRLS NOCREATEROLE, como em produção
APP_ROLE = "lab_app"
RECOVERY_ROLE = "tarantula_recovery"  # NOLOGIN: papel das rotinas de recuperação (DEC-097)
RECOVERY_LOGIN = "lab_recovery"  # login do console de recuperação: membro SÓ de tarantula_recovery

# Usuários sintéticos. `slug` é o nome usado em totp.py/auth-state.py.
USERS = [
    ("admin", "lab.admin", "Administrador Global (sintético)", True, "admin@example.test"),
    ("orgadmin", "lab.orgadmin", "Helena Duarte (sintético)", False, "helena@example.test"),
    ("operador", "lab.operador", "Rafael Nogueira (sintético)", False, None),
    ("leitor", "lab.leitor", "Camila Torres (sintético)", False, "camila@example.test"),
    ("orgadmin-b", "lab.orgadmin-b", "Bruno Prado (sintético)", False, None),
    ("suspenso", "lab.suspenso", "Conta Suspensa (sintético)", False, None),
    ("exmembro", "lab.exmembro", "Ex-membro (sintético)", False, None),
]


def b32_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def init_state(pg_port=15433, server_port=18080, web_port=18100) -> dict:
    """Cria lab.json uma única vez; execuções seguintes reutilizam os mesmos segredos."""
    if STATE_FILE.exists():
        state = load_state()
        changed = False
        if "schema_owner_password" not in state["pg"]:  # lab.json anterior à separação do dono do schema
            state["pg"]["schema_owner_password"] = secrets.token_hex(20)
            changed = True
        if "recovery_password" not in state["pg"]:  # lab.json anterior ao material de recuperação
            state["pg"]["recovery_password"] = secrets.token_hex(20)
            changed = True
        if changed:
            save_state(state)
        return state
    LAB.mkdir(parents=True, exist_ok=True)
    state = {
        "ports": {"postgres": pg_port, "server": server_port, "web": web_port},
        "pg": {
            "owner_password": secrets.token_hex(20),
            "schema_owner_password": secrets.token_hex(20),
            "app_password": secrets.token_hex(20),
            "recovery_password": secrets.token_hex(20),
        },
        "totp_key": secrets.token_hex(32),
        "app_key": "base64:" + base64.b64encode(secrets.token_bytes(32)).decode(),
        "blocklist_public_key": None,
        "users": {
            slug: {
                "username": username,
                "display_name": display,
                "email": email,
                "global_admin": admin,
                "password": secrets.token_urlsafe(24),
                "totp_base32": b32_secret(),
            }
            for slug, username, display, admin, email in USERS
        },
    }
    save_state(state)
    return state


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def load_state() -> dict:
    if not STATE_FILE.exists():
        sys.exit("Estado do laboratório ausente: execute up.ps1 primeiro.")
    return json.loads(STATE_FILE.read_text(encoding="utf-8-sig"))


def totp(secret_b32: str, at: float | None = None) -> str:
    """RFC 6238: HMAC-SHA1, 30 s, 6 dígitos (parâmetros do SERVER)."""
    key = base64.b32decode(secret_b32)
    counter = int((time.time() if at is None else at) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def wait_next_step() -> None:
    """Aguarda a próxima janela TOTP (o SERVER recusa reutilizar o passo já consumido)."""
    time.sleep(30 - (time.time() % 30) + 0.5)


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http(method, url, body=None, headers=None, token=None, timeout=30):
    """Chamada HTTP JSON só em loopback. Retorna (status, json|None, headers)."""
    if not url.startswith("http://127.0.0.1:"):
        raise ValueError("o laboratório só fala com 127.0.0.1")
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    try:
        with _opener.open(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None), response.headers
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return error.code, payload, error.headers


def psql(sql: str, role: str = SCHEMA_OWNER) -> str:
    """Executa SQL via socket dentro do contêiner (sem senha), por padrão como o dono do schema
    `tarantula` (sujeito a RLS forçada: quem precisa enxergar tudo define o contexto global na
    própria sessão, como o seed faz). `role=OWNER` só para administração do cluster."""
    result = subprocess.run(
        ["podman", "exec", "-i", CONTAINER, "psql", "-U", role, "-d", DB_NAME,
         "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A"],
        input=sql, capture_output=True, text=True, encoding="utf-8",
    )
    if result.returncode != 0:
        sys.exit(f"psql falhou: {result.stderr.strip()}")
    return result.stdout


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["set-blocklist-key"] and len(args) == 2:
        current = load_state()
        current["blocklist_public_key"] = args[1]
        save_state(current)
        sys.exit(0)
    if args[:1] != ["init"]:
        sys.exit("uso: lablib.py init [--pg-port N] [--server-port N] [--web-port N]")
    options = dict(zip(args[1::2], args[2::2]))
    state = init_state(
        int(options.get("--pg-port", 15433)),
        int(options.get("--server-port", 18080)),
        int(options.get("--web-port", 18100)),
    )
    print(json.dumps(state["ports"]))
