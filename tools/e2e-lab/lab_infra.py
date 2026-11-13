"""Infraestrutura do laboratorio E2E: imagem, PKI de teste, banco, NATS, SERVER, NTS, cliente de teste e AGENT.
Tudo em contêineres Podman com o prefixo `tarantula_e2elab_`, em rede interna (sem saida). Ver `e2e_lab.py`."""
from __future__ import annotations

import base64
import io
import json
import secrets
import tarfile
import uuid

from lab_core import (AGENT, AQUI, CLIENT, IMG, IMG_NATS, IMG_PG, IMG_RUST, IMG_SIM, LOCAL, NATS, NET, NTP_PORT, NTS, NTS_NAME, ORIGIN_URL,
                      PG, POD, INFRA, SERVER_NAME, SIM_NET, SRV, VOLS, esperar, existe, ip_do_pod, msg, pm, put_volume, salvar,
                      so_nosso, tar_modos)


# ------------------------------------------------------------------------------------------------------------------
# Imagem e PKI de teste
# ------------------------------------------------------------------------------------------------------------------
def construir_imagem() -> None:
    bin_dir = LOCAL / "bin"
    nomes = ["tarantula-server", "tarantula", "tarantula-agent", "tarantula-lab-helper", "tarantula-lab-nts"]
    faltam = [n for n in nomes if not (bin_dir / n).exists()]
    if faltam:
        raise RuntimeError(f"faltam binarios Linux {faltam}: rode `e2e_lab.py build`")
    ctx = LOCAL / "ctx"
    ctx.mkdir(parents=True, exist_ok=True)
    for n in nomes:
        (ctx / n).write_bytes((bin_dir / n).read_bytes())
    (ctx / "Containerfile").write_bytes((AQUI / "Containerfile").read_bytes().replace(b"\r\n", b"\n"))
    pm("build", "--pull=never", "--network", "none", "-t", IMG, "-f", str(ctx / "Containerfile"), str(ctx), timeout=900)


def gerar_certificados(ip: str) -> dict[str, bytes]:
    """CA de teste + certificados de servidor (canal de AGENTs e NTS-KE). A chave da CA nunca sai do contêiner efemero."""
    script = f"""set -eu; mkdir -p /out; cd /out
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 30 -subj "/O=Tarantula E2E Lab (sintetico)/CN=E2E Lab operator CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
leaf() {{
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
  printf 'basicConstraints=CA:FALSE\\nkeyUsage=digitalSignature\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:%s,IP:%s\\n' "$2" "{ip}" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -sha256 -days 30 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}}
leaf server {SERVER_NAME}
leaf nts {NTS_NAME}
tar -c ca.pem server.pem server.key nts.pem nts.key
"""
    r = pm("run", "--rm", "--pull=never", "--network", "none", IMG_RUST, "sh", "-c", script, texto=False)
    with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers()}


def sql_papeis(pw: dict) -> str:
    """Papeis e banco como em docs/operacao/instalacao.md (nenhum SUPERUSER/BYPASSRLS/CREATEROLE alem do `postgres` do contêiner)."""
    return f"""
CREATE ROLE tarantula_runtime NOLOGIN;
CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '{pw["owner"]}';
CREATE ROLE tarantula_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '{pw["app"]}' IN ROLE tarantula_runtime;
CREATE ROLE tarantula_console LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{pw["console"]}' IN ROLE tarantula_recovery;
ALTER ROLE tarantula_console SET log_statement = 'none';
ALTER ROLE tarantula_console SET log_parameter_max_length = 0;
ALTER ROLE tarantula_console SET log_parameter_max_length_on_error = 0;
ALTER DATABASE tarantula OWNER TO tarantula_owner;
GRANT CREATE, CONNECT ON DATABASE tarantula TO tarantula_owner;
"""


def iniciar_nts(adiantamento_s: int = 0) -> None:
    """(Re)cria o servidor NTS do laboratorio. `adiantamento_s` soma segundos a toda hora servida (so para o ensaio do terminal)."""
    if existe("container", NTS):
        pm("rm", "-f", "-t", "1", so_nosso(NTS))
    extra = [str(adiantamento_s)] if adiantamento_s else []
    pm("run", "-d", "--name", NTS, "--pod", POD, "--pull=never", "-v", f"{VOLS['srv']}:/srv:ro", IMG, "tarantula-lab-nts",
       "/srv/tls/nts.pem", "/srv/tls/nts.key", "0.0.0.0:4460", str(NTP_PORT), *extra)


def novo_estado() -> dict:
    def h() -> str:
        return secrets.token_hex(32)
    return {
        "pw": {k: secrets.token_hex(16) for k in ("pg", "owner", "app", "console")},
        "keys": {k: h() for k in ("totp", "artifact", "credential", "package_signing", "recording", "pki")},
        "nats_token": secrets.token_hex(16),
        "admin": {"username": "e2e.admin", "password": secrets.token_urlsafe(24),
                  "totp": base64.b32encode(secrets.token_bytes(20)).decode()},
        "root_pw": secrets.token_urlsafe(24),
        "agent_instance_id": secrets.token_hex(16),
        "agent_master_key": secrets.token_hex(32),
    }


def url_db(st: dict, papel: str) -> str:
    return f"postgres://tarantula_{papel}:{st['pw'][papel]}@127.0.0.1:5432/tarantula"


def env_servidor(st: dict) -> dict:
    k = st["keys"]
    return {
        "TARANTULA_DATABASE_URL": url_db(st, "app"), "TARANTULA_RECOVERY_DATABASE_URL": url_db(st, "console"),
        "TARANTULA_MIGRATION_DATABASE_URL": url_db(st, "owner"),
        "TARANTULA_TOTP_KEY": k["totp"], "TARANTULA_ARTIFACT_KEY": k["artifact"], "TARANTULA_CREDENTIAL_KEY": k["credential"],
        "TARANTULA_PACKAGE_SIGNING_KEY": k["package_signing"], "TARANTULA_RECORDING_KEY": k["recording"],
        "TARANTULA_PKI_KEY": k["pki"], "TARANTULA_PKI_DIR": "/srv/pki",
        "TARANTULA_ARTIFACT_DIR": "/srv/artifacts", "TARANTULA_GIT_EXPORT_DIR": "/srv/export",
        "TARANTULA_PASSWORD_BLOCKLIST_PATH": "/srv/blocklist/blocklist.txt",
        "TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY": st.get("blocklist_pub", ""),
        "TARANTULA_SERVER_BIND": "127.0.0.1:8080", "TARANTULA_AGENT_BIND": "0.0.0.0:7443", "TARANTULA_ENROLL_BIND": "0.0.0.0:7444",
        "TARANTULA_AGENT_TLS_CERT": "/srv/tls/server.pem", "TARANTULA_AGENT_TLS_KEY": "/srv/tls/server.key",
        "TARANTULA_NATS_URL": "nats://127.0.0.1:4222", "TARANTULA_NATS_TOKEN_FILE": "/srv/secrets/nats_token",
        "TARANTULA_PUBLIC_URL": ORIGIN_URL, "RUST_BACKTRACE": "0",
    }


def escrever_env(st: dict):
    f = LOCAL / "server.env"
    f.write_text("".join(f"{k}={v}\n" for k, v in env_servidor(st).items()), encoding="utf-8")
    return f


def um_tiro(*cmd, entrada=None, volumes=(), extra=(), check=True, timeout=600):
    """Contêiner de uso unico no pod, com o ambiente do SERVER (migrate, bootstrap, pki, models...)."""
    vols = [a for v, d in volumes for a in ("-v", f"{so_nosso(v)}:{d}")]
    return pm("run", "--rm", "-i", "--pull=never", "--pod", POD, "--env-file", str(LOCAL / "server.env"), *vols, *extra,
              IMG, *cmd, entrada=entrada, check=check, timeout=timeout)


# ------------------------------------------------------------------------------------------------------------------
# Cliente REST dentro do espaco de rede do SERVER
# ------------------------------------------------------------------------------------------------------------------
def api(metodo: str, caminho: str, corpo=None, token: str | None = None, headers: dict | None = None, chave: str | None = None,
        if_match: str | None = None, base: str = "/api/v1") -> dict:
    h = dict(headers or {})
    if token:
        h["Authorization"] = f"Bearer {token}"
    if if_match:
        h["If-Match"] = if_match
    if metodo in ("POST", "PUT", "PATCH", "DELETE") and "Idempotency-Key" not in h:
        h["Idempotency-Key"] = chave or str(uuid.uuid4())
    pedido = {"method": metodo, "path": base + caminho, "headers": h, "body": corpo}
    r = pm("exec", "-i", CLIENT, "python3", "/lab/client_api.py", entrada=json.dumps(pedido), timeout=180)
    return json.loads(r.stdout)


# ------------------------------------------------------------------------------------------------------------------
# Pilha
# ------------------------------------------------------------------------------------------------------------------
def subir_infra(st: dict) -> None:
    """Rede interna, pod, PostgreSQL, NATS, PKI, SERVER, NTS e cliente de teste. Idempotente nas partes baratas."""
    construir_imagem()
    if not existe("network", NET):
        pm("network", "create", "--internal", NET)
    for v in VOLS.values():
        if not existe("volume", v):
            pm("volume", "create", v)
    if not existe("pod", POD):
        pm("pod", "create", "--name", POD, "--network", NET, "--infra-name", INFRA)
    pm("pod", "start", POD, check=False)
    ip = esperar(ip_do_pod, 30, "IP do pod")
    st["pod_ip"] = ip
    msg(f"pod {POD} em {ip} (rede interna {NET})")

    # PKI de teste e arquivos de segredo (modos exatos: 0600 nas chaves)
    if not st.get("certs"):
        certs = gerar_certificados(ip)
        put_volume(VOLS["srv"], {
            "tls": (None, 0o755), "secrets": (None, 0o700), "artifacts": (None, 0o700), "export": (None, 0o700),
            "pki": (None, 0o700), "blocklist": (None, 0o755),
            "tls/ca.pem": (certs["ca.pem"], 0o644), "tls/server.pem": (certs["server.pem"], 0o644),
            "tls/server.key": (certs["server.key"], 0o600), "tls/nts.pem": (certs["nts.pem"], 0o644),
            "tls/nts.key": (certs["nts.key"], 0o600), "secrets/nats_token": (st["nats_token"].encode(), 0o600)})
        (LOCAL / "ca.pem").write_bytes(certs["ca.pem"])
        st["certs"] = True
    salvar(st)
    escrever_env(st)

    # PostgreSQL
    if not existe("container", PG):
        pm("run", "-d", "--name", PG, "--pod", POD, "--pull=never", "-e", f"POSTGRES_PASSWORD={st['pw']['pg']}", "-e",
           "POSTGRES_DB=tarantula", "-v", f"{VOLS['pg']}:/var/lib/postgresql", IMG_PG)
    else:
        pm("start", PG, check=False)
    esperar(lambda: pm("exec", PG, "psql", "-U", "postgres", "-d", "tarantula", "-c", "select 1", check=False).returncode == 0, 120,
            "PostgreSQL")
    if not st.get("roles"):
        pm("exec", "-i", PG, "psql", "-U", "postgres", "-d", "tarantula", "-v", "ON_ERROR_STOP=1", "-q", entrada=sql_papeis(st["pw"]))
        st["roles"] = True
        salvar(st)

    # NATS
    if not existe("container", NATS):
        pm("run", "-d", "--name", NATS, "--pod", POD, "--pull=never", "-v", f"{VOLS['nats']}:/data", IMG_NATS,
           "-js", "-sd", "/data", "-a", "127.0.0.1", "-p", "4222", "--auth", st["nats_token"])
    else:
        pm("start", NATS, check=False)

    # migrate, lista de senhas assinada, bootstrap do administrador
    if not st.get("migrated"):
        r = um_tiro("tarantula-server", "migrate")
        msg("migrate: " + r.stdout.strip())
        st["migrated"] = True
        salvar(st)
    if not st.get("blocklist_pub"):
        r = um_tiro("tarantula-lab-helper", "blocklist", "/srv/blocklist", volumes=[(VOLS["srv"], "/srv")])
        st["blocklist_pub"] = r.stdout.strip()
        salvar(st)
        escrever_env(st)
    if not st.get("bootstrapped"):
        a = st["admin"]
        env = ["-e", f"LAB_DATABASE_URL={url_db(st, 'app')}", "-e", f"LAB_ADMIN_USERNAME={a['username']}", "-e",
               "LAB_ADMIN_DISPLAY_NAME=Administrador E2E Lab", "-e", f"LAB_ADMIN_PASSWORD={a['password']}", "-e",
               f"LAB_ADMIN_TOTP_BASE32={a['totp']}", "-e", "LAB_RECOVERY_MATERIAL_FILE=/srv/secrets/recovery-material"]
        r = um_tiro("tarantula-lab-helper", "bootstrap-admin", volumes=[(VOLS["srv"], "/srv")], extra=env)
        msg("bootstrap: " + r.stdout.strip())
        st["bootstrapped"] = True
        salvar(st)

    # PKI gerenciada: raiz "offline" (volume proprio), intermediaria no SERVER
    if not st.get("pki"):
        um_tiro("tarantula-server", "pki", "init-root", "--dir", "/root-pki", entrada=(st["root_pw"] + "\n") * 2,
                volumes=[(VOLS["root"], "/root-pki")])
        um_tiro("tarantula-server", "pki", "init-intermediate", "--dir", "/srv/pki", volumes=[(VOLS["srv"], "/srv")])
        um_tiro("tarantula-server", "pki", "sign-intermediate", "--root-dir", "/root-pki", "--csr", "/srv/pki/intermediate.csr.pem",
                "--out", "/root-pki/intermediate.cert.pem", entrada=st["root_pw"] + "\n",
                volumes=[(VOLS["root"], "/root-pki"), (VOLS["srv"], "/srv")])
        um_tiro("tarantula-server", "pki", "import-intermediate", "--dir", "/srv/pki", "--cert", "/root-pki/intermediate.cert.pem",
                "--root-cert", "/root-pki/root.cert.pem", volumes=[(VOLS["root"], "/root-pki"), (VOLS["srv"], "/srv")])
        st["pki"] = True
        salvar(st)
    r = um_tiro("tarantula-server", "config", "check", "--json", volumes=[(VOLS["srv"], "/srv")], check=False)
    st["config_check"] = {"codigo": r.returncode, "saida": r.stdout.strip()[:3000]}
    msg(f"config check => {r.returncode}")

    # SERVER, NTS (hora confiavel do AGENT) e cliente de teste
    if not existe("container", SRV):
        pm("run", "-d", "--name", SRV, "--pod", POD, "--pull=never", "--env-file", str(LOCAL / "server.env"), "-v",
           f"{VOLS['srv']}:/srv", IMG, "tarantula-server", "serve")
    else:
        pm("start", SRV, check=False)
    if not existe("container", NTS):
        iniciar_nts(0)
    else:
        pm("start", NTS, check=False)
    if not existe("container", CLIENT):
        pm("run", "-d", "--name", CLIENT, "--pod", POD, "--pull=never", "--entrypoint", "sleep", IMG_SIM, "infinity")
    else:
        pm("start", CLIENT, check=False)
    ctx = {"lab": (None, 0o755),
           "lab/client_api.py": ((AQUI / "client_api.py").read_bytes().replace(b"\r\n", b"\n"), 0o644),
           "lab/ws_client.py": ((AQUI / "ws_client.py").read_bytes().replace(b"\r\n", b"\n"), 0o644)}
    pm("exec", "-i", CLIENT, "tar", "-x", "-C", "/", entrada=tar_modos(ctx))
    salvar(st)
    esperar(lambda: api("GET", "/healthz/ready", base="")["status"] == 200, 120, "SERVER pronto (/healthz/ready)")
    msg("SERVER pronto")
