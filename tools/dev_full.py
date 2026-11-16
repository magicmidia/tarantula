"""`dev_up.py full`: o ambiente local FUNCIONANDO e POPULADO (canal de AGENTs, um AGENT nativo do Windows, personas de simulador, dados reais).

Chamado por `tools/dev_up.py` (recebe o próprio módulo `dev_up` como `U`; nada daqui roda sozinho). Só biblioteca padrão.
Tudo em 127.0.0.1 e com dados de TESTE. Os dados vêm do caminho de produção: a semeadura usa a API REST do SERVER (nenhum SQL em tabela
de resultado) e coletas, sondas de status, descoberta e vizinhos são executados pelo AGENT real contra as personas de `lab-sim`.
Idempotente: cada etapa confere o que já existe. Segredos só em `.local/dev/` (ignorado pelo Git) e nunca impressos.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import sys
import time
from pathlib import Path

LAB_ORG = "Laboratório de simuladores (teste)"
SIM_SECRETS = None  # preenchido em `run` (.local/lab-sim/sim)
NTS_NAME = "127.0.0.1"
HOST_NAME = "localhost"
# (hostname, persona, modelo do catálogo, fornecedor, plataforma, papel, porta SSH publicada)
SSH_ASSETS = [
    ("sim-cisco-ios", "ssh-cisco-ios", "cisco.ios", "Cisco", "IOS", "distribuicao", 16230),
    ("sim-fortios", "ssh-fortios", "fortinet.fortios", "Fortinet", "FortiOS", "seguranca", 16232),
    ("sim-mikrotik", "ssh-mikrotik", "mikrotik.routeros", "MikroTik", "RouterOS", "borda", 16234),
    ("sim-aruba-aoscx", "ssh-aruba-aoscx", "aruba.aoscx", "Aruba", "AOS-CX", "acesso", 16235),
    ("sim-huawei-vrp", "ssh-huawei-vrp", "huawei.vrp", "Huawei", "VRP", "core", 16237),
    ("sim-lab-write", "ssh-lab-write", "lab.write-ios.ssh", "Laboratório", "persona de escrita", "acesso", 16240),
    ("sim-lab-pty", "ssh-lab-pty", "cisco.ios", "Laboratório", "persona com PTY (terminal)", "acesso", 16238),  # só status e terminal (ver `ensure_terminal`)
]
FINAL_JOB = ("completed", "failed", "stopped", "cancelled", "expired", "rejected")


# ----------------------------------------------------------------------------------------------------------------
# API do SERVER (REST, loopback) com ETag/Idempotency-Key
# ----------------------------------------------------------------------------------------------------------------
class Api:
    def __init__(self, U, estado: dict):
        self.U, self.port = U, estado["ports"]["server"]

    def call(self, method, path, body=None, token=None, if_match=None, expect=None, headers=None):
        h = {"Accept": "application/json", **(headers or {})}
        if body is not None:
            h["Content-Type"] = "application/json"
        if token:
            h["Authorization"] = f"Bearer {token}"
        if if_match:
            h["If-Match"] = if_match
        if method != "GET":
            h.setdefault("Idempotency-Key", secrets.token_hex(16))
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        conn.request(method, "/api/v1" + path, body=None if body is None else json.dumps(body), headers=h)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            data = json.loads(raw) if raw else None
        except ValueError:
            data = {"text": raw.decode("utf-8", "replace")[:300]}
        etag = resp.getheader("ETag") or '"1"'
        if expect is not None and resp.status not in expect:
            detail = (data or {}).get("code") or (data or {}).get("detail") or (data or {}).get("title") or ""
            errs = (data or {}).get("errors")
            raise self.U.DevError(f"{method} {path} -> HTTP {resp.status} {detail} {json.dumps(errs) if errs else ''}".strip())
        return resp.status, data, etag

    def get(self, path, token, ok=(200,)):
        return self.call("GET", path, token=token, expect=ok)[1]

    def listing(self, path, token):
        out, cursor = [], None
        while True:
            q = path + ("&" if "?" in path else "?") + "limit=100" + (f"&cursor={cursor}" if cursor else "")
            data = self.get(q, token)
            out += data.get("data", [])
            cursor = data.get("next_cursor")
            if not cursor:
                return out


def login(U, api: Api, user: dict) -> str:
    """Token de um usuário de teste. O SERVER recusa reusar um passo TOTP: espera o próximo se o passo atual já foi usado."""
    for attempt in (1, 2):
        step = int(time.time() // 30)
        if user.get("_last") == step:
            time.sleep(30 - time.time() % 30 + 0.5)
        user["_last"] = int(time.time() // 30)
        status, data, _ = api.call("POST", "/auth/login", {"username": user["username"], "password": user["password"],
                                                           "totp": U.totp_code(user["totp_base32"], user["_last"])})
        if status == 200:
            return data["token"]
        if attempt == 1 and status == 401:
            time.sleep(30 - time.time() % 30 + 0.5)
    raise U.DevError(f"login de {user['username']} recusado (HTTP {status})")


# ----------------------------------------------------------------------------------------------------------------
# Canal de AGENTs: PKI gerenciada, certificado do canal, servidor NTS de laboratório, binários
# ----------------------------------------------------------------------------------------------------------------
def find_openssl(U) -> str:
    for candidate in (shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if candidate and Path(candidate).exists():
            return candidate
    raise U.DevError("openssl não encontrado (o Git for Windows traz um em C:\\Program Files\\Git\\usr\\bin); ele só gera a CA e o certificado de TESTE do canal")


def ensure_tls(U) -> None:
    """CA de teste + certificado do canal de AGENTs e do NTS (SAN localhost e 127.0.0.1). A chave da CA fica em `.local/dev/tls/`."""
    tls = U.DEV / "tls"
    if (tls / "server.pem").exists():
        return
    tls.mkdir(parents=True, exist_ok=True)
    ssl = find_openssl(U)

    def openssl(*args):
        U.run([ssl, *args], cwd=tls, timeout=120)

    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key")
    openssl("req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "397", "-subj", "/O=Tarantula dev (teste)/CN=Dev lab CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ca.pem")
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "server.key")
    openssl("req", "-new", "-key", "server.key", "-subj", f"/CN={HOST_NAME}", "-out", "server.csr")
    (tls / "server.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
                                    f"subjectAltName=DNS:{HOST_NAME},IP:127.0.0.1\n", encoding="ascii")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-sha256", "-days", "397",
            "-extfile", "server.ext", "-out", "server.pem")


def ensure_pki(U, estado: dict, seg: dict) -> None:
    """Raiz "offline" (em `.local/dev/pki-root`, fora do diretório do SERVER) e intermediária selada do SERVER."""
    if estado.get("pki"):
        return
    exe = str(U.DEV / "bin" / "tarantula-server.exe")
    env = {**U.server_env(estado, seg), **U.clean_env(channel_env(U, estado, seg))}
    root_pw = seg.setdefault("pki_root_password", secrets.token_urlsafe(24))
    U.write_json(U.DEV / "segredos.json", seg)
    U.register_secrets(seg)
    root, pki = U.DEV / "pki-root", U.DEV / "pki"
    for d in (root, pki):
        shutil.rmtree(d, ignore_errors=True)
    U.say("PKI de teste: raiz, intermediária (assinada pela raiz) e importação")
    U.run([exe, "pki", "init-root", "--dir", str(root)], env=env, input=(root_pw + "\n") * 2, cwd=U.DEV)
    U.run([exe, "pki", "init-intermediate", "--dir", str(pki)], env=env, cwd=U.DEV)
    U.run([exe, "pki", "sign-intermediate", "--root-dir", str(root), "--csr", str(pki / "intermediate.csr.pem"), "--out", str(root / "intermediate.cert.pem")],
          env=env, input=root_pw + "\n", cwd=U.DEV)
    U.run([exe, "pki", "import-intermediate", "--dir", str(pki), "--cert", str(root / "intermediate.cert.pem"), "--root-cert", str(root / "root.cert.pem")],
          env=env, cwd=U.DEV)
    estado["pki"] = True
    U.save_estado(estado)


def channel_env(U, estado: dict, seg: dict) -> dict:
    """Ambiente do SERVER com o canal de AGENTs ligado (mTLS gerenciado); só loopback."""
    ports, keys = estado["ports"], seg["keys"]
    return {
        "TARANTULA_AGENT_BIND": f"127.0.0.1:{ports['agent']}", "TARANTULA_ENROLL_BIND": f"127.0.0.1:{ports['enroll']}",
        "TARANTULA_AGENT_TLS_CERT": str(U.DEV / "tls" / "server.pem"), "TARANTULA_AGENT_TLS_KEY": str(U.DEV / "tls" / "server.key"),
        "TARANTULA_PKI_DIR": str(U.DEV / "pki"), "TARANTULA_PKI_KEY": keys["pki"], "TARANTULA_ARTIFACT_KEY": keys["artifact"],
        "TARANTULA_ARTIFACT_DIR": str(U.DEV / "artifacts"), "TARANTULA_GIT_EXPORT_DIR": str(U.DEV / "git-export"),
    }


def ensure_ports(U, estado: dict) -> None:
    """Portas do canal (agent, enroll, NTS) para ambientes criados antes do `full`: a próxima livre perto do padrão, gravada uma vez."""
    wanted = {"agent": 17443, "enroll": 17444, "nts_ke": 17460, "nts_ntp": 17461}
    ports, taken = estado["ports"], set(estado["ports"].values())
    for name, default in wanted.items():
        if name in ports:
            continue
        port = default
        while not U.port_free(port) or port in taken:
            port += 1
        ports[name] = port
        taken.add(port)
    U.save_estado(estado)


def build_extra(U, rebuild: bool = False) -> None:
    """AGENT nativo do Windows e servidor NTS de laboratório, compilados offline e copiados para `.local/dev/bin`. `rebuild` recompila o AGENT
    (o cargo é incremental) para pegar código novo; o NTS só é compilado se faltar. O chamador parou o AGENT antes."""
    bin_dir = U.DEV / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    if rebuild or not (bin_dir / "tarantula-agent.exe").exists():
        U.say("compilando o AGENT (offline, perfil dev)")
        U.run(["cargo", "build", "--offline", "-p", "tarantula-agent"], cwd=U.ROOT, timeout=3000)
        shutil.copy2(U.target_dir() / "debug" / "tarantula-agent.exe", bin_dir / "tarantula-agent.exe")
    if not (bin_dir / "tarantula-lab-nts.exe").exists():
        U.say("compilando o servidor NTS de laboratório (offline)")
        stage = U.DEV / "nts-src"
        shutil.rmtree(stage, ignore_errors=True)
        shutil.copytree(U.ROOT / "tools" / "e2e-lab" / "nts-lab", stage)
        shutil.copy2(U.ROOT / "Cargo.lock", stage / "Cargo.lock")  # as mesmas versões do workspace (build offline)
        target = U.target_dir() / "nts-lab"
        U.run(["cargo", "build", "--offline", "--target-dir", str(target)], cwd=stage, timeout=3000)
        shutil.copy2(target / "debug" / "tarantula-lab-nts.exe", bin_dir / "tarantula-lab-nts.exe")


def private_dir(U, path: Path) -> None:
    """Diretório só do usuário atual (como `chmod 700`): o SERVER e o AGENT recusam raiz de artefatos que o grupo Users do Windows consegue
    escrever, e `C:\\Repositórios` herda essa escrita. Só endurece uma pasta que este script criou; não mexe em configuração do sistema."""
    path.mkdir(parents=True, exist_ok=True)
    user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ['USERNAME']}".lstrip("\\")
    U.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"])


def prepare_channel(U, estado: dict, seg: dict, rebuild: bool = False) -> None:
    """Antes de subir (ou reiniciar) o SERVER: portas, certificado, PKI e binários. Liga o canal em `estado`."""
    ensure_ports(U, estado)
    ensure_tls(U)
    ensure_pki(U, estado, seg)
    build_extra(U, rebuild)
    for d in ("artifacts", "git-export"):
        private_dir(U, U.DEV / d)
    estado["channel"] = True
    U.save_estado(estado)


def start_nts(U, estado: dict) -> None:
    if U.pid_alive("nts"):
        return
    p = estado["ports"]
    tls = U.DEV / "tls"
    U.say(f"iniciando o servidor NTS de laboratório (127.0.0.1:{p['nts_ke']}, UDP {p['nts_ntp']})")
    U.spawn("nts", [str(U.DEV / "bin" / "tarantula-lab-nts.exe"), str(tls / "server.pem"), str(tls / "server.key"),
                    f"127.0.0.1:{p['nts_ke']}", str(p["nts_ntp"])], U.clean_env({}), U.DEV)
    U.wait_for(lambda: U.tcp_up(p["nts_ke"]), 30, "NTS de laboratório aceitar conexões")


def resume(U, estado: dict, seg: dict, rebuild: bool = False) -> None:
    """`up` depois de um `full`: o NTS e o AGENT (já inscrito) voltam a rodar; o SERVER já subiu com o canal ligado."""
    build_extra(U, rebuild)
    start_nts(U, estado)
    ag = estado.get("agent", {})
    cfg = (U.DEV / "agent" / "agent.toml")
    if ag.get("enrolled") and cfg.exists() and not U.pid_alive("agent"):
        U.say("iniciando o AGENT (nativo do Windows)")
        U.spawn("agent", [str(U.DEV / "bin" / "tarantula-agent.exe"), "run", "--config", str(cfg.resolve())], agent_env(U), U.DEV)


# ----------------------------------------------------------------------------------------------------------------
# Personas de simulador
# ----------------------------------------------------------------------------------------------------------------
def persona_secret(persona: str) -> dict:
    out = {}
    for line in (SIM_SECRETS / persona / "secret.env").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip("'\"")
    return out


def host_key_fingerprint(U, persona: str) -> tuple[str, str]:
    r = U.podman("exec", f"tarantula-sim-{persona}", "sh", "-c", "cat /etc/ssh/ssh_host_ed25519_key.pub")
    algo, blob = r.stdout.split()[:2]
    return algo, "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


def ensure_personas(U, estado: dict) -> None:
    before = U.podman("ps", "-a", "--filter", "name=^tarantula-sim-", "--format", "{{.Names}}", check=False).stdout.split()
    U.say("personas do laboratório de simuladores (lab_sim.py up; só 127.0.0.1)")
    r = U.run([sys.executable, "-X", "utf8", "-B", str(U.LAB_SIM), "up"], timeout=1800)
    U.say((r.stdout.strip().splitlines() or ["ok"])[-1])
    lab = estado.setdefault("lab", {})
    lab.setdefault("sim_started_by_us", not before)
    U.save_estado(estado)


# ----------------------------------------------------------------------------------------------------------------
# Base: organização, usuários de teste, vínculos, permissões e sites
# ----------------------------------------------------------------------------------------------------------------
LAB_USERS = [("orgadmin", "dev.orgadmin", "Admin da organização (teste)", "organization_administrator"),
             ("operador", "dev.operador", "Operador (teste)", "operator"), ("leitor", "dev.leitor", "Leitor (teste)", "reader")]
SITES = [("Laboratório - Rack A", ["127.0.0.0/24"]), ("Laboratório - Rack B", [])]
GRANTS = {"orgadmin": ["collection.run", "discovery.run", "change.apply"], "operador": ["collection.run", "discovery.run", "terminal.open", "change.apply"]}


def ensure_org(U, estado: dict, api: Api, adm: str) -> str:
    org = next((o for o in api.listing("/organizations", adm) if o["name"] == LAB_ORG), None)
    if org is None:
        org = api.call("POST", "/organizations", {"name": LAB_ORG}, adm, expect=(201,))[1]
    estado.setdefault("lab", {})["org"] = org["id"]
    U.save_estado(estado)
    return org["id"]


def ensure_users(U, estado: dict, seg: dict, api: Api, adm: str, org: str) -> dict:
    users = seg.setdefault("lab_users", {})
    have = {u["username"]: u for u in api.listing("/users", adm)}
    for slug, username, display, role in LAB_USERS:
        if slug not in users:
            users[slug] = {"username": username, "password": secrets.token_urlsafe(18), "totp_base32": U.b32_secret()}
            U.write_json(U.DEV / "segredos.json", seg)
            U.register_secrets(seg)
        u = users[slug]
        if username not in have:
            step = int(time.time() // 30)
            have[username] = api.call("POST", "/users", {
                "username": username, "display_name": display, "password": u["password"], "totp_secret_base32": u["totp_base32"],
                "totp_code": U.totp_code(u["totp_base32"], step), "is_global_administrator": False}, adm, expect=(201,))[1]
        u["id"] = have[username]["id"]
    members = {m["username"] for m in api.listing(f"/organizations/{org}/memberships", adm)}
    for slug, username, _display, role in LAB_USERS:
        if username not in members:
            api.call("POST", f"/organizations/{org}/memberships", {"username": username, "role": role}, adm, expect=(201,))
    return users


def ensure_grants(U, api: Api, adm: str, org: str, users: dict) -> None:
    """Permissões de operação sobre equipamento (DEC-126 #4): quem opera precisa de grant explícito emitido por OUTRO administrador."""
    now = int(time.time())
    active = {(g["user_id"], g["capability"]) for g in api.listing(f"/organizations/{org}/operator-grants?state=active", adm)}
    for slug, caps in GRANTS.items():
        for cap in caps:
            if (users[slug]["id"], cap) not in active:
                api.call("POST", f"/organizations/{org}/operator-grants", {
                    "user_id": users[slug]["id"], "capability": cap, "scope": {"kind": "organization"},
                    "valid_until_unix_seconds": now + 60 * 86400, "reason": "ambiente de desenvolvimento (teste)"}, adm, expect=(201,))


def ensure_sites(api: Api, adm: str, org: str) -> None:
    have = {s["name"] for s in api.listing(f"/organizations/{org}/sites", adm)}
    for name, cidrs in SITES:
        if name not in have:
            api.call("POST", f"/organizations/{org}/sites", {"name": name, "description": "Site de laboratório (dados de teste)", "cidrs": cidrs}, adm, expect=(201,))


# ----------------------------------------------------------------------------------------------------------------
# AGENT nativo do Windows: configuração, init, inscrição com grant, execução
# ----------------------------------------------------------------------------------------------------------------
def agent_config(U, estado: dict, seg: dict, org: str) -> Path:
    from lab_core import ed25519_publica  # tools/e2e-lab (caminho posto em `run`)
    base = (U.DEV / "agent").resolve()  # sem junção no caminho: o AGENT recusa links no diretório de estado
    private_dir(U, base / "state")
    ag = estado.setdefault("agent", {})
    ag.setdefault("instance_id", secrets.token_hex(16))
    p = estado["ports"]
    pub = ed25519_publica(bytes.fromhex(seg["keys"]["package_signing"])).hex()
    ca = (U.DEV / "tls" / "ca.pem").resolve().as_posix()
    text = f'''[agent]
instance_id = "{ag['instance_id']}"
state_dir = "{(base / 'state').as_posix()}"

[server]
uri = "https://127.0.0.1:{p['agent']}"
name = "{HOST_NAME}"
root_certificate = "{ca}"
enroll_url = "https://127.0.0.1:{p['enroll']}"
package_signing_key = "{pub}"

[sync]
interval_seconds = 5

[scheduler]
interval_seconds = 5

[time]
nts_ke_server = "{NTS_NAME}"
nts_ke_port = {p['nts_ke']}
source_uncertainty_ms = 100

[[organizations]]
id = "{org}"
binding_revision = 1
'''
    path = base / "agent.toml"
    path.write_text(text, encoding="utf-8")
    U.save_estado(estado)
    return path


def agent_env(U) -> dict:
    return U.clean_env({"SSL_CERT_FILE": str((U.DEV / "tls" / "ca.pem").resolve())})  # raízes do NTS (rustls-native-certs)


def ensure_agent(U, estado: dict, seg: dict, api: Api, adm: str, org: str) -> None:
    exe, cfg = str(U.DEV / "bin" / "tarantula-agent.exe"), agent_config(U, estado, seg, org)
    env, ag = agent_env(U), estado["agent"]
    if not ag.get("init"):
        U.run([exe, "check", "--config", str(cfg)], env=env, cwd=U.DEV)
        U.run([exe, "init", "--config", str(cfg)], env=env, cwd=U.DEV)
        ag["init"] = True
        U.save_estado(estado)
    if not ag.get("enrolled"):
        grant = api.call("POST", f"/organizations/{org}/agent-enrollment-grants", {"expires_in_seconds": 1800}, adm, expect=(201,))[1]
        token = grant["enrollment_token"]
        U._secret_values.append(token)
        result = U.run([exe, "enroll", "--config", str(cfg), "--token-stdin"], env=env, cwd=U.DEV, input=token + "\n", check=False)
        if result.returncode not in (0, 9):  # 9: já inscrito
            raise U.DevError(f"inscrição do AGENT falhou (código {result.returncode}): {(result.stderr or result.stdout).strip()[-300:]}")
        ag["enrolled"] = True
        U.save_estado(estado)
        U.say("AGENT inscrito (mTLS gerenciado)")
    if not U.pid_alive("agent"):
        U.say("iniciando o AGENT (nativo do Windows)")
        U.spawn("agent", [exe, "run", "--config", str(cfg)], env, U.DEV)

    def online():
        agents = api.get(f"/organizations/{org}/agents", adm).get("data", [])
        return bool(agents) and agents[0]["presence"]["state"] == "online"
    U.wait_for(online, 120, "AGENT online (veja `dev_up.py logs agent`)")
    U.say("AGENT online")


# ----------------------------------------------------------------------------------------------------------------
# Modelos: os do catálogo (e o de escrita do laboratório), publicados como estão; a porta SSH da persona vai em `management_port` do ativo
# ----------------------------------------------------------------------------------------------------------------
def model_origin(U, model_id: str) -> Path:
    if model_id.startswith("lab."):
        return U.ROOT / "docs" / "desenvolvimento" / "lab-sim" / "models" / f"{model_id}.json"
    return U.ROOT / "Tarantula-SERVER" / "models" / "catalog" / f"{model_id}.json"


def ensure_models(U, estado: dict, seg: dict) -> dict[str, str]:
    """Publica o que faltar (`tarantula-server models publish`) e devolve id do modelo -> sha256. Sem variantes `lab.*`: desde o 07-T20 a porta
    de gerência é do ativo e o AGENT a usa no lugar da do modelo."""
    exe, env = str(U.DEV / "bin" / "tarantula-server.exe"), U.server_env(estado, seg)

    def listing():
        return {m["model_id"]: m["model_sha256"] for m in json.loads(U.run([exe, "models", "list", "--json"], env=env, cwd=U.DEV).stdout)}

    published = listing()
    for model_id in dict.fromkeys(spec[2] for spec in SSH_ASSETS):
        if model_id not in published:
            U.say(U.run([exe, "models", "publish", str(model_origin(U, model_id))], env=env, cwd=U.DEV).stdout.strip())
    published = listing()
    return {model_id: published[model_id] for model_id in dict.fromkeys(spec[2] for spec in SSH_ASSETS)}


# ----------------------------------------------------------------------------------------------------------------
# Ativos: credencial, chave de host aprovada, sonda de status pelo AGENT
# ----------------------------------------------------------------------------------------------------------------
def ensure_asset(U, estado: dict, api: Api, adm: str, org: str, spec: dict) -> dict:
    """`spec`: hostname, persona (ou None), port, password (opcional, para a credencial errada), campos do ativo."""
    assets = {a["hostname"]: a for a in api.listing(f"/organizations/{org}/assets", adm)}
    asset = assets.get(spec["hostname"])
    if asset is None:
        body = {k: spec[k] for k in ("hostname", "display_name", "management_ip", "vendor", "platform", "model", "asset_role", "site", "rack",
                                      "environment", "criticality", "tags", "status") if k in spec}
        asset = api.call("POST", f"/organizations/{org}/assets", {**body, "management_port": spec["port"]}, adm, expect=(201,))[1]
    elif asset.get("management_port") != spec["port"]:  # ambiente criado antes do 07-T20 (porta no modelo `lab.*`) ou porta que mudou
        _, _, etag = api.call("GET", f"/organizations/{org}/assets/{asset['id']}", token=adm, expect=(200,))
        asset = api.call("PATCH", f"/organizations/{org}/assets/{asset['id']}", {"management_port": spec["port"]}, adm, if_match=etag, expect=(200,))[1]
    persona = spec.get("persona")
    if persona:
        secret = persona_secret(persona)
        creds = {c["name"]: c for c in api.listing(f"/organizations/{org}/credentials", adm)}
        cred_name = spec.get("credential_name") or f"cred-{persona}"
        secret_body = {"password": spec.get("password") or secret["TSIM_PASSWORD"]}
        if spec.get("enable"):  # `enable_secret` (07-T20): o modelo Cisco IOS o pede e o AGENT o entrega junto da credencial
            secret_body["enable_secret"] = secret["TSIM_ENABLE_PASSWORD"]
        cred = creds.get(cred_name) or api.call("POST", f"/organizations/{org}/credentials", {
            "name": cred_name, "type": "ssh_password", "username": secret["TSIM_USER"], "secret": secret_body}, adm, expect=(201,))[1]
        done = estado.setdefault("lab", {}).setdefault("enable_rev", {})
        if spec.get("enable") and done.get(cred_name) != cred["secret_revision"]:
            # Credencial criada antes do 07-T20 (ou segredo trocado por fora): PUT com o objeto COMPLETO. Lembra a revisão para não rotacionar a cada `full`.
            _, _, etag = api.call("GET", f"/organizations/{org}/credentials/{cred['id']}", token=adm, expect=(200,))
            cred = api.call("PUT", f"/organizations/{org}/credentials/{cred['id']}/secret", {"secret": secret_body}, adm, if_match=etag, expect=(200,))[1]
            done[cred_name] = cred["secret_revision"]
            U.save_estado(estado)
        linked = api.listing(f"/organizations/{org}/assets/{asset['id']}/credentials", adm)
        if not any(link.get("credential_id") == cred["id"] for link in linked):
            api.call("POST", f"/organizations/{org}/assets/{asset['id']}/credentials", {"credential_id": cred["id"], "priority": 1}, adm, expect=(201,))
        algo, fp = host_key_fingerprint(U, persona)
        keys = api.listing(f"/organizations/{org}/assets/{asset['id']}/host-keys", adm)
        if not any(key.get("fingerprint") == fp and key.get("state") != "revoked" for key in keys):  # primeira vez, ou persona recriada (chave de host nova)
            api.call("POST", f"/organizations/{org}/assets/{asset['id']}/host-keys", {"algorithm": algo, "fingerprint": fp}, adm, expect=(200, 201))
            keys = api.listing(f"/organizations/{org}/assets/{asset['id']}/host-keys", adm)
        for key in keys:
            if key.get("state") not in ("approved", "revoked"):  # revogada é definitiva (409 host_key_invalid_transition)
                api.call("PATCH", f"/organizations/{org}/assets/{asset['id']}/host-keys/{key['id']}", {"state": "approved"}, adm,
                         if_match=f'"{key.get("revision", 1)}"', expect=(200,))
    schedules = api.listing(f"/organizations/{org}/status-schedules", adm)
    if not any(s.get("asset_id") == asset["id"] for s in schedules):
        now = int(time.time())
        api.call("POST", f"/organizations/{org}/status-schedules", {
            "agent_instance_id": estado["agent"]["instance_id"], "asset_id": asset["id"], "port": spec["port"], "interval_seconds": 60,
            "next_due_at_unix_seconds": now, "expires_at_unix_seconds": now + 30 * 86400, "timeout_millis": 3000}, adm, expect=(201,))
    return asset


def ensure_credential_policy(api: Api, adm: str, org: str) -> None:
    """Política de entrega de credencial: copia local no AGENT permitida (sem isso o AGENT recusa toda coleta; DEC-021/126)."""
    status, data, etag = api.call("GET", f"/organizations/{org}/credential-policy", token=adm, expect=(200,))
    if not data.get("local_copy_allowed"):
        api.call("PUT", f"/organizations/{org}/credential-policy", {"local_copy_allowed": True}, adm, if_match=etag, expect=(200,))


def ensure_public_url(estado: dict, api: Api, adm: str) -> None:
    """O WebSocket do terminal só é aceito com o `Origin` igual à URL pública da instância (Configurações > Geral); aqui é a porta pública da WEB (o proxy)."""
    want = f"http://127.0.0.1:{estado['ports']['web']}"
    _, data, etag = api.call("GET", "/instance", token=adm, expect=(200,))
    if data.get("public_url") != want:
        api.call("PATCH", "/instance", {"public_url": want}, adm, if_match=etag, expect=(200,))


def ensure_terminal(U, api: Api, adm: str, oa: str, org: str, user: dict, asset: dict) -> None:
    """Credencial de LEITURA do terminal da persona com PTY: um perfil DIFERENTE do de coleta (o SERVER exige credenciais disjuntas) e declarado
    como somente leitura pelo administrador da organização, com o TOTP dele (H1). Idempotente. Mostra o que o SERVER diz sobre a disponibilidade."""
    secret = persona_secret("ssh-lab-pty")
    name = "cred-terminal-ssh-lab-pty"
    creds = {c["name"]: c for c in api.listing(f"/organizations/{org}/credentials", adm)}
    cred = creds.get(name) or api.call("POST", f"/organizations/{org}/credentials", {
        "name": name, "type": "ssh_password", "username": secret["TSIM_USER"], "secret": {"password": secret["TSIM_PASSWORD"]}}, adm, expect=(201,))[1]
    path = f"/organizations/{org}/assets/{asset['id']}/terminal-credentials"
    _, current, etag = api.call("GET", path, token=oa, expect=(200,))
    if not any(c["credential_id"] == cred["id"] for c in current["credentials"]):
        api.call("PUT", path, {"credential_ids": [cred["id"]], "declaration": True, "totp_code": fresh_code(U, user)}, oa, if_match=etag, expect=(200,))
    _, avail, _ = api.call("GET", f"/organizations/{org}/assets/{asset['id']}/terminal-availability", token=oa, expect=(200,))
    U.say(f"  terminal da persona com PTY (sim-lab-pty): AGENT online={avail.get('agent_online')}, leitura={avail.get('read')}")


def ssh_specs(estado: dict) -> list[dict]:
    specs = []
    for i, (hostname, persona, model_id, vendor, platform, role, port) in enumerate(SSH_ASSETS):
        specs.append({"hostname": hostname, "display_name": f"{hostname} (persona de simulador)", "management_ip": "127.0.0.1", "vendor": vendor,
                      "platform": platform, "asset_role": role, "site": SITES[i % 2][0], "environment": "teste", "criticality": "baixa",
                      "status": "active", "tags": ["simulador", "teste"], "persona": persona, "port": port, "model_id": model_id})
        if persona == "ssh-lab-pty":
            specs[-1]["collect"] = False
            specs[-1]["display_name"] = "sim-lab-pty (persona de simulador com PTY: terminal remoto)"
        if persona == "ssh-cisco-ios":
            specs[-1]["enable"] = True  # `enable_secret` na credencial (07-T20); a persona o exige (TSIM_ENABLE_PASSWORD)
    # Um ativo com a senha errada (alerta de falha de autenticação, real) e um sem ninguém escutando (inalcançável, real).
    specs.append({"hostname": "sim-mikrotik-senha-errada", "display_name": "sim-mikrotik-senha-errada (credencial propositalmente errada)",
                  "management_ip": "127.0.0.1", "vendor": "MikroTik", "platform": "RouterOS", "asset_role": "borda", "site": SITES[1][0],
                  "environment": "teste", "criticality": "media", "status": "active", "tags": ["simulador", "teste", "falha-proposital"],
                  "persona": "ssh-mikrotik", "port": 16234, "model_id": "mikrotik.routeros", "credential_name": "cred-senha-errada",
                  "password": "senha-errada-de-proposito"})
    specs.append({"hostname": "sim-desligado", "display_name": "sim-desligado (porta fechada de propósito)", "management_ip": "127.0.0.1",
                  "vendor": "Laboratório", "platform": "porta fechada", "asset_role": "acesso", "site": SITES[1][0], "environment": "teste",
                  "criticality": "baixa", "status": "active", "tags": ["simulador", "teste", "falha-proposital"], "persona": None, "port": 16299})
    return specs


# ----------------------------------------------------------------------------------------------------------------
# Coletas (manuais e agendadas) executadas pelo AGENT
# ----------------------------------------------------------------------------------------------------------------
def run_collections(U, api: Api, token: str, org: str, assets: dict, models: dict, specs: list[dict]) -> dict:
    """Uma coleta de configuração e uma de fatos por ativo com persona; espera os jobs e devolve contagens por estado final."""
    started = []
    for spec in specs:
        if not spec.get("persona") or not spec.get("collect", True):
            continue
        sha = models[spec["model_id"]]
        for flow in ("running_config",):  # manual: só fluxos `config.collect`; os fatos vêm da agenda de fatos
            status, data, _ = api.call("POST", f"/organizations/{org}/collections", {"model_sha256": sha, "flow": flow, "asset_id": assets[spec["hostname"]]["id"]}, token)
            if status == 202:
                started.append((spec["hostname"], flow, data["id"]))
            else:
                U.say(f"  coleta {flow} de {spec['hostname']} recusada (HTTP {status}): {(data or {}).get('code') or (data or {}).get('detail')}")
    result = {}
    for hostname, flow, cid in started:
        def done():
            jobs = api.get(f"/organizations/{org}/collections/{cid}", token).get("jobs", [])
            return jobs[0] if jobs and jobs[0]["state"] in FINAL_JOB else None
        try:
            U.wait_for(done, 120, f"coleta {flow} de {hostname}")
            job = done()
        except U.DevError:
            job = {"state": "timeout", "code": None}
        result[(hostname, flow)] = (job["state"], job.get("code") or job.get("failure_code") or "")
    return result


def model_flow(U, model_id: str, capability: str) -> str | None:
    flows = json.loads(model_origin(U, model_id).read_text(encoding="utf-8"))["flows"]
    return next((name for name, flow in flows.items() if flow.get("capability") == capability), None)


def ensure_schedules(U, api: Api, oa: str, org: str, assets: dict, models: dict, specs: list[dict]) -> None:
    """Agendas de coleta de configuração (5 min) e de fatos (10 min), feitas pelo administrador da organização (grant `collection.run`)."""
    have = {(s.get("target", {}).get("asset_id"), s["kind"]) for s in api.listing(f"/organizations/{org}/schedules", oa) if s["state"] != "removed"}
    for spec in specs:
        if not spec.get("persona") or not spec.get("collect", True):
            continue
        for kind, capability, seconds, label in (("config", "config.collect", 300, "configuração"), ("facts", "facts.collect", 600, "fatos")):
            flow = model_flow(U, spec["model_id"], capability)
            asset_id = assets[spec["hostname"]]["id"]
            if flow is None or (asset_id, kind) in have:
                continue
            api.call("POST", f"/organizations/{org}/schedules", {
                "name": f"{spec['hostname']}: {label}", "kind": kind, "model_sha256": models[spec["model_id"]], "flow": flow, "asset_id": asset_id,
                "cadence": {"type": "interval", "seconds": seconds}, "valid_for_seconds": 30 * 86400}, oa, expect=(201,))


POLICIES = [
    {"name": "Telnet desabilitado", "description": "Nenhum equipamento do laboratório pode manter o servidor Telnet ligado.", "default_severity": "critical",
     "rules": [{"id": "sem_telnet", "title": "Servidor Telnet desligado", "kind": "lines_absent", "lines": [{"text": "telnet server enable", "match": "exact"}]}]},
    {"name": "Hora sincronizada (NTP)", "description": "Todo equipamento deve ter ao menos uma linha de NTP na configuração.", "default_severity": "medium",
     "rules": [{"id": "ntp", "title": "NTP configurado", "kind": "count", "pattern": "(?i)ntp", "min": 1}]},
]


def ensure_policies(api: Api, adm: str, org: str) -> None:
    have = {p["name"] for p in api.listing(f"/organizations/{org}/policies", adm)}
    for policy in POLICIES:
        if policy["name"] in have:
            continue
        doc = {"schema": "tarantula.policy/v1", "scope": {"tags_any": ["simulador"]}, "mode": "alert", "frequency_seconds": 300, **policy}
        _, created, etag = api.call("POST", f"/organizations/{org}/policies", doc, adm, expect=(201,))
        api.call("POST", f"/organizations/{org}/policies/{created['id']}/publish", None, adm, if_match=etag, expect=(200,))


# ----------------------------------------------------------------------------------------------------------------
# Topologia: ligações MANUAIS entre os ativos (a descoberta de vizinhos por SNMP/LLDP não é possível aqui: ver DEV-LOCAL.md)
# ----------------------------------------------------------------------------------------------------------------
LINKS = [(("sim-mikrotik", "ether1"), ("sim-fortios", "port1")), (("sim-fortios", "port2"), ("sim-huawei-vrp", "GE0/0/1")),
         (("sim-huawei-vrp", "GE0/0/2"), ("sim-aruba-aoscx", "1/1/1")), (("sim-aruba-aoscx", "1/1/2"), ("sim-lab-write", "Gi0/1")),
         (("sim-aruba-aoscx", "1/1/3"), ("sim-cisco-ios", "Gi0/2"))]


def ensure_topology(api: Api, adm: str, org: str, assets: dict) -> None:
    if api.listing(f"/organizations/{org}/topology/links", adm):
        return
    for (a, a_port), (b, b_port) in LINKS:
        api.call("POST", f"/organizations/{org}/topology/links", {
            "a": {"asset_id": assets[a]["id"], "port": a_port}, "b": {"asset_id": assets[b]["id"], "port": b_port},
            "note": "ligação manual do ambiente de desenvolvimento (dados de teste)"}, adm, expect=(201,))


# ----------------------------------------------------------------------------------------------------------------
# Mudança de configuração (escrita autorizada) na persona de escrita: gera a 2ª versão de configuração, com diff
# ----------------------------------------------------------------------------------------------------------------
def fresh_code(U, user: dict) -> str:
    """Código TOTP de um passo ainda não usado por esta conta neste script (o SERVER recusa reusar um passo)."""
    if user.get("_last") == int(time.time() // 30):
        time.sleep(30 - time.time() % 30 + 0.5)
    user["_last"] = int(time.time() // 30)
    return U.totp_code(user["totp_base32"], user["_last"])


def ensure_change(U, api: Api, oa: str, org: str, user: dict, assets: dict, models: dict) -> None:
    asset = assets["sim-lab-write"]
    if len(api.listing(f"/organizations/{org}/assets/{asset['id']}/versions", oa)) >= 2:
        return
    _, preview, _ = api.call("POST", f"/organizations/{org}/changes/preview", {
        "asset_id": asset["id"], "steps": [{"action": "set_vlan", "params": {"id": "121", "name": "DEV-TESTE-121"}}]}, oa, expect=(200,))
    p = preview["preview"]
    _, change, _ = api.call("POST", f"/organizations/{org}/changes", {"preview_id": p["id"], "digest": p["digest"], "reason": "ambiente de desenvolvimento: VLAN de teste"}, oa, expect=(201,))
    _, current, etag = api.call("GET", f"/organizations/{org}/changes/{change['id']}", token=oa, expect=(200,))
    api.call("POST", f"/organizations/{org}/changes/{change['id']}/confirm", {
        "digest": p["digest"], "reason": "ambiente de desenvolvimento: confirmação humana", "totp_code": fresh_code(U, user)}, oa, if_match=etag, expect=(200, 202))

    def final():
        state = api.get(f"/organizations/{org}/changes/{change['id']}", oa)["state"]
        return state if state in ("completed", "failed", "refused", "uncertain", "cancelled", "rejected", "partial", "expired", "revoked", "closed") else None
    state = None
    try:
        U.wait_for(lambda: final() is not None, 120, "mudança de configuração concluir")
        state = final()
    except U.DevError as error:
        U.say(f"  {error}")
    U.say(f"  mudança de configuração (VLAN 121 na persona de escrita): {state}")
    # Nova coleta: a persona agora tem a VLAN, a configuração muda e nasce a versão 2.
    status, data, _ = api.call("POST", f"/organizations/{org}/collections", {"model_sha256": models["lab.write-ios.ssh"], "flow": "running_config", "asset_id": asset["id"]}, oa)
    if status == 202:
        U.wait_for(lambda: api.get(f"/organizations/{org}/collections/{data['id']}", oa)["jobs"][0]["state"] in FINAL_JOB, 120, "nova coleta da persona de escrita")


# ----------------------------------------------------------------------------------------------------------------
# Conta de serviço de exemplo (token só de leitura; o valor do token não é emitido nem guardado)
# ----------------------------------------------------------------------------------------------------------------
def ensure_service_account(api: Api, oa: str, org: str) -> None:
    name = "integracao-leitura (teste)"
    if any(a["name"] == name for a in api.listing(f"/organizations/{org}/service-accounts", oa)):
        return
    api.call("POST", f"/organizations/{org}/service-accounts", {
        "name": name, "description": "Conta de serviço de exemplo do ambiente de desenvolvimento (somente leitura).", "role": "reader",
        "scopes": ["asset.read", "site.read", "alert.read", "collection.read"]}, oa, expect=(201,))


# ----------------------------------------------------------------------------------------------------------------
# Contagens (o que as telas mostram), vindas da API
# ----------------------------------------------------------------------------------------------------------------
def agent_log_lines(api: Api, adm: str, org: str, agents: list) -> int | str:
    try:
        return sum(len(api.get(f"/organizations/{org}/agents/{a['id']}/logs?limit=100", adm).get("data", [])) for a in agents)
    except Exception as error:  # noqa: BLE001 - só contagem informativa
        return f"erro ({str(error)[:60]})"


def counts(U, api: Api, adm: str, org: str) -> dict:
    def n(path):
        try:
            return len(api.listing(f"/organizations/{org}{path}", adm))
        except U.DevError as error:
            return f"erro ({str(error)[:60]})"
    assets = api.listing(f"/organizations/{org}/assets", adm)
    by_status = {}
    for a in assets:
        by_status[a.get("observed_status") or "unknown"] = by_status.get(a.get("observed_status") or "unknown", 0) + 1
    versions = sum(len(api.listing(f"/organizations/{org}/assets/{a['id']}/versions", adm)) for a in assets)
    results = 0
    for p in api.listing(f"/organizations/{org}/policies", adm):
        results += len(api.listing(f"/organizations/{org}/policies/{p['id']}/results", adm))
    agents = api.listing(f"/organizations/{org}/agents", adm)
    return {
        "ativos": len(assets), "ativos por status observado": by_status,
        "agents online": f"{sum(a['presence']['state'] == 'online' for a in agents)}/{len(agents)}",
        "agendas (todas)": n("/schedules"), "agendas de status": n("/status-schedules"),
        "execuções de coleta (jobs em /collections)": n("/collections"), "versões de configuração": versions,
        "políticas": n("/policies"), "resultados de conformidade": results,
        "alertas (todos / abertos)": f"{n('/alerts')} / {n('/alerts?state=open')}", "ligações de topologia": n("/topology/links"),
        "linhas de log do AGENT": agent_log_lines(api, adm, org, agents), "contas de serviço": n("/service-accounts"), "eventos de auditoria": n("/audit-events"),
    }


# ----------------------------------------------------------------------------------------------------------------
# Orquestração
# ----------------------------------------------------------------------------------------------------------------
def run(U, args) -> int:
    global SIM_SECRETS
    SIM_SECRETS = U.ROOT / ".local" / "lab-sim" / "sim"
    sys.path.insert(0, str(U.ROOT / "tools" / "e2e-lab"))
    only = {s for s in args.only.split(",") if s}
    want = lambda stage: not only or stage in only  # noqa: E731
    estado, seg = U.bring_up(True, channel=True)  # sempre recompila (incremental) e reinicia SERVER, WEB e AGENT: código novo nos dois lados
    start_nts(U, estado)
    ensure_personas(U, estado)
    api = Api(U, estado)
    adm = U.api_token(estado, seg)
    org = ensure_org(U, estado, api, adm)
    users = ensure_users(U, estado, seg, api, adm, org)
    U.write_credentials(estado, seg)
    ensure_grants(U, api, adm, org, users)
    ensure_sites(api, adm, org)
    ensure_agent(U, estado, seg, api, adm, org)
    ensure_credential_policy(api, adm, org)
    models = ensure_models(U, estado, seg)
    specs = ssh_specs(estado)
    assets = {s["hostname"]: ensure_asset(U, estado, api, adm, org, s) for s in specs}
    U.say(f"{len(assets)} ativos com credencial, chave de host aprovada e sonda de status")
    oa = login(U, api, users["orgadmin"])
    ensure_public_url(estado, api, adm)
    ensure_terminal(U, api, adm, oa, org, users["orgadmin"], assets["sim-lab-pty"])
    for key, state in run_collections(U, api, oa, org, assets, models, specs).items():
        U.say(f"  coleta {key[1]:<15} {key[0]:<28} {state[0]} {state[1]}")
    ensure_schedules(U, api, oa, org, assets, models, specs)
    ensure_policies(api, adm, org)
    ensure_topology(api, adm, org, assets)
    ensure_change(U, api, oa, org, users["orgadmin"], assets, models)
    ensure_service_account(api, oa, org)
    U.say("")
    for key, value in counts(U, api, adm, org).items():
        U.say(f"  {key}: {value}")
    return 0


# ----------------------------------------------------------------------------------------------------------------
# Proxy da WEB (processo próprio: `python dev_full.py proxy <porta pública> <porta do PHP> <porta do SERVER>`)
# ----------------------------------------------------------------------------------------------------------------
WS_PATH = "/api/v1/terminal/ws"


def _route(head: bytes, php: int, server: int) -> tuple[int, bytes]:
    """Porta de destino e cabeçalho a repassar. O WebSocket do terminal vai ao SERVER, intacto (Upgrade/Origin/Sec-WebSocket-*); o resto vai ao PHP
    com `Connection: close`, uma requisição por conexão, para o roteamento valer por requisição (o PHP do `php -S` fecha a conexão de qualquer jeito)."""
    lines = head[:-4].split(b"\r\n")
    parts = lines[0].split(b" ")
    path = parts[1].split(b"?", 1)[0].decode("latin-1") if len(parts) == 3 else ""
    if path == WS_PATH:
        return server, head
    keep = [lines[0]] + [h for h in lines[1:] if not h.lower().startswith((b"connection:", b"keep-alive:", b"proxy-connection:"))]
    return php, b"\r\n".join(keep + [b"Connection: close"]) + b"\r\n\r\n"


async def _pump(reader, writer) -> None:
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    except (OSError, ConnectionError):
        pass
    finally:
        try:
            writer.write_eof()
        except (OSError, RuntimeError):
            pass


async def _handle(client_r, client_w, php: int, server: int) -> None:
    import asyncio
    backend_w = None
    try:
        try:
            head = await asyncio.wait_for(client_r.readuntil(b"\r\n\r\n"), 30)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
            return
        port, head = _route(head, php, server)
        try:
            backend_r, backend_w = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            client_w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if port == server:
            print(f"{time.strftime('%H:%M:%S')} WebSocket do terminal -> SERVER :{server}", flush=True)  # só o fato; cabeçalhos podem ter cookie
        backend_w.write(head)
        tasks = {asyncio.ensure_future(_pump(client_r, backend_w)), asyncio.ensure_future(_pump(backend_r, client_w))}
        _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if pending:  # um lado terminou: o outro tem poucos segundos para esvaziar
            _, pending = await asyncio.wait(pending, timeout=5)
        for task in pending:
            task.cancel()
    except Exception as error:  # noqa: BLE001 - um erro de conexão nunca derruba o proxy
        print(f"{time.strftime('%H:%M:%S')} erro de conexão: {type(error).__name__}", flush=True)
    finally:
        for writer in (backend_w, client_w):
            if writer is not None:
                writer.close()


def proxy_serve(listen: int, php: int, server: int) -> int:
    import asyncio

    async def main() -> None:
        srv = await asyncio.start_server(lambda r, w: _handle(r, w, php, server), "127.0.0.1", listen)
        print(f"{time.strftime('%H:%M:%S')} proxy da WEB em 127.0.0.1:{listen} -> PHP :{php}; {WS_PATH} -> SERVER :{server}", flush=True)
        async with srv:
            await srv.serve_forever()

    asyncio.run(main())
    return 0


def proxy_selftest() -> None:
    """Dois destinos falsos: o WebSocket do terminal chega ao SERVER sem alteração; o resto chega ao PHP com `Connection: close`; a resposta volta inteira."""
    import asyncio

    seen: dict = {}

    def backend(name: str):
        async def serve(reader, writer):
            seen[name] = await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n" + name.encode()[:2])
            await writer.drain()
            writer.close()
        return serve

    async def ask(port: int, path: str, extra: bytes) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"GET {path} HTTP/1.1\r\nHost: x\r\n".encode() + extra + b"\r\n")
        await writer.drain()
        data = await reader.read()
        writer.close()
        return data

    async def main() -> None:
        servers = [await asyncio.start_server(backend("php"), "127.0.0.1", 0), await asyncio.start_server(backend("server"), "127.0.0.1", 0)]
        php, server = (s.sockets[0].getsockname()[1] for s in servers)
        front = await asyncio.start_server(lambda r, w: _handle(r, w, php, server), "127.0.0.1", 0)
        port = front.sockets[0].getsockname()[1]
        assert (await ask(port, "/login", b"Connection: keep-alive\r\nKeep-Alive: 5\r\n")).endswith(b"ph")
        assert b"Connection: close" in seen["php"] and b"keep-alive" not in seen["php"].lower() and b"Host: x" in seen["php"]
        assert (await ask(port, WS_PATH + "?x=1", b"Upgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://o\r\n")).endswith(b"se")
        assert b"Upgrade: websocket" in seen["server"] and b"Connection: Upgrade" in seen["server"] and b"Origin: http://o" in seen["server"]
        assert (await ask(port, WS_PATH + "x", b"")).endswith(b"ph")  # só o caminho exato do WebSocket vai ao SERVER
        for s in (*servers, front):
            s.close()

    asyncio.run(main())


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "proxy":
        sys.exit(proxy_serve(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])))
    sys.exit("uso: dev_full.py proxy <porta pública> <porta do PHP> <porta do SERVER> (o resto é chamado por dev_up.py)")
