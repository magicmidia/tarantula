"""Semeadura do laboratorio E2E pela API real do SERVER (nenhum SQL direto): organizacoes, usuarios, vinculos, modelos, ativos
apontando para as personas, credenciais, chaves de host aprovadas, grants, e a inscricao do AGENT. Ver `e2e_lab.py`."""
from __future__ import annotations

import base64
import json
import secrets
import time
import uuid

from lab_core import (MODELO_ESCRITA, AGENT, IMG, IMG_SIM, LAB_SIM, LOCAL, NET, NTS_NAME, NTP_PORT, ORIGIN_URL, POD, SERVER_NAME, SIM_NET, VOLS, esperar,
                      existe, fingerprint_ssh, ed25519_publica, ip_persona, msg, pm, put_volume, salvar, segredo_persona, so_nosso, totp)
from lab_infra import api, um_tiro

# Personas do laboratorio (todas do proprio repositorio: docs/desenvolvimento/lab-sim). Nome do contêiner = tarantula-sim-<persona>.
ATIVOS = {
    # chave: (persona, hostname, modelo do SERVER, papel no roteiro)
    "huawei": ("ssh-huawei-vrp", "e2e-huawei-vrp", "huawei.vrp", "coleta com modelo do catalogo"),
    "escrita": ("ssh-lab-write", "e2e-lab-write", MODELO_ESCRITA, "coleta e escrita (persona de escrita)"),
    "mikrotik": ("ssh-mikrotik", "e2e-mikrotik", "mikrotik.routeros", "coleta com modelo do catalogo (sem paginacao)"),
    "pty": ("ssh-lab-pty", "e2e-lab-pty", None, "terminal somente leitura (PTY)"),
}
_CATALOGO = LAB_SIM.parents[2] / "Tarantula-SERVER" / "models" / "catalog"
MODELOS = {"huawei.vrp": _CATALOGO / "huawei.vrp.json", "mikrotik.routeros": _CATALOGO / "mikrotik.routeros.json",
           MODELO_ESCRITA: None}  # None = derivado em memoria de lab.write-ios.ssh.json (modelo_escrita_e2e)


def modelo_escrita_e2e() -> bytes:
    """MODELO DE LABORATORIO derivado do `lab.write-ios.ssh` (LAB2): so a coleta muda. A prévia de escrita exige o fato `firmware`
    (precondicao do `set_vlan`) e o SERVER so extrai fatos das capturas do fluxo que coleta a configuracao; o `lab.write-ios.ssh` as
    tira do fluxo `version`, que `POST /collections` recusa (`flow_not_collectable`). Aqui o `running_config` captura os dois."""
    modelo = json.loads((LAB_SIM / "models" / "lab.write-ios.ssh.json").read_text(encoding="utf-8"))
    modelo["id"] = MODELO_ESCRITA
    modelo["title"] = "LAB: persona de escrita por SSH, coleta com fatos (derivado; nao e fabricante, fora do catalogo)"
    prompt = "[A-Za-z0-9_.-]+# ?$"
    modelo["flows"]["running_config"]["steps"] = [
        {"op": "send", "text": "show version"},
        {"op": "capture", "name": "version", "until": prompt, "timeout_ms": 10000},
        {"op": "send", "text": "show running-config"},
        {"op": "capture", "name": "config", "until": prompt, "timeout_ms": 10000}]
    modelo["facts"]["firmware"]["from"] = "running_config.version"
    return (json.dumps(modelo, indent=1) + "\n").encode()


_ultimo_passo: dict[str, int] = {}


def ok(r: dict, *esperados: int):
    if r["status"] not in esperados:
        j = r.get("json") or {}
        raise RuntimeError(f"HTTP {r['status']} inesperado (esperado {esperados}): {j.get('code') or j.get('title') or r.get('text', '')[:200]}")
    return r["json"]


def codigo_totp(usuario: dict) -> str:
    """O SERVER recusa reutilizar um passo TOTP (30 s) do mesmo usuario: espera o proximo se este ja foi consumido."""
    agora = int(time.time() // 30)
    if _ultimo_passo.get(usuario["username"]) == agora:
        time.sleep(30 - (time.time() % 30) + 0.5)
    _ultimo_passo[usuario["username"]] = int(time.time() // 30)
    return totp(usuario["totp"])


def entrar(usuario: dict) -> str:
    for tentativa in (1, 2):
        r = api("POST", "/auth/login", {"username": usuario["username"], "password": usuario["password"], "totp": codigo_totp(usuario)})
        if r["status"] != 401 or tentativa == 2:
            break
        time.sleep(30 - (time.time() % 30) + 0.5)  # o passo do bootstrap/ultimo login ainda vale: espera o proximo
    return ok(r, 200)["token"]


def etag(r: dict) -> str:
    return r["headers"].get("etag", '"1"')  # sem ETag (ex.: 404 de outra organizacao) o pedido segue e o SERVER decide


def novo_usuario(st: dict, chave: str, username: str, nome: str) -> dict:
    u = {"username": username, "password": secrets.token_urlsafe(24), "totp": base64.b32encode(secrets.token_bytes(20)).decode(), "nome": nome}
    st.setdefault("users", {})[chave] = u
    return u


def publicar_modelos(st: dict) -> dict[str, str]:
    """`tarantula-server models publish` (console de recuperacao) e leitura de volta por `models list --json`."""
    arquivos = {"models": (None, 0o755)}
    for nome, caminho in MODELOS.items():
        dados = modelo_escrita_e2e() if caminho is None else caminho.read_bytes().replace(b"\r\n", b"\n")
        arquivos[f"models/{nome}.json"] = (dados, 0o644)
    put_volume(VOLS["srv"], arquivos)
    hashes = {}
    for nome in MODELOS:
        r = um_tiro("tarantula-server", "models", "publish", f"/srv/models/{nome}.json", volumes=[(VOLS["srv"], "/srv")])
        msg(f"modelo {nome}: {r.stdout.strip()}")
    r = um_tiro("tarantula-server", "models", "list", "--json")
    for m in json.loads(r.stdout):
        hashes[m["model_id"]] = m["model_sha256"]
    faltam = [n for n in MODELOS if n not in hashes]
    if faltam:
        raise RuntimeError(f"modelos nao publicados: {faltam}")
    return {n: hashes[n] for n in MODELOS}


def chave_de_host(persona: str) -> tuple[str, str]:
    r = pm("exec", f"tarantula-sim-{persona}", "sh", "-c", "cat /etc/ssh/ssh_host_ed25519_key.pub")
    return fingerprint_ssh(r.stdout.strip())


def semear_ativo(st: dict, admin: str, chave: str) -> None:
    sd, org = st["seed"], st["seed"]["org"]
    persona, hostname, modelo, _papel = ATIVOS[chave]
    ip = ip_persona(f"tarantula-sim-{persona}")
    sec = segredo_persona(persona)
    ativo = ok(api("POST", f"/organizations/{org}/assets", {
        "hostname": hostname, "display_name": f"{hostname} (persona de laboratorio)", "management_ip": ip, "vendor": "Laboratorio",
        "platform": persona, "status": "active", "tags": ["e2e-lab"]}, token=admin), 201)
    cred = ok(api("POST", f"/organizations/{org}/credentials", {
        "name": f"cred-{persona}", "type": "ssh_password", "username": sec["TSIM_USER"], "secret": {"password": sec["TSIM_PASSWORD"]}},
        token=admin), 201)
    if chave != "pty":  # a credencial de leitura do terminal NAO pode ser a de coleta/mudanca (`credential_not_disjoint`)
        ok(api("POST", f"/organizations/{org}/assets/{ativo['id']}/credentials", {"credential_id": cred["id"], "priority": 1}, token=admin), 201)
    algo, fp = chave_de_host(persona)
    ok(api("POST", f"/organizations/{org}/assets/{ativo['id']}/host-keys", {"algorithm": algo, "fingerprint": fp}, token=admin), 200, 201)
    item = ok(api("GET", f"/organizations/{org}/assets/{ativo['id']}/host-keys", token=admin), 200)["data"][0]
    ok(api("PATCH", f"/organizations/{org}/assets/{ativo['id']}/host-keys/{item['id']}", {"state": "approved"}, token=admin,
           if_match=f'"{item.get("revision", 1)}"'), 200)
    # Cobertura: o SERVER so atribui um job a um ativo que o AGENT cobre por uma agenda de status (migracao 0161).
    now = int(time.time())
    ok(api("POST", f"/organizations/{org}/status-schedules", {
        "agent_instance_id": st["agent_instance_id"], "asset_id": ativo["id"], "port": 22, "interval_seconds": 30,
        "next_due_at_unix_seconds": now, "expires_at_unix_seconds": now + 7 * 86400, "timeout_millis": 3000}, token=admin), 201)
    sd.setdefault("ativos", {})[chave] = {"id": ativo["id"], "ip": ip, "hostname": hostname, "credential_id": cred["id"], "persona": persona,
                                          "hostkey": fp, "modelo": modelo}
    salvar(st)


def politica_e_grants(st: dict, admin: str) -> None:
    """Politica de entrega de credencial (copia local no AGENT) e grants do operador (DEC-126 #4: grant para todos os papeis)."""
    sd, org = st["seed"], st["seed"]["org"]
    pol = api("GET", f"/organizations/{org}/credential-policy", token=admin)
    ok(api("PUT", f"/organizations/{org}/credential-policy", {"local_copy_allowed": True}, token=admin, if_match=etag(pol)), 200)
    sd["grants"] = {}
    for cap in ("collection.run", "terminal.open", "change.apply"):
        g = ok(api("POST", f"/organizations/{org}/operator-grants", {
            "user_id": st["users"]["operador"]["id"], "capability": cap, "scope": {"kind": "organization"},
            "valid_until_unix_seconds": int(time.time()) + 6 * 3600, "reason": "laboratorio E2E"}, token=admin), 201)
        sd["grants"][cap] = g["id"]
    salvar(st)


def semear_base(st: dict) -> None:
    """Organizacoes, usuarios, vinculos, URL publica e modelos (antes do AGENT: ele precisa do id da organizacao)."""
    sd: dict = st.setdefault("seed", {})
    admin = entrar(st["admin"])
    # URL publica da instancia = o Origin que o terminal aceita
    inst = api("GET", "/instance", token=admin)
    ok(api("PATCH", "/instance", {"public_url": ORIGIN_URL}, token=admin, if_match=etag(inst)), 200)

    # organizacoes
    sd["org"] = ok(api("POST", "/organizations", {"name": "E2E Lab Alfa"}, token=admin), 201)["id"]
    sd["org_b"] = ok(api("POST", "/organizations", {"name": "E2E Lab Beta"}, token=admin), 201)["id"]

    # usuarios e vinculos: operador (com grants), semgrant (operador sem grant), operador da outra organizacao
    for chave, username, nome, org in (("operador", "e2e.operador", "Operador E2E", "org"), ("semgrant", "e2e.semgrant", "Operador sem grant", "org"),
                                       ("operador_b", "e2e.operador-b", "Operador da Beta", "org_b")):
        u = novo_usuario(st, chave, username, nome)
        corpo = {"username": username, "display_name": nome, "password": u["password"], "totp_secret_base32": u["totp"],
                 "totp_code": totp(u["totp"]), "is_global_administrator": False}
        u["id"] = ok(api("POST", "/users", corpo, token=admin), 201)["id"]
        ok(api("POST", f"/organizations/{sd[org]}/memberships", {"username": username, "role": "operator"}, token=admin), 201)
    salvar(st)

    # modelos
    sd["modelos"] = publicar_modelos(st)

    msg("semeadura base: organizacoes, usuarios, vinculos, URL publica e modelos publicados")


def semear_ativos(st: dict) -> None:
    """Ativos apontando para as personas, credenciais, chaves de host aprovadas, cobertura do AGENT, politica e grants (depois do AGENT)."""
    admin = entrar(st["admin"])
    st["seed"]["ativos"] = {}
    for chave in ATIVOS:
        semear_ativo(st, admin, chave)
    politica_e_grants(st, admin)
    msg("semeadura de ativos: " + ", ".join(ATIVOS))
