"""Seed sintético do laboratório visual (DEC-099). Idempotente: confere o que existe antes de criar.

Tudo passa pela API do SERVER como administrador global (mesmas regras de produção). Só duas coisas
usam SQL direto como dono do banco descartável, porque ainda não há caminho de API/agente no laboratório:
identidades/vínculos de AGENT sintéticos (ids e fingerprints inventados, sem certificado real) e o estado
observado dos ativos (que em produção vem de eventos do AGENT via mTLS).
Nomes, IPs (faixas RFC 5737) e domínios (.test) são fictícios.
"""
import hashlib
import sys
import time
import urllib.parse

from lablib import USERS, load_state, psql, totp, wait_next_step, http

state = load_state()
BASE = f"http://127.0.0.1:{state['ports']['server']}"
ORG_A = "Alfa Telecom (sintético)"
ORG_B = "Beta Redes (sintético)"

# (org, hostname, display, ip, vendor, platform, model, os, site, rack, role, environment, criticality, status, observado, há quantos min, tags)
ASSETS = [
    (ORG_A, "rtr-core-01.alfa.test", "Roteador de núcleo 01", "192.0.2.11", "Cisco", "IOS XR", "ASR 9001", "7.9.2", "POP Centro", "R01", "core", "producao", "alta", "active", "reachable", 2, ["core", "mpls"]),
    (ORG_A, "rtr-core-02.alfa.test", "Roteador de núcleo 02", "192.0.2.12", "Juniper", "Junos", "MX204", "23.2R1", "POP Centro", "R01", "core", "producao", "alta", "active", "degraded", 4, ["core", "mpls"]),
    (ORG_A, "sw-dist-01.alfa.test", "Switch de distribuição 01", "192.0.2.21", "Huawei", "VRP", "CloudEngine S6730", "V200R022", "POP Centro", "R03", "distribuicao", "producao", "media", "active", "reachable", 1, ["l3"]),
    (ORG_A, "sw-acc-sp-12.alfa.test", "Switch de acesso SP-12", "198.51.100.12", "Aruba", "AOS-CX", "6300M", "10.12", "Escritório São Paulo", "R07", "acesso", "producao", "baixa", "active", "unreachable", 18, ["acesso"]),
    (ORG_A, "fw-borda-01.alfa.test", "Firewall de borda 01", "192.0.2.31", "Fortinet", "FortiOS", "FortiGate 200F", "7.4.3", "POP Centro", "R02", "seguranca", "producao", "alta", "active", "auth_failed", 6, ["borda", "firewall"]),
    (ORG_A, "olt-pop-03.alfa.test", "OLT POP 03", "198.51.100.33", "Huawei", "VRP", "MA5800-X7", "R018", "POP Norte", "R05", "acesso", "producao", "media", "maintenance", "collection_failed", 35, ["gpon", "janela-manutencao"]),
    (ORG_A, "rtr-pe-07.alfa.test", "Roteador PE 07 (planejado)", None, "MikroTik", "RouterOS", "CCR2216", None, "POP Sul", None, "pe", "homologacao", "media", "planned", "unknown", None, ["novo"]),
    (ORG_A, "sw-legado-04.alfa.test", "Switch legado 04", "198.51.100.44", "Cisco", "IOS", "Catalyst 2960", "15.0", "Escritório São Paulo", "R09", "acesso", "producao", "baixa", "decommissioning", "unreachable", 240, ["legado"]),
    (ORG_B, "rtr-borda-01.beta.test", "Roteador de borda 01", "203.0.113.11", "MikroTik", "RouterOS", "CCR2004", "7.14", "Matriz", "R01", "borda", "producao", "alta", "active", "reachable", 3, ["borda"]),
    (ORG_B, "sw-core-01.beta.test", "Switch de núcleo 01", "203.0.113.21", "Dell", "OS10", "N3248", "10.5.5", "Matriz", "R01", "core", "producao", "alta", "active", "reachable", 1, ["core"]),
    (ORG_B, "ap-ctrl-01.beta.test", "Controladora Wi-Fi 01", "203.0.113.31", "Ubiquiti", "UniFi", "UCK-G2", "8.1", "Matriz", None, "wireless", "producao", "media", "active", "collection_failed", 12, ["wifi"]),
    (ORG_B, "fw-sede-01.beta.test", "Firewall da sede 01", "203.0.113.41", "Fortinet", "FortiOS", "FortiGate 60F", "7.2.8", "Matriz", "R02", "seguranca", "producao", "alta", "maintenance", "degraded", 9, ["firewall"]),
    (ORG_B, "rtr-filial-02.beta.test", "Roteador filial 02 (desativado)", "203.0.113.52", "Cisco", "IOS XE", "ISR 4331", "17.6", "Filial 02", None, "borda", "producao", "baixa", "decommissioned", "unknown", None, ["filial"]),
]

# organização -> [(slug, papel, revogar?)]
MEMBERSHIPS = {
    ORG_A: [("orgadmin", "organization_administrator", False), ("operador", "operator", False),
            ("leitor", "reader", False), ("suspenso", "reader", False), ("exmembro", "reader", True)],
    ORG_B: [("orgadmin-b", "organization_administrator", False), ("operador", "operator", False),
            ("orgadmin", "reader", False)],
}

# Agents sintéticos: (apelido, organizações vinculadas). Ids e fingerprints são derivados de texto fixo.
AGENTS = [("agent-alfa-01", [ORG_A]), ("agent-beta-01", [ORG_B]), ("agent-compartilhado", [ORG_A, ORG_B])]


def idem(text):
    """Chave de idempotência ASCII estável (o SERVER só aceita caracteres gráficos ASCII)."""
    return "lab-seed-" + hashlib.sha256(text.encode()).hexdigest()[:40]


def must(result, expected=(200, 201), what=""):
    status, payload, headers = result
    if status not in expected:
        detail = (payload or {}).get("detail", "") if isinstance(payload, dict) else ""
        sys.exit(f"seed: {what} falhou (HTTP {status}) {detail}")
    return payload, headers


def api(method, path, body=None, headers=None, token=None):
    return http(method, BASE + path, body, headers, token)


def login(user):
    for attempt in (1, 2):
        status, payload, _ = api("POST", "/api/v1/auth/login", {
            "username": user["username"], "password": user["password"], "totp": totp(user["totp_base32"])})
        if status == 200:
            return payload["token"]
        if attempt == 1 and status == 401:  # passo TOTP do bootstrap ainda não expirou
            wait_next_step()
    sys.exit(f"seed: login do administrador falhou (HTTP {status})")


def wait_ready():
    for _ in range(60):
        try:
            if http("GET", BASE + "/healthz/ready")[0] == 200:
                return
        except OSError:
            pass
        time.sleep(1)
    sys.exit("seed: SERVER não ficou pronto em 60 s")


def listing(token, path):
    payload, _ = must(api("GET", path + ("&" if "?" in path else "?") + "limit=100", token=token), what=f"GET {path}")
    return payload["data"]


def main():
    wait_ready()
    token = login(state["users"]["admin"])

    orgs = {o["name"]: o["id"] for o in listing(token, "/api/v1/organizations")}
    for name in (ORG_A, ORG_B):
        if name not in orgs:
            payload, _ = must(api("POST", "/api/v1/organizations", {"name": name},
                                  {"Idempotency-Key": idem(f"lab-seed-org-{name}")}, token), what=f"criar {name}")
            orgs[name] = payload["id"]

    accounts = {u["username"]: u for u in listing(token, "/api/v1/users")}
    for slug, username, display, is_admin, email in USERS:
        if is_admin or username in accounts:  # o administrador global já foi criado pelo bootstrap
            continue
        user = state["users"][slug]
        payload, _ = must(api("POST", "/api/v1/users", {
            "username": username, "email": email, "display_name": display, "password": user["password"],
            "totp_secret_base32": user["totp_base32"], "totp_code": totp(user["totp_base32"]),
            "is_global_administrator": False}, {"Idempotency-Key": idem(f"lab-seed-user-{username}")}, token),
            what=f"criar usuário {username}")
        accounts[username] = payload

    for org_name, entries in MEMBERSHIPS.items():
        org_id = orgs[org_name]
        existing = {m["username"]: m for m in listing(token, f"/api/v1/organizations/{org_id}/memberships")}
        for slug, role, revoke in entries:
            username = state["users"][slug]["username"]
            member = existing.get(username)
            if member is None:
                payload, _ = must(api("POST", f"/api/v1/organizations/{org_id}/memberships",
                                      {"username": username, "role": role},
                                      {"Idempotency-Key": idem(f"lab-seed-member-{org_id}-{username}")}, token),
                                  what=f"vincular {username}")
                member = payload
            if revoke and member["status"] != "revoked":
                must(api("PATCH", f"/api/v1/organizations/{org_id}/memberships/{member['user_id']}",
                         {"role": role, "status": "revoked"},
                         {"If-Match": f'"{member["revision"]}"', "Idempotency-Key": idem(f"lab-seed-revoke-{org_id}-{username}")},
                         token), what=f"revogar {username}")

    # Suspensão só depois dos vínculos (a API exige conta ativa para vincular).
    suspended = accounts[state["users"]["suspenso"]["username"]]
    if suspended["status"] != "suspended":
        must(api("PATCH", f"/api/v1/users/{suspended['id']}", {"status": "suspended"},
                 {"If-Match": f'"{suspended["revision"]}"', "Idempotency-Key": idem("lab-seed-suspend-suspenso")}, token),
             what="suspender conta")

    # Sites antes dos ativos: o SERVER resolve `site` pelo nome de um site existente (400 `unknown_site` senão).
    for org_name in (ORG_A, ORG_B):
        have_sites = {x["name"] for x in listing(token, f"/api/v1/organizations/{orgs[org_name]}/sites")}
        for site_name in sorted({row[8] for row in ASSETS if row[0] == org_name and row[8]}):
            if site_name not in have_sites:
                must(api("POST", f"/api/v1/organizations/{orgs[org_name]}/sites", {"name": site_name},
                         {"Idempotency-Key": idem(f"lab-seed-site-{orgs[org_name]}-{site_name}")}, token),
                     what=f"criar site {site_name}")

    asset_ids = {}
    for org_name in (ORG_A, ORG_B):
        existing = {a["hostname"]: a["id"] for a in listing(token, f"/api/v1/organizations/{orgs[org_name]}/assets")}
        for (org, host, display, ip, vendor, platform, model, os_version, site, rack, role, env, crit, status,
             _observed, _ago, tags) in ASSETS:
            if org != org_name:
                continue
            if host not in existing:
                payload, _ = must(api("POST", f"/api/v1/organizations/{orgs[org]}/assets", {
                    "hostname": host, "display_name": display, "management_ip": ip, "vendor": vendor,
                    "platform": platform, "model": model, "os_version": os_version, "site": site, "rack": rack,
                    "asset_role": role, "environment": env, "criticality": crit, "status": status, "tags": tags},
                    {"Idempotency-Key": idem(f"lab-seed-asset-{host}")}, token), what=f"criar ativo {host}")
                existing[host] = payload["id"]
            asset_ids[host] = existing[host]

    # SQL direto (banco descartável): AGENTs sintéticos e estado observado.
    org_lookup = "(SELECT id FROM tarantula.organizations WHERE name = '{}')"
    statements = ["SELECT set_config('tarantula.global_administrator','true',false);"]
    agent_ids = {}
    for nickname, org_names in AGENTS:
        agent_id = hashlib.sha256(f"lab-agent-{nickname}".encode()).digest()[:16]
        fingerprint = hashlib.sha256(f"lab-synthetic-fingerprint-{nickname}".encode()).hexdigest()
        agent_ids[nickname] = agent_id.hex()
        statements.append(
            "INSERT INTO tarantula.agent_identities(agent_instance_id, certificate_sha256, last_seen_at) "
            f"VALUES (decode('{agent_id.hex()}','hex'), decode('{fingerprint}','hex'), clock_timestamp() - interval '3 minutes') "
            "ON CONFLICT DO NOTHING;")
        for org_name in org_names:
            statements.append(
                "INSERT INTO tarantula.agent_organization_bindings(agent_instance_id, organization_id) "
                f"VALUES (decode('{agent_id.hex()}','hex'), {org_lookup.format(org_name)}) ON CONFLICT DO NOTHING;")
    for (org, host, *_rest) in ASSETS:
        observed, ago = _rest[-3], _rest[-2]
        if observed == "unknown" or ago is None:
            continue
        statements.append(
            f"UPDATE tarantula.assets SET observed_status = '{observed}', "
            f"observed_status_at = clock_timestamp() - interval '{ago} minutes' "
            f"WHERE hostname = '{host}' AND organization_id = {org_lookup.format(org)};")
    psql("\n".join(statements))

    # Agendas de status (API real): duas na organização Alfa.
    now = int(time.time())
    org_a = orgs[ORG_A]
    existing = listing(token, f"/api/v1/organizations/{org_a}/status-schedules")
    wanted = [("rtr-core-01.alfa.test", 22, 300), ("fw-borda-01.alfa.test", 443, 600)]
    for host, port, interval in wanted:
        if any(s.get("asset_id") == asset_ids[host] and s.get("port") == port for s in existing):
            continue
        must(api("POST", f"/api/v1/organizations/{org_a}/status-schedules", {
            "agent_instance_id": agent_ids["agent-alfa-01"], "asset_id": asset_ids[host], "port": port,
            "interval_seconds": interval, "next_due_at_unix_seconds": now + 300,
            "expires_at_unix_seconds": now + 30 * 86400, "timeout_millis": 2000},
            {"Idempotency-Key": idem(f"lab-seed-schedule-{host}-{port}")}, token), what=f"agenda {host}:{port}")

    api("POST", "/api/v1/auth/logout", token=token)
    print(f"seed concluído: 2 organizações, {len(USERS)} usuários, {len(ASSETS)} ativos, 2 agendas")


main()
