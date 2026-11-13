"""Cenario 5: backup coordenado, verificacao do pacote, restauracao num banco novo, cerca (`held`), `backup reconcile` interativo e o AGENT
reconectando ao SERVER restaurado. O que a ferramenta `tarantula-server backup` precisa (pg_dump/pg_restore) vem da imagem do PostgreSQL;
o binario do SERVER entra por volume. O SERVER restaurado e um SEGUNDO contêiner (`tarantula_e2elab_server2`) sobre o banco restaurado."""
from __future__ import annotations

import json
import re
import time

from lab_agent import aguardar_online, agente
from lab_core import AGENT, E_EXEC, E_FALHA, IMG, IMG_PG, IMG_SIM, LOCAL, P, PG, POD, SRV, VOLS, esperar, existe, msg, pm, put_volume, so_nosso
from lab_infra import api, env_servidor, um_tiro, url_db
from lab_scen import Cenario, coletar, curto, ctx, linhas_json, logs_container
from lab_scen2 import cancelar_abertas, previa
from lab_seed import codigo_totp, entrar

SRV2 = P + "server2"
BIN = "/srv/bin/tarantula-server"
RESTAURADO = "tarantula_restored"
AQUI = __import__("pathlib").Path(__file__).resolve().parent


def super_url(st: dict, banco: str) -> str:
    return f"postgres://postgres:{st['pw']['pg']}@127.0.0.1:5432/{banco}"


def ferramenta(st: dict, *args, env: dict | None = None, entrada=None, check=False, timeout=900):
    """`tarantula-server <args>` dentro da imagem do PostgreSQL (tem pg_dump/pg_restore), no pod, com o ambiente do SERVER."""
    extra = [a for k, v in (env or {}).items() for a in ("-e", f"{k}={v}")]
    return pm("run", "--rm", "-i", "--pull=never", "--pod", POD, "--env-file", str(LOCAL / "server.env"), "-v", f"{so_nosso(VOLS['srv'])}:/srv",
              *extra, "--entrypoint", BIN, IMG_PG, *args, entrada=entrada, check=check, timeout=timeout)


def json_da_saida(r) -> dict:
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


def psql(st: dict, banco: str, sql: str):
    return pm("exec", "-i", PG, "psql", "-U", "postgres", "-d", banco, "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A", entrada=sql, check=False)


def segundo_servidor(st: dict, banco: str, artefatos: str):
    """SERVER sobre o banco restaurado: mesmas chaves e mesma PKI (as chaves nunca entram no pacote), outro banco e outro diretorio de artefatos."""
    env = env_servidor(st)
    env["TARANTULA_DATABASE_URL"] = url_db(st, "app").replace(":5432/tarantula", f":5432/{banco}")
    env["TARANTULA_RECOVERY_DATABASE_URL"] = url_db(st, "console").replace(":5432/tarantula", f":5432/{banco}")
    env["TARANTULA_ARTIFACT_DIR"] = artefatos
    arq = LOCAL / "server2.env"
    arq.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    if existe("container", SRV2):
        pm("rm", "-f", "-t", "2", so_nosso(SRV2))
    pm("run", "-d", "--name", SRV2, "--pod", POD, "--pull=never", "--env-file", str(arq), "-v", f"{so_nosso(VOLS['srv'])}:/srv", IMG,
       "tarantula-server", "serve")
    return env


def cenario5(st: dict) -> Cenario:
    c5 = Cenario(5, "Backup coordenado, verificacao, restauracao em banco novo, cerca (held), reconcile e o AGENT reconectando")
    c = ctx(st)
    org = c["org"]
    adm_u, opu = st["admin"], st["users"]["operador"]
    adm = entrar(adm_u)
    orgs_antes = sorted(o["name"] for o in api("GET", "/organizations", token=adm)["json"]["data"])
    versoes_antes = len(api("GET", f"/organizations/{org}/assets/{c['ativos']['escrita']['id']}/versions", token=adm)["json"]["data"])
    put_volume(VOLS["srv"], {"bin": (None, 0o755), "bin/tarantula-server": ((LOCAL / "bin" / "tarantula-server").read_bytes(), 0o755),
                            "lab": (None, 0o755), "lab/pty_drive.py": ((AQUI / "pty_drive.py").read_bytes().replace(b"\r\n", b"\n"), 0o644),
                            "backup": (None, 0o700)})
    dono = {"TARANTULA_BACKUP_DATABASE_URL": super_url(st, "tarantula")}
    pm("run", "--rm", "--pod", POD, "--pull=never", "-v", f"{so_nosso(VOLS['srv'])}:/srv", "--entrypoint", "rm", IMG_PG, "-rf", "/srv/backup/pkg", check=False)

    # --- backup e verificacao -------------------------------------------------------------------------------------------
    r = ferramenta(st, "backup", "create", "--out", "/srv/backup/pkg", "--artifacts", "/srv/artifacts", env=dono)
    info = json_da_saida(r)
    pin = info.get("manifest_sha256") or info.get("pin") or ""
    c5.v("positivo", "`backup create` (pg_dump custom + artefatos + manifesto SHA-256) conclui e devolve o pin", r.returncode == 0 and len(pin) == 64,
         f"exit={r.returncode} saida={json.dumps({k: v for k, v in info.items() if k != 'files'})[:300]}")
    r = ferramenta(st, "backup", "verify", "/srv/backup/pkg", "--expect-manifest-sha256", pin)
    c5.v("positivo", "`backup verify` com o pin guardado fora do pacote confere", r.returncode == 0, f"exit={r.returncode} {r.stdout.strip()[:200]}")
    r = ferramenta(st, "backup", "verify", "/srv/backup/pkg", "--expect-manifest-sha256", "0" * 64)
    c5.v("negativo", "pin ERRADO: o pacote e recusado", r.returncode != 0, f"exit={r.returncode} {(r.stderr or r.stdout).strip()[:160]}")

    # --- trabalho depois do backup (nao pode voltar) -----------------------------------------------------------------------
    marcador = f"E2E Lab Pos-Backup {int(time.time())}"
    api("POST", "/organizations", {"name": marcador}, token=adm)
    cancelar_abertas(c, entrar(opu))

    # --- restauracao em banco VAZIO, com o SERVER original parado -------------------------------------------------------------
    t_stop = int(time.time() * 1000)
    pm("stop", "-t", "5", SRV)
    psql(st, "tarantula", f"DROP DATABASE IF EXISTS {RESTAURADO};")
    r = psql(st, "tarantula", f"CREATE DATABASE {RESTAURADO} OWNER tarantula_owner;")
    c5.v("positivo", "banco VAZIO novo criado para a restauracao", r.returncode == 0, f"exit={r.returncode}")
    pm("run", "--rm", "--pod", POD, "--pull=never", "-v", f"{so_nosso(VOLS['srv'])}:/srv", "--entrypoint", "rm", IMG_PG, "-rf", "/srv/restored-artifacts", check=False)
    restore = {"TARANTULA_RESTORE_DATABASE_URL": super_url(st, RESTAURADO)}
    r = ferramenta(st, "backup", "restore", "/srv/backup/pkg", "--artifacts-to", "/srv/restored-artifacts", "--expect-manifest-sha256", pin, env=restore)
    rest = json_da_saida(r)
    c5.v("positivo", "`backup restore` no banco vazio conclui", r.returncode == 0, f"exit={r.returncode} {json.dumps(rest)[:240] or (r.stderr or '')[:200]}")
    r2 = ferramenta(st, "backup", "restore", "/srv/backup/pkg", "--artifacts-to", "/srv/restored-artifacts2", "--expect-manifest-sha256", pin, env=restore)
    c5.v("negativo", "restaurar de novo no banco que JA tem dados e recusado (nunca por cima de dado vivo)", r2.returncode != 0, f"exit={r2.returncode} {(r2.stderr or r2.stdout).strip()[:160]}")
    r = ferramenta(st, "backup", "check", "--restored", "--artifacts", "/srv/restored-artifacts", env=restore)
    c5.v("positivo", "`backup check --restored`: toda linha tem o arquivo que promete", r.returncode == 0, f"exit={r.returncode} {r.stdout.strip()[:200]}")
    app = {"TARANTULA_DATABASE_URL": url_db(st, "app").replace(":5432/tarantula", f":5432/{RESTAURADO}")}
    r = ferramenta(st, "backup", "status", env=app)
    c5.v("positivo", "`backup status`: o banco restaurado esta `held` (cerca)", "held" in r.stdout.lower(), f"exit={r.returncode} {r.stdout.strip()[:200]}")

    # --- SERVER sobre o banco restaurado: so API administrativa; o AGENT NAO reconecta ----------------------------------------------
    t0 = t_stop
    segundo_servidor(st, RESTAURADO, "/srv/restored-artifacts")
    esperar(lambda: api("GET", "/healthz/ready", base="")["status"] == 200, 120, "SERVER restaurado pronto", passo=2)
    adm2 = None
    try:
        adm2 = entrar(adm_u)
    except RuntimeError as e:
        c5.v("observacao", "login no SERVER restaurado", False, str(e))
    if adm2:
        orgs_depois = sorted(o["name"] for o in api("GET", "/organizations", token=adm2)["json"]["data"])
        c5.v("positivo", "o SERVER restaurado tem os dados DO BACKUP e NAO o que veio depois", orgs_depois == orgs_antes and marcador not in orgs_depois,
             f"no backup={len(orgs_antes)} organizacoes; restaurado={len(orgs_depois)}; marcador posterior ao backup presente? {marcador in orgs_depois}")
        grants = api("GET", f"/organizations/{org}/operator-grants", token=adm2)["json"]["data"]
        ativos = [g for g in grants if g.get("revoked_at_unix_seconds") is None and g["capability"] in ("change.apply", "terminal.open")]
        c5.v("positivo", "a cerca revogou as concessoes change.apply/terminal.open do backup (causa `restored`)", not ativos and any(g.get("revoked_cause") == "restored" for g in grants),
             f"ativas={len(ativos)} causas={sorted({g.get('revoked_cause') for g in grants if g.get('revoked_cause')})}")
        visto0 = (agente(st, adm2) or {}).get("presence", {}).get("last_seen_at_unix_seconds")
        time.sleep(45)
        ag = agente(st, adm2)
        visto1 = ag["presence"].get("last_seen_at_unix_seconds") if ag else None
        # TFIX 4: `presence` online/delayed aqui seria enganoso (o `last_seen_at` restaurado e do instante do backup, menos de 120 s
        # atras): o SERVER retido o deriva como `offline`. Alem disso, o `last_seen_at` nao avanca (o canal esta desligado).
        c5.v("positivo", "TFIX 4: com o banco `held` a presenca do AGENT e `offline` (nunca online/delayed herdado do backup)",
             bool(ag) and ag["presence"]["state"] == "offline", f"presence={ag['presence']['state'] if ag else None} last_seen={visto1}")
        c5.v("negativo", "com o banco `held` o canal de AGENTs fica desligado: o AGENT NAO fala com o SERVER (last_seen_at nao avanca)",
             visto0 is not None and visto0 == visto1, f"last_seen no inicio={visto0} 45 s depois={visto1} (valor herdado do backup)")
        ev = [e["event"] for e in linhas_json(logs_container(AGENT)) if e.get("ts_ms", 0) >= t0]
        c5.v("observacao", "o AGENT registra a indisponibilidade da sincronizacao enquanto isso", "sync_unavailable" in ev, f"eventos={sorted(set(e for e in ev if e != 'sync_completed'))[:5]}")
    # --- reconcile (console interativo, pseudoterminal) e reinicio ---------------------------------------------------------------
    env = env_servidor(st)
    env["TARANTULA_RECOVERY_DATABASE_URL"] = url_db(st, "console").replace(":5432/tarantula", f":5432/{RESTAURADO}")
    codigo = codigo_totp(adm_u)
    roteiro = [["Administrador global:", adm_u["username"]], ["Senha", adm_u["password"]], ["TOTP", codigo], ["LIBERAR", "LIBERAR"],
               ["Observa", "reconciliacao do laboratorio E2E"]]
    extra = [x for k, v in {**env, "PTY_SCRIPT": json.dumps(roteiro)}.items() for x in ("-e", f"{k}={v}")]
    pm("rm", "-f", "-t", "1", P + "pty", check=False)
    r = pm("run", "--rm", "--name", P + "pty", "--pod", POD, "--pull=never", "-v", f"{so_nosso(VOLS['srv'])}:/srv", *extra, "--entrypoint", "python3", IMG_SIM,
           "/srv/lab/pty_drive.py", BIN, "backup", "reconcile", check=False)
    saida = r.stdout
    for segredo in (adm_u["password"], adm_u["totp"], codigo):
        saida = saida.replace(segredo, "<oculto>")
    res = json.loads(saida) if saida.strip().startswith("{") else {"exit": r.returncode, "transcricao": saida[-400:]}
    c5.v("positivo", "`backup reconcile` (console interativo: login, senha, TOTP, LIBERAR, observacao) libera a cerca numa unica transacao",
         res.get("exit") == 0 and "reconciliada" in res.get("transcricao", ""), f"exit={res.get('exit')} fim={res.get('transcricao', '')[-150:]!r}")
    r = ferramenta(st, "backup", "status", env=app)
    c5.v("positivo", "`backup status` depois: liberado (`released`)", "released" in r.stdout.lower() or "reconciled" in r.stdout.lower(), " ".join(r.stdout.split())[:200])
    t1 = int(time.time() * 1000)
    segundo_servidor(st, RESTAURADO, "/srv/restored-artifacts")  # reinicio: o canal dos AGENTs e os workers sobem
    esperar(lambda: api("GET", "/healthz/ready", base="")["status"] == 200, 120, "SERVER restaurado reiniciado", passo=2)
    admr = entrar(adm_u)
    ag = esperar(lambda: (lambda x: x if x and (x["presence"].get("last_seen_at_unix_seconds") or 0) >= t1 // 1000 else None)(agente(st, admr)), 240,
                 "AGENT visto pelo SERVER restaurado depois do reinicio", passo=5)
    c5.v("positivo", "SERVER restaurado e liberado: o AGENT RECONECTA (mTLS com a mesma PKI): `last_seen_at` volta a avancar",
         ag["presence"]["state"] == "online" and ag["presence"]["last_seen_at_unix_seconds"] >= t1 // 1000,
         f"presence={ag['presence']['state']} last_seen={ag['presence']['last_seen_at_unix_seconds']} (reinicio em {t1 // 1000}) identidade={ag['identity_status']} vinculo={ag['binding_status']}")
    def evs():
        return [e["event"] for e in linhas_json(logs_container(AGENT)) if e.get("ts_ms", 0) >= t1]
    try:
        esperar(lambda: "sync_restored" in evs() or "sync_completed" in evs(), 90, "evento de sincronizacao do AGENT", passo=3)
    except RuntimeError:
        pass
    ev = evs()
    c5.v("positivo", "o AGENT registra a sincronizacao restaurada", "sync_restored" in ev or "sync_completed" in ev, f"eventos={sorted(set(ev))[:5]}")
    opt = entrar(opu)
    rg = api("POST", f"/organizations/{org}/collections", {"model_sha256": c["modelos"]["mikrotik.routeros"], "flow": "running_config", "asset_id": c["ativos"]["mikrotik"]["id"]}, token=opt)
    c5.v("positivo", "pelo SERVER restaurado, com o AGENT real e a persona, uma coleta nova e aceita", rg["status"] == 202, curto(rg))
    if rg["status"] == 202:
        jobr = esperar(lambda: (lambda x: x if x["state"] in ("completed", "failed", "uncertain", "cancelled") else None)(
            api("GET", f"/organizations/{org}/collections/{rg['json']['id']}", token=opt)["json"]["jobs"][0]), 240, "coleta no SERVER restaurado", passo=3)
        c5.v("positivo", "...e conclui", jobr["state"] == "completed", f"state={jobr['state']} falha={jobr.get('failure_code')}")
    rp = previa(c, opt, 124)
    c5.v("negativo", "a concessao change.apply foi revogada pela restauracao: o operador nao tem mais previa de escrita", rp["status"] == 403, curto(rp))
    # volta ao SERVER original (banco original, com o que veio depois do backup)
    pm("rm", "-f", "-t", "2", so_nosso(SRV2))
    t2 = int(time.time())
    pm("start", SRV)
    esperar(lambda: api("GET", "/healthz/ready", base="")["status"] == 200, 120, "SERVER original de volta", passo=2)
    admo = entrar(adm_u)
    esperar(lambda: (lambda x: x if x and (x["presence"].get("last_seen_at_unix_seconds") or 0) >= t2 else None)(agente(st, admo)), 240, "AGENT de volta ao SERVER original", passo=5)
    orgs_orig = [o["name"] for o in api("GET", "/organizations", token=admo)["json"]["data"]]
    c5.v("observacao", "o SERVER original (banco original) segue com o que veio depois do backup: a restauracao foi num banco NOVO", marcador in orgs_orig, f"marcador presente no original: {marcador in orgs_orig}")
    c5.estado = E_EXEC if c5.ok else E_FALHA
    return c5
