"""Cenarios 3 (terminal somente leitura pelo WebSocket), 4 (AGENT parado/religado, SERVER fora do ar e autorizacao vencida) e
5 (backup coordenado, restauracao e cerca). Ver `lab_scen.py` para o formato de evidencia."""
from __future__ import annotations

import json
import time

from lab_agent import aguardar_online, agente
from lab_core import AGENT, CLIENT, E_EXEC, E_FALHA, E_IMPED, ORIGIN_URL, SRV, esperar, msg, pm
from lab_infra import api, construir_imagem, iniciar_nts
from lab_scen import Cenario, coletar, curto, ctx, estado_persona, linhas_json, logs_container, resetar_persona, versoes
from lab_scen2 import cancelar_abertas, confirmar, criar, esperar_mudanca, previa
from lab_seed import codigo_totp, entrar, etag


def ws(plano: dict, timeout=180) -> dict:
    r = pm("exec", "-i", CLIENT, "python3", "/lab/ws_client.py", entrada=json.dumps(plano), timeout=timeout)
    return json.loads(r.stdout)


def resumo_eventos(res: dict, n=14) -> str:
    itens = []
    for e in res.get("events", [])[:n]:
        itens.append(f"{e['t']}s {e['kind']}" + (f" t={e['t_']}" if "t_" in e else "") + (f" t={e.get('t')}" if False else ""))
    return "; ".join(itens)


def cenario3(st: dict) -> Cenario:
    c3 = Cenario(3, "Terminal somente leitura pelo WebSocket contra a persona SSH com PTY (ticket no primeiro quadro, Origin da instancia)")
    c = ctx(st)
    org, a = c["org"], c["ativos"]["pty"]
    op, semgrant, adm = entrar(st["users"]["operador"]), entrar(st["users"]["semgrant"]), entrar(st["admin"])
    adm_u = st["admin"]
    g = api("GET", f"/organizations/{org}/assets/{a['id']}/terminal-credentials", token=adm)
    r = api("PUT", f"/organizations/{org}/assets/{a['id']}/terminal-credentials",
            {"credential_ids": [a["credential_id"]], "declaration": True, "totp_code": codigo_totp(adm_u)}, token=adm, if_match=etag(g))
    c3.v("positivo", "credencial de LEITURA do terminal declarada pelo administrador (TOTP)", r["status"] == 200, curto(r))
    g = api("GET", f"/organizations/{org}/terminal-settings", token=adm)
    r = api("PUT", f"/organizations/{org}/terminal-settings", {"recording_enabled": True, "totp_code": codigo_totp(adm_u)}, token=adm, if_match=etag(g))
    c3.v("positivo", "gravacao da saida do terminal ligada (TOTP)", r["status"] == 200, curto(r))
    av = api("GET", f"/organizations/{org}/assets/{a['id']}/terminal-availability", token=op)["json"]
    c3.v("positivo", "disponibilidade: AGENT online e leitura disponivel", av.get("agent_online") is True and av["read"].get("available") is True, json.dumps(av))

    corpo = {"mode": "read", "reason": "laboratorio E2E: conferir versao do equipamento", "transport": "ssh", "cols": 100, "rows": 30}
    r = api("POST", f"/organizations/{org}/assets/{a['id']}/terminal-sessions", corpo, token=semgrant)
    c3.v("negativo", "operador SEM grant terminal.open nao recebe ticket", r["status"] == 403 and "ticket" not in json.dumps(r["json"]), curto(r))
    r = api("POST", f"/organizations/{org}/assets/{a['id']}/terminal-sessions", {**corpo, "mode": "write"}, token=op)
    c3.v("negativo", "modo de ESCRITA do terminal e recusado em toda camada (DEC-137)", r["status"] in (400, 422), f"{curto(r)} {json.dumps(r['json'])[:140]}")

    def sessao():
        r = api("POST", f"/organizations/{org}/assets/{a['id']}/terminal-sessions", corpo, token=op)
        if r["status"] != 201:
            raise RuntimeError(f"sessao recusada: {curto(r)} {json.dumps(r['json'])[:200]}")
        return r["json"]

    s0 = sessao()
    res = ws({"origin": "https://evil.example.net", "steps": [], "expect_status": 403})
    c3.v("negativo", "aperto com Origin de OUTRA pagina e recusado (403) antes de qualquer quadro", res["handshake"]["status"] == 403, json.dumps(res["handshake"])[:200])
    res = ws({"steps": [], "expect_status": 403})
    c3.v("negativo", "aperto SEM Origin e recusado", res["handshake"]["status"] == 403, json.dumps(res["handshake"])[:200])
    res = ws({"origin": ORIGIN_URL, "steps": [{"send_text": {"t": "hello", "ticket": "0" * 64}}, {"expect_close": 8}]})
    c3.v("negativo", "ticket que ninguem emitiu nao abre sessao", not any(e.get("t") == "ready" for e in res["events"]) and res["handshake"]["status"] == 101,
         f"eventos={[(e['kind'], e.get('t_') or e.get('code') or e.get('t')) for e in res['events']][:6]}")

    # ACHADO: abrir NA HORA em que o ticket nasce falha com `time_unproven` (a janela de incerteza do relogio NTS do AGENT ainda
    # cobre o `not_before` da autorizacao; o AGENT so prova que o inicio passou com uma amostra NTS colhida DEPOIS dela).
    imediata = sessao()
    res = ws({"origin": ORIGIN_URL, "steps": [{"send_text": {"t": "hello", "ticket": imediata["ticket"]}}, {"expect_text": "ready", "timeout": 15}]})
    fim_i = [e.get("code") for e in res["events"] if e.get("t") == "end"]
    c3.v("observacao", "ACHADO: abrir o terminal no mesmo segundo em que o ticket nasce e recusado pelo AGENT (`time_unproven`)",
         "time_unproven" in fim_i, f"fim={fim_i}")
    # Mesmo esperando uma amostra NTS nova a recusa continua (a autorizacao so nasce NO `hello`, com `not_before` = `issued_at` =
    # esse segundo; o AGENT so tem amostras do PASSADO e o portao nao adia terminal).
    tardia = sessao()
    time.sleep(20)
    res = ws({"origin": ORIGIN_URL, "steps": [{"send_text": {"t": "hello", "ticket": tardia["ticket"]}}, {"expect_text": "ready", "timeout": 15}]})
    fim_t = [e.get("code") for e in res["events"] if e.get("t") == "end"]
    c3.v("observacao", "ACHADO: esperar 20 s (amostra NTS nova) antes do `hello` NAO resolve: continua `time_unproven`", "time_unproven" in fim_t, f"fim={fim_t}")
    # Ensaio com o relogio NTS do laboratorio ADIANTADO 20 s em relacao ao SERVER: o `not_before` fica provadamente no passado e o
    # terminal abre. NAO e correcao: mostra que a recusa vem de `not_before` no mesmo segundo da emissao, nao da rede nem do ticket.
    construir_imagem()
    iniciar_nts(20)
    time.sleep(45)
    sess = sessao()
    plano = {"origin": ORIGIN_URL, "steps": [
        {"send_text": {"t": "hello", "ticket": sess["ticket"]}}, {"expect_text": "ready", "timeout": 40},
        {"expect_output": ">", "timeout": 20}, {"send_input": "show version\r"}, {"expect_output": "Version", "timeout": 20},
        {"send_input": "exit\r"}, {"sleep": 2}, {"send_text": {"t": "close"}}, {"expect_close": 20}]}
    res = ws(plano)
    ev = res["events"]
    ready = next((e for e in ev if e["kind"] == "text" and e.get("t") == "ready"), None)
    c3.v("positivo", "WebSocket abre com Origin da instancia (101) e o ticket no PRIMEIRO quadro: `ready`", res["handshake"]["status"] == 101 and bool(ready),
         f"handshake={json.dumps(res['handshake'])} ready={json.dumps(ready)}")
    c3.v("positivo", "trafego bidirecional contra a persona: comando enviado, saida do equipamento recebida", res["ok"] and "Version" in res["output"] or "SIM-" in res["output"],
         f"saida(ultimos 160)={res['output'][-160:]!r}")
    fim = [e for e in ev if e["kind"] == "text" and e.get("t") == "end"]
    c3.v("positivo", "sessao encerrada ao fechar (quadro `end` ou fechamento da conexao)", bool(fim) or any(e["kind"] in ("eof", "close") for e in ev),
         json.dumps(fim[:1]) or "eof")
    res2 = ws({"origin": ORIGIN_URL, "steps": [{"send_text": {"t": "hello", "ticket": sess["ticket"]}}, {"expect_close": 10}]})
    ready2 = any(e["kind"] == "text" and e.get("t") == "ready" for e in res2["events"])
    c3.v("negativo", "o MESMO ticket reutilizado nao abre outra sessao (uso unico)", not ready2, f"eventos={[(e['kind'], e.get('t_') or e.get('code') or e.get('t')) for e in res2['events']][:5]}")
    time.sleep(3)
    s = api("GET", f"/organizations/{org}/terminal-sessions/{sess['id'] if 'id' in sess else sess.get('session_id')}", token=op)
    c3.v("positivo", "sessao registrada e fechada no SERVER", s["status"] == 200 and s["json"].get("state") in ("closed", "ended"), json.dumps(s["json"])[:260])
    sid = sess["id"] if "id" in sess else sess.get("session_id")
    g_op = api("GET", f"/organizations/{org}/terminal-sessions/{sid}/recording", token=op)
    c3.v("negativo", "o OPERADOR que abriu a sessao nao baixa a gravacao (so quem tem permissao de leitura de gravacao)", g_op["status"] == 403, curto(g_op))
    g_adm = api("GET", f"/organizations/{org}/terminal-sessions/{sid}/recording", token=adm)
    bruto = g_adm.get("text") or ""
    saida = b"".join(bytes.fromhex(json.loads(l)["output_hex"]) for l in bruto.splitlines() if l.strip().startswith("{") and "output_hex" in l).decode("utf-8", "replace")
    c3.v("positivo", "gravacao da SAIDA (cifrada em repouso, aberta pelo administrador) contem o que o equipamento mostrou",
         g_adm["status"] == 200 and ("Cisco" in saida or "SIM-IOS" in saida), f"{curto(g_adm)} saida_gravada={saida[:90]!r}")
    iniciar_nts(0)  # volta ao relogio exato; a ancora do AGENT (+20 s) suspende o tempo ate o relogio real alcanca-la
    time.sleep(60)
    job, _ = coletar(st, op, "mikrotik", espera=120)
    c3.v("positivo", "controle: com o relogio NTS exato de volta, o AGENT volta a ter hora confiavel (coleta conclui)", job["state"] == "completed", f"state={job['state']}")
    c3.estado = E_EXEC if c3.ok else E_FALHA
    return c3


# ------------------------------------------------------------------------------------------------------------------
# Cenario 4: AGENT parado e religado (com a autorizacao que vence enquanto ele esta fora) e SERVER fora do ar
# ------------------------------------------------------------------------------------------------------------------
def eventos_agente(desde_ms: int) -> list[dict]:
    return [e for e in linhas_json(logs_container(AGENT)) if e.get("ts_ms", 0) >= desde_ms]


def cenario4(st: dict) -> Cenario:
    c4 = Cenario(4, "AGENT parado/religado (coleta pendente e autorizacao de escrita que vence), SERVER fora do ar e retomada")
    c = ctx(st)
    org, a = c["org"], c["ativos"]["escrita"]
    opu = st["users"]["operador"]
    op, adm = entrar(opu), entrar(st["admin"])
    cancelar_abertas(c, op)
    antes_persona = json.loads(estado_persona(a["persona"]) or "{}")

    # --- A: AGENT parado ----------------------------------------------------------------------------------------------
    pv = previa(c, op, 123)
    ch = criar(c, op, pv, "laboratorio E2E: autorizacao que vence com o AGENT fora")
    cid = ch["json"]["id"]
    t_stop_ms = int(time.time() * 1000)
    pm("stop", "-t", "5", AGENT)
    r = confirmar(c, op, opu, cid, pv["json"]["preview"]["digest"])
    c4.v("observacao", "confirmacao feita segundos depois de parar o AGENT (presenca ainda dentro da janela de 120 s)", r["status"] in (200, 409, 503),
         f"{curto(r)} state={(r['json'] or {}).get('state')}")
    autorizada = r["status"] == 200
    valida_ate = (r["json"] or {}).get("authorized_until_unix_seconds", 0) if autorizada else 0
    r = api("POST", f"/organizations/{org}/collections", {"model_sha256": c["modelos"]["mikrotik.routeros"], "flow": "running_config", "asset_id": c["ativos"]["mikrotik"]["id"]}, token=op)
    cid_col = r["json"]["id"]
    time.sleep(25)
    j = api("GET", f"/organizations/{org}/collections/{cid_col}", token=op)["json"]["jobs"][0]
    c4.v("negativo", "com o AGENT parado o job de coleta NAO termina nem e dado como falho (fica pendente, sem resultado)",
         j["state"] in ("accepted", "dispatched") and j.get("result") is None, f"state={j['state']} waiting_reason={j.get('waiting_reason')}")

    def offline():
        ag = agente(st, adm)
        return ag if ag and ag["presence"]["state"] == "offline" else None
    ag = esperar(offline, 900, "presenca do AGENT chegar a `offline` (passa por `delayed`)", passo=5)
    j = api("GET", f"/organizations/{org}/collections/{cid_col}", token=op)["json"]["jobs"][0]
    c4.v("positivo", "o SERVER passa a ver o AGENT como offline e o job explica a espera", ag["presence"]["state"] == "offline" and j.get("waiting_reason") == "agent_offline",
         f"presence={ag['presence']['state']} waiting_reason={j.get('waiting_reason')}")
    if autorizada:
        quanto = max(0, valida_ate - int(time.time())) + 25
        msg(f"cenario 4: aguardando {quanto}s para a autorizacao de escrita (15 min, fixa online) vencer com o AGENT parado")
        time.sleep(quanto)
    t_start_ms = int(time.time() * 1000)
    pm("start", AGENT)
    aguardar_online(st, 150)
    op, adm = entrar(opu), entrar(st["admin"])
    job_col = esperar(lambda: (lambda x: x if x["state"] in TERMINAIS_JOB else None)(api("GET", f"/organizations/{org}/collections/{cid_col}", token=op)["json"]["jobs"][0]), 240, "job pendente concluir", passo=3)
    c4.v("positivo", "AGENT religado: o MESMO job pendente conclui (nada se perdeu, nada duplicou)", job_col["state"] == "completed", f"state={job_col['state']} result={json.dumps(job_col.get('result'))}")
    ev = eventos_agente(t_start_ms)
    nomes = [e["event"] for e in ev if e["event"] in ("agent_started", "time_trusted", "package_installed")]
    c4.v("positivo", "AGENT reiniciado: novo boot, hora confiavel recuperada (NTS) antes de operar", "agent_started" in nomes and "time_trusted" in nomes, f"eventos={nomes[:5]}")
    if autorizada:
        final = esperar_mudanca(c, op, cid, quanto=240)
        depois = json.loads(estado_persona(a["persona"]) or "{}")
        auth = [x for x in api("GET", f"/organizations/{org}/write-authorizations", token=adm)["json"]["data"] if x["change_id"] == cid]
        c4.v("negativo", "autorizacao VENCIDA com o AGENT fora: ao religar a mudanca NAO e aplicada e o equipamento fica intacto",
             final["state"] != "completed" and depois == antes_persona,
             f"change={final['state']} closed_code={final.get('closed_code')} code={final.get('code')} autorizacao={auth[0]['state'] if auth else None} persona_igual={depois == antes_persona}")
    else:
        c4.notas.append("a confirmacao com o AGENT parado foi recusada pelo SERVER (ver evidencia): a parte da autorizacao vencida nao foi exercitada")

    # --- B: SERVER fora do ar (o AGENT segue coletando status e guardando) -----------------------------------------------
    cancelar_abertas(c, op)
    t0 = int(time.time() * 1000)
    pm("stop", "-t", "5", SRV)
    time.sleep(75)
    fora = eventos_agente(t0)
    pm("start", SRV)
    esperar(lambda: api("GET", "/healthz/ready", base="")["status"] == 200, 120, "SERVER pronto", passo=2)
    time.sleep(40)
    depois_ev = eventos_agente(t0)
    nomes = [e["event"] for e in depois_ev if e["event"] in ("sync_unavailable", "sync_restored")]
    c4.v("positivo", "SERVER fora do ar: o AGENT registra `sync_unavailable` e continua vivo", any(e["event"] == "sync_unavailable" for e in fora),
         f"eventos={[e['event'] for e in fora if e['event'] != 'sync_completed'][:4]}")
    restaurado = [e for e in depois_ev if e["event"] == "sync_restored"]
    entregas = [e for e in depois_ev if e["event"] == "sync_completed" and e.get("attempted", 0) > 0 and e.get("confirmed", 0) > 0]
    c4.v("positivo", "SERVER de volta: sincronizacao retomada (`sync_restored`) e o que ficou guardado e confirmado (`attempted`/`confirmed`)",
         bool(restaurado) and bool(entregas), f"restored={len(restaurado)} entregas_confirmadas={[(e['attempted'], e['confirmed'], e['remaining']) for e in entregas[:3]]}")
    op = entrar(opu)
    job2, _ = coletar(st, op, "mikrotik", espera=180)
    c4.v("positivo", "depois da volta, um job novo completa normalmente", job2["state"] == "completed", f"state={job2['state']}")
    c4.estado = E_EXEC if c4.ok else E_FALHA
    return c4


TERMINAIS_JOB = ("completed", "failed", "uncertain", "cancelled")
