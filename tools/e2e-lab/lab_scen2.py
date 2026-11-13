"""Cenario 2: mudanca de escrita contra a persona `lab-write-ios` (grant, confirmacao humana com TOTP, autorizacao assinada
emitida pelo SERVER, entrega ao AGENT real, aplicacao, leitura de volta, auditoria) e as REJEICOES."""
from __future__ import annotations

import json
import time

from lab_core import AGENT, E_EXEC, E_FALHA, esperar, pm
from lab_infra import api
from lab_scen import Cenario, coletar, conteudo, curto, ctx, estado_persona, resetar_persona, versoes
from lab_seed import codigo_totp, entrar, etag, ok

FINAIS = ("completed", "failed", "refused", "uncertain", "cancelled", "rejected", "partial", "expired", "revoked", "closed")


def previa(c: dict, token: str, vlan: int) -> dict:
    a = c["ativos"]["escrita"]
    return api("POST", f"/organizations/{c['org']}/changes/preview",
               {"asset_id": a["id"], "steps": [{"action": "set_vlan", "params": {"id": str(vlan), "name": f"E2E-LAB-{vlan}"}}]}, token=token)


def esperar_mudanca(c: dict, token: str, cid: str, quanto=240) -> dict:
    def fim():
        j = api("GET", f"/organizations/{c['org']}/changes/{cid}", token=token)["json"]
        return j if j["state"] in FINAIS else None
    return esperar(fim, quanto, "estado final da mudanca", passo=2)


def criar(c: dict, token: str, pv: dict, motivo: str) -> dict:
    p = pv["json"]["preview"]
    return api("POST", f"/organizations/{c['org']}/changes", {"preview_id": p["id"], "digest": p["digest"], "reason": motivo}, token=token)


def confirmar(c: dict, token: str, user: dict, cid: str, digest: str, **extra) -> dict:
    g = api("GET", f"/organizations/{c['org']}/changes/{cid}", token=token)
    corpo = {"digest": digest, "reason": "laboratorio E2E: confirmacao humana", "totp_code": codigo_totp(user), **extra}
    return api("POST", f"/organizations/{c['org']}/changes/{cid}/confirm", corpo, token=token, if_match=etag(g))


def cancelar_abertas(c: dict, token: str) -> int:
    """Uma mudanca aberta segura o ativo (`asset_busy`): cancela as que sobraram de uma execucao anterior."""
    n = 0
    for ch in api("GET", f"/organizations/{c['org']}/changes", token=token)["json"]["data"]:
        if ch["state"] in ("requested", "authorized", "prepared"):
            g = api("GET", f"/organizations/{c['org']}/changes/{ch['id']}", token=token)
            api("POST", f"/organizations/{c['org']}/changes/{ch['id']}/cancel", None, token=token, if_match=etag(g))
            n += 1
    return n


def cenario2(st: dict) -> Cenario:
    c2 = Cenario(2, "Mudanca de escrita contra a persona lab-write-ios (grant, autorizacao assinada, confirmacao, aplicacao, leitura de volta, auditoria)")
    c = ctx(st)
    opu = st["users"]["operador"]
    op, semgrant, op_b, adm = entrar(opu), entrar(st["users"]["semgrant"]), entrar(st["users"]["operador_b"]), entrar(st["admin"])
    org, a = c["org"], c["ativos"]["escrita"]
    cancelar_abertas(c, op)
    resetar_persona(a["persona"])
    job, _ = coletar(st, op, "escrita")
    c2.v("positivo", "base: coleta da persona de escrita (versao e fato firmware)", job["state"] == "completed", json.dumps(job.get("result")))
    base_versoes = len(versoes(st, op, "escrita"))

    r = previa(c, semgrant, 121)
    c2.v("negativo", "SEM grant change.apply nem a previa e permitida", r["status"] == 403, curto(r))
    r = previa(c, op_b, 121)
    c2.v("negativo", "operador de OUTRA organizacao nao prevê mudanca neste ativo", r["status"] in (403, 404), curto(r))
    r = previa(c, op, 9999)
    bloq = (r.get("json") or {}).get("blocked")
    c2.v("negativo", "parametro fora do modelo (VLAN 9999) nao gera previa executavel", r["status"] >= 400 or bool(bloq) or not (r["json"] or {}).get("preview"),
         f"{curto(r)} blocked={bloq}")

    pv = previa(c, op, 121)
    p = (pv["json"] or {}).get("preview") or {}
    cmds = [s["commands"] for s in (pv["json"] or {}).get("steps", [])]
    c2.v("positivo", "previa com o grant: comandos renderizados pelo modelo publicado",
         pv["status"] == 200 and cmds == [["configure terminal", "vlan 121", "name E2E-LAB-121", "end"]], f"{curto(pv)} comandos={cmds} digest={str(p.get('digest'))[:16]}")
    ch = criar(c, op, pv, "laboratorio E2E: VLAN 121")
    c2.v("positivo", "mudanca criada (requested)", ch["status"] == 201, curto(ch))
    cid = ch["json"]["id"]
    r = confirmar(c, op_b, st["users"]["operador_b"], cid, p["digest"])
    c2.v("negativo", "operador de OUTRA organizacao nao confirma a mudanca desta", r["status"] in (403, 404), curto(r))
    g = api("GET", f"/organizations/{org}/changes/{cid}", token=op)
    r = api("POST", f"/organizations/{org}/changes/{cid}/confirm", {"digest": p["digest"], "reason": "laboratorio E2E: sem TOTP"}, token=op, if_match=etag(g))
    c2.v("negativo", "confirmacao SEM o codigo TOTP do humano e recusada", r["status"] in (403, 428), curto(r))
    r = confirmar(c, op, opu, cid, "f" * 64)
    c2.v("negativo", "digest diferente do que foi previsto e recusado", r["status"] in (400, 409, 412, 422), curto(r))
    st_antes = estado_persona(a["persona"])

    t_confirma = time.time()
    r = confirmar(c, op, opu, cid, p["digest"])
    c2.v("positivo", "confirmacao humana (grant + TOTP): autorizacao emitida", r["status"] == 200 and r["json"].get("state") == "authorized",
         f"{curto(r)} state={(r['json'] or {}).get('state')} valida_ate-agora={int((r['json'] or {}).get('authorized_until_unix_seconds', 0) - t_confirma)}s")
    final = esperar_mudanca(c, op, cid)
    eventos = [(e["from"], e["to"]) for e in final["events"]]
    c2.v("positivo", "AGENT real aplicou: mudanca chega a `completed` pelo caminho authorized>prepared>started>verifying>completed",
         final["state"] == "completed" and [t for _, t in eventos][-4:] == ["prepared", "started", "verifying", "completed"],
         f"state={final['state']} eventos={[t for _, t in eventos]}")
    c2.v("observacao", "o estado da persona mudou entre antes e depois da aplicacao", estado_persona(a["persona"]) != st_antes,
         f"antes={st_antes} depois={estado_persona(a['persona'])}")
    depois = json.loads(estado_persona(a["persona"]) or "{}")
    c2.v("positivo", "leitura INDEPENDENTE no equipamento (estado da persona): VLAN 121 com o nome pedido", depois.get("vlans", {}).get("121") == "E2E-LAB-121",
         json.dumps(depois))
    job, _ = coletar(st, op, "escrita")
    vs = versoes(st, op, "escrita")
    texto = conteudo(st, op, "escrita", (job.get("result") or {}).get("version_id") or "")
    c2.v("positivo", "leitura de volta: a versao corrente (gravada pela verificacao pos-aplicacao e confirmada por nova coleta identica) contem a VLAN", len(vs) > base_versoes and "vlan 121" in texto and "E2E-LAB-121" in texto,
         f"versoes {base_versoes}->{len(vs)} outcome={(job.get('result') or {}).get('outcome')}")
    auths = api("GET", f"/organizations/{org}/write-authorizations", token=adm)["json"]["data"]
    mine = [x for x in auths if x["change_id"] == cid]
    c2.v("positivo", "autorizacao assinada: emitida pelo SERVER, uso unico (`used`), validade explicita de 15 min",
         len(mine) == 1 and mine[0]["state"] == "used" and mine[0]["valid_until_unix_seconds"] - mine[0]["issued_at_unix_seconds"] == 900,
         json.dumps({k: mine[0][k] for k in ("state", "origin", "issued_at_unix_seconds", "valid_until_unix_seconds")}) if mine else "ausente")
    ev = api("GET", f"/organizations/{org}/audit-events", token=adm)["json"]["data"]
    acoes = {e["action"] for e in ev}
    c2.v("positivo", "auditoria registra a mudanca concluida e a versao criada", {"change.completed", "config.version_created"} <= acoes, ", ".join(sorted(a for a in acoes if a.startswith("change")))[:200])
    g = api("GET", f"/organizations/{org}/changes/{cid}", token=op)
    r = api("POST", f"/organizations/{org}/changes/{cid}/confirm",
            {"digest": p["digest"], "reason": "laboratorio E2E: repeticao", "totp_code": codigo_totp(opu)}, token=op, if_match=etag(g))
    c2.v("negativo", "reconfirmar a mudanca ja concluida nao reaplica (autorizacao de uso unico)", r["status"] >= 400, curto(r))
    c2.v("negativo", "a persona nao mudou com a repeticao", json.loads(estado_persona(a["persona"]) or "{}") == depois, estado_persona(a["persona"]))

    # grant vencido: o MESMO operador sem grant ganha um grant curto; antes vale, depois do prazo nao
    sg = st["users"]["semgrant"]
    g = api("POST", f"/organizations/{org}/operator-grants", {"user_id": sg["id"], "capability": "change.apply", "scope": {"kind": "organization"},
            "valid_until_unix_seconds": int(time.time()) + 20, "reason": "laboratorio E2E: grant curto"}, token=adm)
    c2.v("positivo", "grant change.apply de 20 s concedido por OUTRO administrador", g["status"] == 201, curto(g))
    r = previa(c, semgrant, 122)
    c2.v("positivo", "controle: dentro da validade do grant a previa funciona", r["status"] == 200, curto(r))
    time.sleep(24)
    r = previa(c, semgrant, 122)
    c2.v("negativo", "grant VENCIDO: a previa volta a ser recusada", r["status"] == 403, curto(r))

    c2.notas.append("autorizacao VENCIDA entregue ao AGENT real: no cenario 4 (o teto minimo da politica de escrita offline e maior que 120 s "
                    "-- `out_of_range` -- e a janela online e fixa em 15 min, entao o ensaio usa o AGENT parado por mais que isso)")
    c2.estado = E_EXEC if c2.ok else E_FALHA
    return c2
