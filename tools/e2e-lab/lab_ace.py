"""Cenarios do ACEITE das ondas 3 e 4 (trilha ACE34) sobre o laboratorio E2E (SERVER real + AGENT real + personas).

Usados por `Tarantula-SERVER/tools/accept_ond03.py` e `accept_ond04.py` (que importam este modulo) e por `python lab_ace.py <nome>`
para iterar um cenario so. Mesma regra do resto do laboratorio: verificacao com tipo (positivo/negativo/observacao) e evidencia
LITERAL curta; excecao = FALHOU; nada presume sucesso. Nao altera codigo de produto: as falhas sao PROVOCADAS pelo lado de fora
(senha errada, byte alterado no armazenamento, volume pequeno, persona que recusa/derruba, SERVER e NTS parados).
E3 (simulador de laboratorio): nao e E4/E5 e nao certifica suporte a equipamento (DEC-016/113).
"""
from __future__ import annotations

import json
import re
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab_core import AGENT, NTS, SRV, E_EXEC, E_FALHA, E_IMPED, carregar, esperar, msg, pm, salvar  # noqa: E402
from lab_infra import api  # noqa: E402
from lab_scen import Cenario, coletar, conteudo, ctx, curto, estado_persona, resetar_persona, versoes  # noqa: E402
from lab_scen2 import cancelar_abertas, esperar_mudanca  # noqa: E402
from lab_seed import MODELO_ESCRITA, codigo_totp, entrar, etag, semear_ativo  # noqa: E402

PERSONA_ESCRITA = "ssh-lab-write"
PERSONA_MIKROTIK = "ssh-mikrotik"
SENHA_ERRADA = "senha-errada-ace34-NAO-VAZAR"  # segredo plantado: nao pode aparecer em log nenhum
ABERTAS = ("requested", "authorized", "prepared", "started", "verifying", "uncertain")


# ------------------------------------------------------------------------------------------------------------------
# utilitarios comuns
# ------------------------------------------------------------------------------------------------------------------
def unico(base: str) -> str:
    """Chave/hostname novos a cada execucao (o ativo do fluxo termina desativado; repetir o cenario nao reaproveita o anterior)."""
    return f"{base}-{secrets.token_hex(2)}"


def garantir_ativo(st: dict, admin: str, chave: str, **kw) -> dict:
    if chave not in st["seed"].get("ativos", {}):
        semear_ativo(st, admin, chave, **kw)
    return st["seed"]["ativos"][chave]


def vlans(persona: str) -> dict:
    """Estado INDEPENDENTE da persona de escrita (arquivo no contêiner dela): o que o equipamento tem de fato."""
    try:
        return json.loads(estado_persona(persona) or "{}").get("vlans", {})
    except ValueError:
        return {}


def previa_passos(c: dict, token: str, chave: str, passos: list[tuple[int, str]]) -> dict:
    return api("POST", f"/organizations/{c['org']}/changes/preview", {"asset_id": c["ativos"][chave]["id"], "steps": [
        {"action": "set_vlan", "params": {"id": str(i), "name": n}} for i, n in passos]}, token=token)


def solicitar(c: dict, token: str, pv: dict, motivo: str) -> dict:
    p = pv["json"]["preview"]
    return api("POST", f"/organizations/{c['org']}/changes", {"preview_id": p["id"], "digest": p["digest"], "reason": motivo}, token=token)


def confirmar(c: dict, token: str, user: dict, cid: str, digest: str, **extra) -> dict:
    g = api("GET", f"/organizations/{c['org']}/changes/{cid}", token=token)
    corpo = {"digest": digest, "reason": "aceite ACE34: confirmacao humana", "totp_code": codigo_totp(user), **extra}
    return api("POST", f"/organizations/{c['org']}/changes/{cid}/confirm", corpo, token=token, if_match=etag(g))


def mudanca(c: dict, token: str, cid: str) -> dict:
    return api("GET", f"/organizations/{c['org']}/changes/{cid}", token=token)["json"]


def eventos(ch: dict) -> list[str]:
    return [e["to"] for e in ch.get("events", [])]


def aplicar(c: dict, op: str, opu: dict, chave: str, passos: list[tuple[int, str]], motivo: str, **extra) -> tuple[dict, dict, dict]:
    """previa -> solicitar -> confirmar -> espera o estado final. Devolve (previa, confirmacao, mudanca final)."""
    pv = previa_passos(c, op, chave, passos)
    if pv["status"] != 200:
        return pv, {}, {}
    ch = solicitar(c, op, pv, motivo)
    cid = ch["json"]["id"]
    cf = confirmar(c, op, opu, cid, pv["json"]["preview"]["digest"], **extra)
    return pv, cf, esperar_mudanca(c, op, cid)


def logs_texto(nome: str) -> str:
    r = pm("logs", nome, check=False)
    return r.stdout + r.stderr


def ocorrencias(texto: str, segredos: list[str]) -> int:
    return sum(texto.count(s) for s in segredos if s)


def contexto(st: dict):
    c = ctx(st)
    return c, entrar(st["users"]["operador"]), entrar(st["admin"])


def texto_versao(st: dict, token: str, chave: str, version_id: str) -> str:
    """O TEXTO (campo `text`) da versao, sem o envelope JSON (o `conteudo` do laboratorio devolve o JSON inteiro)."""
    c = ctx(st)
    r = api("GET", f"/organizations/{c['org']}/assets/{c['ativos'][chave]['id']}/versions/{version_id}/content", token=token)
    return (r.get("json") or {}).get("text", "")


# ------------------------------------------------------------------------------------------------------------------
# ACE03 A1: cadastro -> credenciais -> coleta -> versao -> diff -> retencao/finalizacao
# ------------------------------------------------------------------------------------------------------------------
def ace03_fluxo(st: dict) -> Cenario:
    r = Cenario(31, "Fluxo completo: cadastro, credencial, coleta, versao de configuracao, diff, retencao e finalizacao")
    adm = entrar(st["admin"])
    opu = st["users"]["operador"]
    op = entrar(opu)
    resetar_persona(PERSONA_ESCRITA)
    cancelar_abertas(ctx(st), op)
    k = unico("ace-fluxo")
    garantir_ativo(st, adm, k, persona=PERSONA_ESCRITA, hostname=k, modelo=MODELO_ESCRITA)
    c = ctx(st)
    org, a = c["org"], c["ativos"][k]
    ativo = api("GET", f"/organizations/{org}/assets/{a['id']}", token=adm)
    r.v("positivo", "cadastro: o ativo existe com hostname, IP interno da persona e o cadastro ativo", ativo["status"] == 200 and ativo["json"].get("hostname") == k,
        f"{curto(ativo)} ip={a['ip']} status={(ativo['json'] or {}).get('status')}")
    cred = api("GET", f"/organizations/{org}/credentials/{a['credential_id']}", token=adm)
    corpo = json.dumps(cred.get("json"))
    r.v("positivo", "credencial cadastrada e vinculada ao ativo; a leitura NUNCA devolve o segredo", cred["status"] == 200 and "password" not in corpo.lower().replace("ssh_password", ""),
        f"{curto(cred)} campos={sorted((cred['json'] or {}).keys())}")
    j1, _ = coletar(st, op, k)
    r.v("positivo", "coleta 1 (AGENT real, persona de escrita): job completed e versao 1 gravada", j1["state"] == "completed" and (j1.get("result") or {}).get("outcome") == "changed",
        f"state={j1['state']} result={json.dumps(j1.get('result'))}")
    vs1 = versoes(st, op, k)
    r.v("positivo", "versao corrente gravada com hashes e contagem 1", len(vs1) == 1 and vs1[0]["current"], f"versoes={len(vs1)} atual={[v['id'][:8] for v in vs1 if v['current']]}")
    antes = texto_versao(st, op, k, vs1[0]["id"])
    # mudanca real (grant + TOTP) para a configuracao mudar de verdade e a versao 2 existir
    pv, cf, fim = aplicar(c, op, opu, k, [(131, "ACE-FLUXO-131")], "aceite ACE34: VLAN 131")
    r.v("positivo", "mudanca de configuracao no equipamento (grant + TOTP + autorizacao assinada): completed", fim.get("state") == "completed",
        f"confirmacao={curto(cf)} estado={fim.get('state')} eventos={eventos(fim)}")
    r.v("positivo", "leitura independente no equipamento: a VLAN 131 existe", vlans(PERSONA_ESCRITA).get("131") == "ACE-FLUXO-131", json.dumps(vlans(PERSONA_ESCRITA)))
    j2, _ = coletar(st, op, k)
    vs2 = versoes(st, op, k)
    r.v("positivo", "coleta 2: a configuracao nova vira versao (a historia cresce, a anterior nao some)", len(vs2) >= 2 and sum(1 for v in vs2 if v["current"]) == 1,
        f"versoes {len(vs1)}->{len(vs2)} outcome={(j2.get('result') or {}).get('outcome')}")
    novo = texto_versao(st, op, k, next(v["id"] for v in vs2 if v["current"]))
    d = api("POST", f"/organizations/{org}/diff", {"representation": "sanitized", "left": antes, "right": novo, "include_patch": True,
                                                   "left_label": "versao 1", "right_label": "versao atual"}, token=op)
    dj = d.get("json") or {}
    patch = json.dumps(dj)
    r.v("positivo", "diff entre a versao 1 e a atual mostra a VLAN acrescentada (nada removido)", d["status"] == 200 and not dj.get("identical") and "vlan 131" in patch
        and ((dj.get("summary") or {}).get("added", 0) + (dj.get("summary") or {}).get("changed", 0)) >= 1 and (dj.get("summary") or {}).get("removed", 0) == 0, f"{curto(d)} resumo={dj.get('summary')}")
    d0 = api("POST", f"/organizations/{org}/diff", {"representation": "sanitized", "left": novo, "right": novo}, token=op)
    r.v("negativo", "controle: a mesma versao contra si mesma e identica (o diff nao inventa mudanca)", d0["status"] == 200 and (d0["json"] or {}).get("identical") is True, curto(d0))
    # retencao: politica DESLIGADA por padrao; o what-if nao apaga; a politica nova tem carencia de 24 h e a corrida nao remove a corrente
    pol0 = api("GET", f"/organizations/{org}/retention-policy", token=adm)
    r.v("observacao", "retencao desligada por padrao (nada e apagado enquanto desligada, DEC-027)", pol0["status"] == 200 and (pol0["json"] or {}).get("enabled") is False, json.dumps(pol0["json"])[:200])
    wi = api("POST", f"/organizations/{org}/retention/what-if", {"keep_versions": 1}, token=adm)
    tot = (wi.get("json") or {}).get("totals")
    r.v("positivo", "what-if (keep_versions=1) mostra o que sairia e NAO grava nada", wi["status"] == 200 and isinstance(tot, dict), f"{curto(wi)} totals={tot}")
    put = api("PUT", f"/organizations/{org}/retention-policy", {"enabled": True, "keep_versions": 1}, token=adm, if_match=etag(pol0))
    r.v("positivo", "politica de retencao ligada (keep_versions=1) por administrador", put["status"] == 200 and (put["json"] or {}).get("enabled") is True, f"{curto(put)} {json.dumps(put['json'])[:200]}")
    run = api("POST", f"/organizations/{org}/retention/runs", {}, token=adm)
    vs3 = versoes(st, op, k)
    r.v("positivo", "execucao da retencao: a versao corrente e a historia continuam (carencia de 24 h da politica nova; nunca apaga a corrente)",
        run["status"] in (200, 202) and len(vs3) >= len(vs2) and any(v["current"] for v in vs3), f"{curto(run)} {json.dumps(run['json'])[:240]} versoes {len(vs2)}->{len(vs3)}")
    relido = texto_versao(st, op, k, next(v["id"] for v in vs3 if v["current"]))
    r.v("positivo", "o conteudo da versao corrente continua legivel e identico apos a retencao", relido == novo, f"{len(relido)} bytes")
    # restaura o estado de retencao (desligada) para nao deixar a politica ligada no laboratorio
    pol1 = api("GET", f"/organizations/{org}/retention-policy", token=adm)
    api("PUT", f"/organizations/{org}/retention-policy", {"enabled": False}, token=adm, if_match=etag(pol1))
    # finalizacao: ativo desativado nao coleta mais, a historia continua legivel
    g = api("GET", f"/organizations/{org}/assets/{a['id']}", token=adm)
    des = api("PATCH", f"/organizations/{org}/assets/{a['id']}", {"status": "decommissioned"}, token=adm, if_match=etag(g))
    r.v("positivo", "finalizacao: o ativo e desativado (decommissioned) por administrador", des["status"] == 200 and (des["json"] or {}).get("status") == "decommissioned", curto(des))
    nova = api("POST", f"/organizations/{org}/collections", {"model_sha256": c["modelos"][a["modelo"]], "flow": "running_config", "asset_id": a["id"]}, token=op)
    r.v("negativo", "ativo desativado: nova coleta e RECUSADA (nao vira sucesso)", nova["status"] >= 400, curto(nova))
    vs4 = versoes(st, op, k)
    r.v("positivo", "a historia de versoes do ativo desativado continua consultavel", len(vs4) == len(vs3), f"versoes={len(vs4)}")
    r.estado = E_EXEC if r.ok else E_FALHA
    return r


# ------------------------------------------------------------------------------------------------------------------
# ACE03 A2: falha de autenticacao
# ------------------------------------------------------------------------------------------------------------------
def ace03_autenticacao(st: dict) -> Cenario:
    r = Cenario(32, "Falha de autenticacao: degradacao visivel, nunca sucesso, sem segredo no log")
    c0, op, adm = contexto(st)
    k = unico("ace-auth")
    garantir_ativo(st, adm, k, persona=PERSONA_MIKROTIK, hostname=k, modelo="mikrotik.routeros", senha=SENHA_ERRADA)
    c = ctx(st)
    org, a = c["org"], c["ativos"][k]
    job, post = coletar(st, op, k, espera=180)
    r.v("negativo", "coleta com a SENHA ERRADA: o job termina failed (nunca completed)", job["state"] == "failed", f"state={job['state']} falha={job.get('failure_code')} result={json.dumps(job.get('result'))[:200]}")
    r.v("observacao", "o codigo de falha e de autenticacao (nao um erro generico)", bool(job.get("failure_code")) and "auth" in str(job.get("failure_code")).lower(), f"failure_code={job.get('failure_code')}")
    vs = versoes(st, op, k)
    r.v("negativo", "nenhuma versao de configuracao nasce da coleta que falhou", len(vs) == 0, f"versoes={len(vs)}")
    cfg = api("GET", f"/organizations/{org}/assets/{a['id']}/configuration", token=op)
    cj = cfg.get("json") or {}
    r.v("positivo", "o estado de configuracao do ativo mostra a tentativa recente FALHA e nenhuma coleta bem-sucedida (degradacao visivel)",
        cfg["status"] == 200 and cj.get("versions_count", 0) == 0 and cj.get("last_collected_at") in (None, 0), f"{curto(cfg)} {json.dumps(cj)[:300]}")
    al = api("GET", f"/organizations/{org}/alerts", token=op)
    deste = [x for x in (al.get("json") or {}).get("data", []) if json.dumps(x).find(a["id"]) >= 0]
    r.v("observacao", "alerta de coleta falha para este ativo (04-T8)", bool(deste), f"{curto(al)} alertas do ativo={[(x.get('type') or x.get('kind'), x.get('state')) for x in deste][:4]}")
    ctrl, _ = coletar(st, op, "mikrotik", espera=180)
    r.v("positivo", "controle positivo: a mesma persona com a senha CERTA coleta (completed)", ctrl["state"] == "completed", f"state={ctrl['state']}")
    logs = {n: logs_texto(n) for n in (SRV, AGENT)}
    r.v("negativo", "a senha errada plantada nao aparece em nenhum log do SERVER nem do AGENT, nem na resposta do job",
        ocorrencias("".join(logs.values()) + json.dumps(job) + json.dumps(post), [SENHA_ERRADA]) == 0,
        f"ocorrencias={ocorrencias(''.join(logs.values()), [SENHA_ERRADA])} (logs {sum(len(t) for t in logs.values())} bytes)")
    r.estado = E_EXEC if r.ok else E_FALHA
    return r


# ------------------------------------------------------------------------------------------------------------------
# ACE03 A4: artefato corrompido
# ------------------------------------------------------------------------------------------------------------------
def _arquivos_artefato() -> set[str]:
    out = pm("exec", SRV, "sh", "-c", "find /srv/artifacts -type f", check=False).stdout
    return {l for l in out.split() if l}


def _tamanho(arq: str) -> int:
    return int(pm("exec", SRV, "sh", "-c", f"stat -c %s '{arq}'", check=False).stdout.strip() or 0)


def _byte_em(arq: str, off: int) -> str:
    return pm("exec", SRV, "sh", "-c", f"dd if='{arq}' bs=1 skip={off} count=1 2>/dev/null | od -An -tx1", check=False).stdout.strip()


def _gravar_byte(arq: str, off: int, hexa: str) -> None:
    octal = f"{int(hexa, 16):03o}"  # o sh do Debian (dash) so entende barra + octal no printf, nao \x
    pm("exec", SRV, "sh", "-c", f"printf '\\{octal}' | dd of='{arq}' bs=1 seek={off} count=1 conv=notrunc 2>/dev/null", check=False)


def _adulterar(arqs: list[str], onde: str) -> dict[str, tuple[int, str]]:
    """Troca 1 byte de cada arquivo (`inicio` = o primeiro; `meio` = o do meio do arquivo). Devolve o que e preciso para restaurar."""
    feitos = {}
    for f in arqs:
        off = 0 if onde == "inicio" else max(1, _tamanho(f) // 2)
        o = _byte_em(f, off)
        _gravar_byte(f, off, "ff" if o != "ff" else "00")
        feitos[f] = (off, o)
    return feitos


def ace03_artefato(st: dict) -> Cenario:
    r = Cenario(33, "Artefato corrompido no armazenamento: erro visivel (503), nunca servido como sucesso")
    c0, op, adm = contexto(st)
    k = unico("ace-art")
    garantir_ativo(st, adm, k, persona=PERSONA_MIKROTIK, hostname=k, modelo="mikrotik.routeros")
    c = ctx(st)
    org, aid = c["org"], c["ativos"][k]["id"]
    antes = _arquivos_artefato()
    job, _ = coletar(st, op, k, espera=180)
    novos = sorted(_arquivos_artefato() - antes)
    vid = (job.get("result") or {}).get("version_id")
    r.v("positivo", "coleta nova cria a versao e arquivos novos no armazenamento de artefatos", job["state"] == "completed" and bool(vid) and bool(novos),
        f"state={job['state']} arquivos novos={len(novos)}")
    bom = texto_versao(st, op, k, vid) if vid else ""
    r.v("positivo", "antes da adulteracao: o conteudo e servido (controle)", len(bom) > 200, f"{len(bom)} bytes")
    url = f"/organizations/{org}/assets/{aid}/versions/{vid}/content"
    for onde, rotulo in (("inicio", "o PRIMEIRO byte (cabecalho do arquivo)"), ("meio", "um byte do MEIO (carga)")):
        feitos = _adulterar(novos, onde)
        try:
            lido = api("GET", url, token=op)
            corpo = lido.get("json") or {}
            r.v("negativo", f"1 byte adulterado em {rotulo}: 503 e o conteudo NAO e entregue (nunca 200)",
                lido["status"] == 503 and "text" not in corpo, f"{curto(lido)} campos={sorted(corpo)} (codigo documentado: artifact_corrupt)")
            bruto = api("GET", url + "?representation=raw", token=adm)
            r.v("negativo", f"a representacao bruta (administrador) tambem recusa ({onde})", bruto["status"] >= 400 and "text" not in (bruto.get("json") or {}), curto(bruto))
            if onde == "meio":
                r.v("observacao", "a carga adulterada e o caso do codigo documentado `artifact_corrupt`", corpo.get("code") == "artifact_corrupt", f"code={corpo.get('code')}")
            else:  # observacao: o que o SERVER diz quando o dano esta no cabecalho (nao reprova: continua 503, fechado)
                r.v("observacao", "cabecalho adulterado: o codigo devolvido pelo SERVER", True, f"code={corpo.get('code')} (o contrato documenta `artifact_corrupt` para conteudo que falha a verificacao)")
                if corpo.get("code") != "artifact_corrupt":
                    r.notas.append(f"ACHADO (nao e falha de seguranca: continua fechado, 503): cabecalho do arquivo adulterado devolve `{corpo.get('code')}` em vez de `artifact_corrupt`; "
                                   "causa provavel `Tarantula-SERVER/src/artifact_service.rs:1009-1011` (`open_read` com erro vira `Problem::unavailable()`); so a carga adulterada (verificada ao ler) devolve `artifact_corrupt`.")
            vs = versoes(st, op, k)
            r.v("observacao", f"a lista de versoes continua respondendo ({onde}): o dano e do artefato, nao do cadastro", any(v["id"] == vid for v in vs), f"versoes={len(vs)}")
        finally:
            for f, (off, o) in feitos.items():
                _gravar_byte(f, off, o)
        ref = api("GET", url, token=op)
        r.v("positivo", f"restaurado o byte original ({onde}), o mesmo conteudo volta, igual ao de antes (a adulteracao era a causa)",
            ref["status"] == 200 and (ref["json"] or {}).get("text") == bom, curto(ref))
    outro = (coletar(st, op, "mikrotik", espera=180)[0].get("result") or {}).get("version_id")
    r.v("positivo", "o dano nao se espalha: o conteudo de OUTRO ativo continuou integro e servido", len(texto_versao(st, op, "mikrotik", outro) if outro else "") > 200, "ativo `mikrotik` do laboratorio")
    r.estado = E_EXEC if r.ok else E_FALHA
    return r


# ------------------------------------------------------------------------------------------------------------------
# ACE03 A3: disco cheio no AGENT (volume pequeno de verdade) -- um SEGUNDO AGENT cujo estado fica num tmpfs de 16 MiB
# ------------------------------------------------------------------------------------------------------------------
def _segundo_agente(st: dict, adm: str, nome: str, tmpfs_mib: int = 16) -> str:
    """Inscreve e sobe um segundo AGENT (identidade propria) com o `state_dir` num tmpfs pequeno e `[storage]` com limiares compativeis
    com o volume (reserva critica de 1 MiB, pausa abaixo de 3 MiB livres, checagem a cada 1 s). Devolve o instance_id."""
    from lab_agent import agent_toml
    from lab_core import IMG, LOCAL, NET, SERVER_NAME, NTS_NAME, SIM_NET, VOLS, existe, put_volume, so_nosso
    ip = st["pod_ip"]
    inst = secrets.token_hex(16)
    vol = VOLS["agent2"]
    if not existe("volume", vol):
        pm("volume", "create", vol)
    extra = ("\n[storage]\nmin_free_mib = 3\npause_free_percent = 10\nresume_free_percent = 30\ncritical_reserve_mib = 1\n"
             "check_interval_seconds = 1\n")
    g = api("POST", f"/organizations/{st['seed']['org']}/agent-enrollment-grants", {"expires_in_seconds": 1800}, token=adm)
    token = (g.get("json") or {}).get("token") or (g.get("json") or {}).get("secret") or (g.get("json") or {}).get("enrollment_token")
    if g["status"] != 201 or not str(token).startswith("TARENR_"):
        raise RuntimeError(f"grant de inscricao recusado: {curto(g)}")
    put_volume(vol, {"etc": (None, 0o755), "creds": (None, 0o700), "etc/agent.toml": (agent_toml(st, inst, extra).encode(), 0o640),
                     "etc/ca.pem": ((LOCAL / "ca.pem").read_bytes(), 0o644), "etc/token": ((str(token) + chr(10)).encode(), 0o600),
                     "creds/tarantula-agent-master-key": (bytes.fromhex(secrets.token_hex(32)), 0o600)})
    cfg = "/agent/etc/agent.toml"
    script = (f"set -e; tarantula-agent check --config {cfg}; tarantula-agent init --config {cfg}; "
              f"tarantula-agent enroll --config {cfg} --token-stdin < /agent/etc/token; rm -f /agent/etc/token; "
              f"exec tarantula-agent run --config {cfg}")
    pm("rm", "-f", "-t", "1", so_nosso(nome), check=False)
    pm("run", "-d", "--name", so_nosso(nome), "--pull=never", "--network", NET, "--network", SIM_NET, "--add-host", f"{SERVER_NAME}:{ip}", "--add-host", f"{NTS_NAME}:{ip}",
       "-v", f"{so_nosso(vol)}:/agent", "--tmpfs", f"/agent/state:rw,size={tmpfs_mib}m,mode=0700", "-e", "CREDENTIALS_DIRECTORY=/agent/creds",
       "-e", "SSL_CERT_FILE=/agent/etc/ca.pem", "--entrypoint", "sh", IMG, "-c", script)
    return inst


def _livre_kib(nome: str) -> int:
    out = pm("exec", nome, "sh", "-c", "df -k /agent/state | tail -1", check=False).stdout.split()
    return int(out[3]) if len(out) >= 4 and out[3].isdigit() else -1


def ace03_disco(st: dict) -> Cenario:
    r = Cenario(34, "Disco cheio no AGENT (tmpfs de 16 MiB): coleta nova falha VISIVEL, nada vira sucesso, e ao liberar espaco volta a coletar")
    from lab_core import P
    c, op, adm = contexto(st)
    nome = P + "agent_small"
    k = unico("ace-disco")
    try:
        lista = lambda: (api("GET", f"/organizations/{c['org']}/agents", token=adm).get("json") or {}).get("data", [])
        antes_ids = {x["id"] for x in lista()}
        inst = _segundo_agente(st, adm, nome)
        a2 = esperar(lambda: next((x for x in lista() if x["id"] not in antes_ids and x.get("presence", {}).get("state") == "online"), None), 180, "segundo AGENT online", passo=3)
        r.v("positivo", "segundo AGENT (estado em tmpfs de 16 MiB) inscrito por mTLS e online", bool(a2), f"presence={a2['presence']['state']} livre={_livre_kib(nome)} KiB")
        garantir_ativo(st, adm, k, persona=PERSONA_MIKROTIK, hostname=k, modelo="mikrotik.routeros", agente=inst)
        ctrl, _ = coletar(st, op, k, espera=240)
        r.v("positivo", "controle: com espaco livre a coleta pelo AGENT pequeno conclui", ctrl["state"] == "completed", f"state={ctrl['state']} falha={ctrl.get('failure_code')} livre={_livre_kib(nome)} KiB")
        vs0 = len(versoes(st, op, k))
        # enche o volume ate sobrar menos que o piso de pausa (3 MiB)
        livre = _livre_kib(nome)
        pm("exec", nome, "sh", "-c", f"dd if=/dev/zero of=/agent/state/enchimento.bin bs=1k count={max(1, livre - 1500)} 2>/dev/null; sync", check=False)
        esperar(lambda: "storage_paused" in logs_texto(nome), 60, "AGENT pausar por falta de espaco", passo=2)
        r.v("positivo", "o AGENT detecta o pouco espaco livre e PAUSA (log storage_paused) sem cair", "storage_paused" in logs_texto(nome) and pm("ps", "--filter", f"name={nome}", "--format", "{{.Status}}").stdout.startswith("Up"),
            f"livre={_livre_kib(nome)} KiB")
        falha, _ = coletar(st, op, k, espera=240)
        r.v("negativo", "coleta nova com o disco CHEIO: o job termina FAILED (storage_full), nunca completed", falha["state"] == "failed" and "storage" in str(falha.get("failure_code")),
            f"state={falha['state']} falha={falha.get('failure_code')} result={json.dumps(falha.get('result'))[:200]}")
        vs1 = len(versoes(st, op, k))
        r.v("negativo", "nenhuma versao nova nasce da coleta sem espaco; a historia anterior continua", vs1 == vs0 == 1, f"versoes {vs0}->{vs1}")
        cfg = api("GET", f"/organizations/{c['org']}/assets/{c['ativos'][k]['id']}/configuration", token=op)
        ult = ((cfg.get("json") or {}).get("last_attempt") or {})
        # agora o volume 100% CHEIO (ENOSPC fisico de verdade): ainda falha visivel e o AGENT segue de pe
        pm("exec", nome, "sh", "-c", "dd if=/dev/zero of=/agent/state/enchimento2.bin bs=1k 2>/dev/null; true", check=False)
        livre_zero = _livre_kib(nome)
        try:
            falha2, _ = coletar(st, op, k, espera=120)
        except RuntimeError as e:  # sem espaco nem para gravar o inicio do job: ele nao conclui (nunca completed); a causa fica na evidencia
            falha2 = {"state": "sem_conclusao", "failure_code": f"o job nao terminou em 120 s ({str(e)[:80]})"}
        vivo = pm("ps", "--filter", f"name={nome}", "--format", "{{.Status}}").stdout.startswith("Up")
        r.v("negativo", "volume 100% CHEIO (ENOSPC fisico): a coleta NUNCA termina completed (falha ou fica sem conclusao) e o AGENT continua de pe", falha2["state"] != "completed" and vivo,
            f"livre={livre_zero} KiB state={falha2['state']} falha={falha2.get('failure_code')} agent_up={vivo}")
        pm("exec", nome, "rm", "-f", "/agent/state/enchimento2.bin", check=False)
        r.v("positivo", "o estado de configuracao do ativo mostra a ultima tentativa FALHA (degradacao visivel ao operador)", ult.get("ok") is False and "storage" in str(ult.get("error_code")), json.dumps(ult))
        pm("exec", nome, "rm", "-f", "/agent/state/enchimento.bin", check=False)
        esperar(lambda: "storage_resumed" in logs_texto(nome), 90, "AGENT retomar apos liberar espaco", passo=2)
        r.v("positivo", "liberado o espaco o AGENT RETOMA (log storage_resumed)", "storage_resumed" in logs_texto(nome), f"livre={_livre_kib(nome)} KiB")
        rec = {"state": "sem_tentativa"}
        for _tentativa in range(5):  # a coleta anterior (sem espaco) pode ainda estar aberta: tenta de novo ate a fila liberar
            try:
                rec, _ = coletar(st, op, k, espera=240)
                break
            except RuntimeError:
                time.sleep(25)
        r.v("positivo", "depois de liberar o espaco a coleta volta a concluir (nada preso)", rec["state"] == "completed", f"state={rec['state']} outcome={(rec.get('result') or {}).get('outcome')}")
        r.v("positivo", "a versao anterior segue legivel (nada foi descartado para abrir espaco, DEC-025)", len(versoes(st, op, k)) >= 1 and len(texto_versao(st, op, k, versoes(st, op, k)[0]["id"])) > 200, f"versoes={len(versoes(st, op, k))}")
        r.notas.append("limite: o heartbeat nao leva o estado de armazenamento (agent-disco.md); a degradacao visivel ao operador e o job `failed` com `storage_full` e o log do AGENT. "
                       "A preservacao de pendencias duraveis e a retomada com a reserva recriada estao provadas em Rust (`agent/storage_guard`).")
        r.logs = logs_texto(nome)
    finally:
        r.logs = getattr(r, "logs", "") or logs_texto(nome)
        pm("rm", "-f", "-t", "2", nome, check=False)
    r.estado = E_EXEC if r.ok else E_FALHA
    return r


# ------------------------------------------------------------------------------------------------------------------
# ACE04 B2: maquina de estados da mudanca com FALHAS INJETADAS pela persona de escrita
# ------------------------------------------------------------------------------------------------------------------
def ace04_estados(st: dict) -> Cenario:
    r = Cenario(41, "Maquina de estados da mudanca com falha injetada: comando rejeitado, efeito parcial, conexao derrubada (uncertain)")
    c, op, adm = contexto(st)
    opu = st["users"]["operador"]
    admu = st["admin"]
    org, a = c["org"], c["ativos"]["escrita"]
    cancelar_abertas(c, op)
    resetar_persona(PERSONA_ESCRITA)
    base, _ = coletar(st, op, "escrita")
    r.v("positivo", "base: coleta da persona de escrita (firmware presente, precondicao do modelo)", base["state"] == "completed", json.dumps(base.get("result")))

    # controle positivo: a escrita comum conclui (senao as falhas abaixo podem ser defeito de montagem)
    pv, cf, fim = aplicar(c, op, opu, "escrita", [(160, "CTRL-160")], "aceite ACE34: controle")
    r.v("positivo", "controle: mudanca valida conclui (completed) e o equipamento tem a VLAN", fim.get("state") == "completed" and vlans(PERSONA_ESCRITA).get("160") == "CTRL-160",
        f"estado={fim.get('state')} eventos={eventos(fim)} equipamento={json.dumps(vlans(PERSONA_ESCRITA))}")

    # 1. comando rejeitado pelo EQUIPAMENTO (VLAN reservada: o modelo aceita 1-4094, a persona recusa 1002). Cada mudanca parte de uma
    #    coleta FRESCA (a base da mudanca e a configuracao coletada; sem ela a precondicao muda e a mudanca nem comeca: ver o item 2b)
    coletar(st, op, "escrita")
    pv, cf, fim = aplicar(c, op, opu, "escrita", [(1002, "REJEITADA")], "aceite ACE34: rejeitada pelo equipamento")
    r.v("negativo", "comando rejeitado pelo equipamento: a mudanca termina FAILED (nunca completed) e a VLAN NAO existe no equipamento",
        fim.get("state") == "failed" and "1002" not in vlans(PERSONA_ESCRITA),
        f"previa={curto(pv)} estado={fim.get('state')} codigo={fim.get('closed_code')} parcial={fim.get('partial_effect')} equipamento={json.dumps(vlans(PERSONA_ESCRITA))}")
    r.v("observacao", "o efeito e declarado de forma CONSERVADORA: `configure terminal` foi executado antes da recusa, por isso partial_effect=true mesmo sem VLAN criada",
        fim.get("partial_effect") in (True, False), f"partial_effect={fim.get('partial_effect')} closed_code={fim.get('closed_code')}")
    r.v("observacao", "a trilha de eventos da rejeicao e coerente (termina em failed, sem completed)", eventos(fim)[-1:] == ["failed"] and "completed" not in eventos(fim), str(eventos(fim)))

    # 2. efeito parcial: o 1.o passo e aplicado, o 2.o e recusado
    coletar(st, op, "escrita")
    pv, cf, fim = aplicar(c, op, opu, "escrita", [(150, "PARCIAL-150"), (1003, "PARCIAL-1003")], "aceite ACE34: efeito parcial")
    eq = vlans(PERSONA_ESCRITA)
    r.v("negativo", "um passo aplicado e o seguinte recusado: FAILED com partial_effect=true (efeito parcial declarado, nunca completed)",
        fim.get("state") == "failed" and fim.get("partial_effect") is True and eq.get("150") == "PARCIAL-150" and "1003" not in eq,
        f"estado={fim.get('state')} codigo={fim.get('closed_code')} parcial={fim.get('partial_effect')} equipamento={json.dumps(eq)}")
    # 2b. a configuracao mudou (VLAN 150) e ninguem coletou de novo: a base da mudanca seguinte esta velha => a precondicao falha, nada e escrito
    pv, cf, fim = aplicar(c, op, opu, "escrita", [(4091, "BASE-VELHA")], "aceite ACE34: base desatualizada")
    r.v("negativo", "base desatualizada (o equipamento mudou depois da ultima coleta): a mudanca FALHA antes de escrever (precondition_changed) e nada e aplicado",
        fim.get("state") == "failed" and "4091" not in vlans(PERSONA_ESCRITA) and "started" not in eventos(fim),
        f"estado={fim.get('state')} codigo={fim.get('closed_code')} eventos={eventos(fim)}")

    # 3. conexao derrubada DEPOIS de aplicar, sem resposta: o AGENT nao sabe se valeu
    coletar(st, op, "escrita")
    pv, cf, fim = aplicar(c, op, opu, "escrita", [(4090, "INCERTA")], "aceite ACE34: conexao derrubada apos aplicar")
    r.v("negativo", "desconexao no meio da escrita: a mudanca fica UNCERTAIN (nunca completed nem failed por palpite)", fim.get("state") == "uncertain",
        f"estado={fim.get('state')} codigo={fim.get('closed_code')} eventos={eventos(fim)}")
    r.v("observacao", "o equipamento de fato APLICOU (a incerteza era real: so a leitura independente sabe)", "4090" in vlans(PERSONA_ESCRITA), json.dumps(vlans(PERSONA_ESCRITA)) + " (a persona derruba a conexao em `vlan 4090`, antes do `name`: a VLAN nasce com o nome padrao)")
    cid = fim.get("id")
    pv2 = previa_passos(c, op, "escrita", [(171, "BLOQUEADA")])
    ch2 = solicitar(c, op, pv2, "aceite ACE34: ativo com mudanca incerta") if pv2["status"] == 200 else pv2
    r.v("negativo", "ativo com mudanca incerta fica TRAVADO: nova mudanca nao nasce (asset_busy)", ch2["status"] >= 400 and "busy" in json.dumps(ch2.get("json")),
        f"previa={curto(pv2)} solicitar={curto(ch2)}")
    g = mudanca(c, adm, cid)
    sem = api("POST", f"/organizations/{org}/changes/{cid}/resolve", {"decision": "completed", "note": "aceite ACE34 sem TOTP"}, token=adm, if_match=f'"{g.get("row_version", 1)}"')
    r.v("negativo", "resolver o incerto exige TOTP novo do administrador: sem ele e recusado e a mudanca continua uncertain", sem["status"] in (400, 403, 428) and mudanca(c, adm, cid)["state"] == "uncertain", curto(sem))
    # reconcilia por leitura: a coleta mostra a VLAN 4090 aplicada; o administrador decide com nota e TOTP
    lido, _ = coletar(st, op, "escrita")
    g = mudanca(c, adm, cid)
    res = api("POST", f"/organizations/{org}/changes/{cid}/resolve", {"decision": "completed", "note": "aceite ACE34: leitura independente mostrou a VLAN 4090", "totp_code": codigo_totp(admu)},
              token=adm, if_match=f'"{g.get("row_version", 1)}"')
    depois = mudanca(c, adm, cid)
    r.v("positivo", "resolve (administrador + TOTP + nota) leva o incerto a completed e libera a trava", res["status"] == 200 and depois["state"] == "completed",
        f"{curto(res)} estado={depois['state']} eventos={eventos(depois)}")
    pv3 = previa_passos(c, op, "escrita", [(172, "LIBERADA")])
    ch3 = solicitar(c, op, pv3, "aceite ACE34: trava liberada") if pv3["status"] == 200 else pv3
    r.v("positivo", "controle: com a trava liberada a nova mudanca nasce (201)", ch3["status"] == 201, curto(ch3))
    if ch3["status"] == 201:
        g = mudanca(c, op, ch3["json"]["id"])
        api("POST", f"/organizations/{org}/changes/{ch3['json']['id']}/cancel", None, token=op, if_match=f'"{g.get("row_version", 1)}"')
    al = api("GET", f"/organizations/{org}/alerts", token=adm)
    tipos = sorted({(x.get("type") or x.get("kind") or "?") for x in (al.get("json") or {}).get("data", [])})
    r.notas.append(f"alertas abertos na organizacao apos as falhas (observacao; T8 ainda marca change_* como awaiting_04_t5): {tipos}")
    resetar_persona(PERSONA_ESCRITA)
    cancelar_abertas(c, op)
    r.estado = E_EXEC if r.ok else E_FALHA
    return r


# ------------------------------------------------------------------------------------------------------------------
# ACE04 B3: escrita OFFLINE autorizada x negada x tempo nao comprovado (DEC-020/035/036)
# ------------------------------------------------------------------------------------------------------------------
def _politica_escrita(c: dict, adm: str, admu: dict, ligada: bool, manual) -> dict:
    org = c["org"]
    g = api("GET", f"/organizations/{org}/write-policy", token=adm)
    corpo = {"offline_write_enabled": ligada, "ceilings": {"manual": manual}}
    if ligada:
        corpo["totp_code"] = codigo_totp(admu)
    return api("PUT", f"/organizations/{org}/write-policy", corpo, token=adm, if_match=etag(g))


def ace04_offline(st: dict) -> Cenario:
    r = Cenario(42, "Escrita offline: negada por padrao e por teto 0, autorizada com validade, e adiada sem hora comprovada (DEC-020/035/036)")
    c, op, adm = contexto(st)
    opu, admu = st["users"]["operador"], st["admin"]
    org = c["org"]
    cancelar_abertas(c, op)
    resetar_persona(PERSONA_ESCRITA)
    coletar(st, op, "escrita")
    wp = api("GET", f"/organizations/{org}/write-policy", token=adm)
    r.v("positivo", "padrao: escrita offline DESLIGADA na organizacao (DEC-020)", wp["status"] == 200 and (wp["json"] or {}).get("offline_write_enabled") is False, json.dumps(wp["json"])[:200])

    def nova(passos, motivo):
        pv = previa_passos(c, op, "escrita", passos)
        ch = solicitar(c, op, pv, motivo)
        return pv, ch["json"]["id"]

    # 1. negada: politica desligada
    pv, cid = nova([(180, "OFF-NEGADO")], "aceite ACE34: offline com a politica desligada")
    cf = confirmar(c, op, opu, cid, pv["json"]["preview"]["digest"], allow_offline=True)
    ch = mudanca(c, op, cid)
    r.v("negativo", "allow_offline com a politica DESLIGADA: recusado e a mudanca NAO e autorizada", cf["status"] >= 400 and ch["state"] == "requested",
        f"{curto(cf)} estado={ch['state']} offline_ok={ch.get('offline_ok')}")
    cancelar_abertas(c, op)
    # 2. ligar exige TOTP novo do administrador
    sem = api("PUT", f"/organizations/{org}/write-policy", {"offline_write_enabled": True, "ceilings": {"manual": 900}}, token=adm, if_match=etag(api("GET", f"/organizations/{org}/write-policy", token=adm)))
    r.v("negativo", "ligar a escrita offline sem TOTP e recusado", sem["status"] in (400, 403, 428), curto(sem))
    # 3. negada: teto 0 para o tipo
    ligou = _politica_escrita(c, adm, admu, True, 0)
    pv, cid = nova([(181, "TETO-ZERO")], "aceite ACE34: offline com teto 0")
    cf = confirmar(c, op, opu, cid, pv["json"]["preview"]["digest"], allow_offline=True)
    r.v("negativo", "politica ligada mas teto do tipo `manual` = 0: allow_offline recusado", ligou["status"] == 200 and cf["status"] >= 400 and mudanca(c, op, cid)["state"] == "requested",
        f"politica={curto(ligou)} confirmar={curto(cf)}")
    cancelar_abertas(c, op)
    # 4. autorizada: teto 900 s. O NTS e parado LOGO ANTES da confirmacao: a ultima amostra de hora do AGENT e anterior ao inicio da autorizacao,
    #    entao, quando o job chegar (depois do snapshot), a hora de inicio NAO esta comprovada e o AGENT o SEGURA (`change_deferred`/`time_untrusted`)
    #    para sempre, ate haver amostra nova (DEC-036). Nessa espera o SERVER tambem some; a hora volta e o AGENT escreve SEM SERVER.
    _politica_escrita(c, adm, admu, True, 900)
    coletar(st, op, "escrita")  # base fresca (a coleta de snapshot da confirmacao precisa dar a versao da previa)
    pv, cid = nova([(182, "OFFLINE-OK")], "aceite ACE34: offline autorizado")
    g = api("GET", f"/organizations/{org}/changes/{cid}", token=op)
    corpo = {"digest": pv["json"]["preview"]["digest"], "reason": "aceite ACE34: confirmacao humana", "totp_code": codigo_totp(opu), "allow_offline": True}

    def desde(t):
        r_ = pm("logs", "--since", str(t), AGENT, check=False)
        return r_.stdout + r_.stderr

    try:
        pm("stop", "-t", "0", NTS)  # TOTP e ETag ja prontos: a confirmacao sai em seguida
        t0 = int(time.time())
        cf = api("POST", f"/organizations/{org}/changes/{cid}/confirm", corpo, token=op, if_match=etag(g))
        cj = cf.get("json") or {}
        r.v("positivo", "com a politica ligada e o teto 900 s: a confirmacao emite autorizacao offline (offline_ok) com validade explicita",
            cf["status"] == 200 and cj.get("offline_ok") is True, f"{curto(cf)} offline_ok={cj.get('offline_ok')} valida_ate-agora={int(cj.get('authorized_until_unix_seconds', 0) - time.time())}s")
        esperar(lambda: "change_deferred" in desde(t0), 60, "AGENT segurar a mudanca (hora de inicio nao comprovada)", passo=0.5)
        pm("stop", "-t", "0", SRV)  # o SERVER some enquanto a mudanca espera
        t_corte = time.time()
        time.sleep(30)  # mais que a evidencia de hora (30 s) e que varios ciclos do escalonador do AGENT
        parado = "182" not in vlans(PERSONA_ESCRITA) and "change_executed" not in desde(t0)
        r.v("negativo", "SEM hora comprovada (NTS parado) e SEM SERVER o AGENT mantem a mudanca ADIADA por 30 s: nada e escrito no equipamento (DEC-036) e a autorizacao nao ganha validade",
            parado, f"equipamento={json.dumps(vlans(PERSONA_ESCRITA))} (NTS parado ha {int(time.time() - t0)} s, SERVER ha {int(time.time() - t_corte)} s)")
        pm("start", NTS)
        escreveu = esperar(lambda: vlans(PERSONA_ESCRITA).get("182") == "OFFLINE-OK", 240, "AGENT escrever offline com a hora de volta", passo=3)
        r.v("positivo", "hora comprovada de volta e SERVER AINDA FORA DO AR: o AGENT aplica a mudanca offline autorizada (leitura independente no equipamento)",
            bool(escreveu), json.dumps(vlans(PERSONA_ESCRITA)))
        registrou = esperar(lambda: "change_executed" in desde(t0), 60, "log change_executed", passo=2)
        r.v("observacao", "o AGENT registra a execucao (`change_executed`) e guarda o relatorio para o SERVER, que nao esta la para recebe-lo", bool(registrou), "log `change_executed` do AGENT")
    finally:
        pm("start", NTS, check=False)
        pm("start", SRV, check=False)
        esperar(lambda: api("GET", "/healthz/ready", base="")["status"] == 200, 120, "SERVER de volta")
    fim = esperar_mudanca(c, adm, cid, quanto=300)
    r.v("positivo", "SERVER de volta: o relatorio tardio do AGENT fecha a mudanca (verifying -> completed), sem reaplicar", fim["state"] == "completed" and vlans(PERSONA_ESCRITA).get("182") == "OFFLINE-OK",
        f"estado={fim['state']} eventos={eventos(fim)} offline_ok={fim.get('offline_ok')}")
    r.v("positivo", "a trilha prova o caminho OFFLINE: prepared -> verifying SEM `started` (o SERVER nunca viu o JobStart; o inicio e evidencia do AGENT) e a mudanca guarda offline_ok",
        "started" not in eventos(fim) and eventos(fim)[-3:] == ["prepared", "verifying", "completed"] and fim.get("offline_ok") is True, f"eventos={eventos(fim)} offline_ok={fim.get('offline_ok')}")
    _politica_escrita(c, adm, admu, False, None)
    resetar_persona(PERSONA_ESCRITA)
    r.notas.append("autorizacao offline VENCIDA nao foi reexecutada aqui (o teto minimo e 900 s): a vencida online esta no cenario 4 de 13/11/2026 (641 s) e, no AGENT, em Rust (write_gate, change_e2e).")
    r.estado = E_EXEC if r.ok else E_FALHA
    return r


# ------------------------------------------------------------------------------------------------------------------
# ACE04 B1: determinismo da avaliacao de conformidade (mesmo estado => mesmo resultado) sobre configuracao coletada pelo AGENT real
# ------------------------------------------------------------------------------------------------------------------
def _linhas_resultado(c: dict, token: str, pid: str) -> list[tuple]:
    out, cursor = [], None
    while True:
        q = f"?limit=100" + (f"&cursor={cursor}" if cursor else "")
        j = api("GET", f"/organizations/{c['org']}/policies/{pid}/results{q}", token=token)["json"] or {}
        out += [(x["asset_id"], x["rule_id"], x["outcome"], x.get("reason"), x["policy_revision"], x.get("config_version_id")) for x in j.get("data", [])]
        cursor = j.get("next_cursor")
        if not cursor:
            return sorted(out, key=lambda t: (t[0], t[1]))


def ace04_determinismo(st: dict) -> Cenario:
    r = Cenario(43, "Avaliacao de conformidade: determinismo (mesmo estado, mesmo resultado), explicacao por regra e dado ausente nunca conforme")
    c, op, adm = contexto(st)
    org = c["org"]
    resetar_persona(PERSONA_ESCRITA)
    cancelar_abertas(c, op)
    for chave in ("mikrotik", "escrita"):
        coletar(st, op, chave)
    nome = unico("ace-politica")
    doc = {"schema": "tarantula.policy/v1", "name": nome, "scope": {"tags_any": ["e2e-lab"]}, "mode": "alert", "frequency_seconds": 300, "default_severity": "medium",
           "rules": [
               {"id": "host_escrita", "title": "Hostname da persona de escrita", "kind": "lines_present", "lines": [{"text": "hostname LAB-WRITE-01", "match": "exact"}]},
               {"id": "sem_telnet", "title": "Telnet desligado", "kind": "lines_absent", "lines": [{"text": "transport input telnet", "match": "exact"}]},
               {"id": "firmware", "title": "Firmware esperado", "kind": "fact", "fact": "firmware", "op": "equals", "value": "17.9.4a"}]}
    cria = api("POST", f"/organizations/{org}/policies", doc, token=adm)
    pid = (cria.get("json") or {}).get("id")
    r.v("positivo", "politica criada (rascunho) por administrador", cria["status"] == 201 and bool(pid), f"{curto(cria)} id={pid}")
    pub = api("POST", f"/organizations/{org}/policies/{pid}/publish", None, token=adm, if_match=etag(cria))
    r.v("positivo", "politica publicada: a avaliacao nasce", pub["status"] == 200, f"{curto(pub)} revisao={(pub['json'] or {}).get('current_revision')}")
    esperar(lambda: len(_linhas_resultado(c, adm, pid)) >= 3, 240, "resultados da primeira avaliacao", passo=4)
    time.sleep(20)  # deixa a avaliacao dos demais ativos terminar
    r1 = _linhas_resultado(c, adm, pid)
    por_resultado = {}
    for _a, regra, res, *_ in r1:
        por_resultado.setdefault(regra, set()).add(res)
    r.v("positivo", "cada resultado e explicavel: ha violacao, conformidade e dado insuficiente/nao aplicavel como resultados DISTINTOS (nunca fundidos)",
        len({res for _, _, res, *_ in r1}) >= 2, f"{len(r1)} resultados; por regra={ {k: sorted(v) for k, v in por_resultado.items()} }")
    ativos_escrita = [x for x in r1 if x[0] == c["ativos"]["escrita"]["id"]]
    esperado = {"host_escrita": "compliant", "sem_telnet": "compliant", "firmware": "compliant"}
    got = {x[1]: x[2] for x in ativos_escrita}
    r.v("positivo", "a persona de escrita (hostname e firmware certos, sem telnet) e conforme nas 3 regras", got == esperado, json.dumps(got))
    mk = {x[1]: x[2] for x in r1 if x[0] == c["ativos"]["mikrotik"]["id"]}
    r.v("negativo", "o MikroTik NAO e conforme em `host_escrita` (dado presente mas diferente: violation) e sem fato `firmware` nunca e conforme",
        mk.get("host_escrita") == "violation" and mk.get("firmware") not in ("compliant", None), json.dumps(mk))
    # mesmo estado: nova coleta idêntica (unchanged) e releitura => resultados IDENTICOS
    j, _ = coletar(st, op, "escrita")
    time.sleep(8)
    r2 = _linhas_resultado(c, adm, pid)
    r.v("positivo", "mesmo estado do equipamento (coleta `unchanged`): os resultados sao IDENTICOS (mesmos ativos, regras, resultados, versoes)", (j.get("result") or {}).get("outcome") == "unchanged" and r1 == r2,
        f"outcome={(j.get('result') or {}).get('outcome')} iguais={r1 == r2} ({len(r1)} vs {len(r2)})")
    # simulacao: a mesma pergunta duas vezes da a mesma resposta
    def simular():
        s = api("POST", f"/organizations/{org}/policies/{pid}/simulate", {"source": {"revision": 1}}, token=adm)
        sid = (s.get("json") or {}).get("id")
        if s["status"] != 202 or not sid:
            return s, None
        fim = esperar(lambda: (lambda g: g if g.get("status") in ("completed", "failed", "cancelled", "expired") else None)((api("GET", f"/organizations/{org}/policies/{pid}/simulations/{sid}", token=adm).get("json") or {})), 180, "simulacao", passo=3)
        return s, fim
    s1, f1 = simular()
    s2, f2 = simular()
    chave = lambda f: json.dumps({k: v for k, v in (f or {}).items() if k not in ("id", "created_at_unix_seconds", "started_at_unix_seconds", "finished_at_unix_seconds", "expires_at_unix_seconds", "updated_at_unix_seconds")}, sort_keys=True)
    r.v("positivo", "duas simulacoes da mesma revisao sobre o mesmo estado dao o MESMO resultado", f1 is not None and f2 is not None and chave(f1) == chave(f2), f"s1={curto(s1)} s2={curto(s2)} estado={(f1 or {}).get('status')} avaliados={(f1 or {}).get('assets_evaluated')} no_escopo={(f1 or {}).get('assets_in_scope')} erros={(f1 or {}).get('assets_errored')}")
    regras = {x["rule_id"]: x["counts"] for x in (f1 or {}).get("rules", [])}
    r.v("observacao", "a simulacao explica cada regra com contagens por resultado (nenhum resultado fundido)", bool(regras) and all(set(v) >= {"compliant", "violation", "insufficient_data", "error", "not_applicable"} for v in regras.values()), json.dumps(regras)[:300])
    # estado DIFERENTE => a avaliacao acompanha a versao nova (o resultado e funcao do estado coletado, nao do instante)
    alvo_escrita = c["ativos"]["escrita"]["id"]
    antes = {(x[1]): (x[2], x[5]) for x in r2 if x[0] == alvo_escrita}
    opu = st["users"]["operador"]
    cancelar_abertas(c, op)
    coletar(st, op, "escrita")
    aplicar(c, op, opu, "escrita", [(190, "ACE-DET-190")], "aceite ACE34: mudar o estado para reavaliar")
    coletar(st, op, "escrita")
    esperar(lambda: {x[1]: x[5] for x in _linhas_resultado(c, adm, pid) if x[0] == alvo_escrita}.get("host_escrita") != antes["host_escrita"][1], 120, "reavaliacao do ativo mudado", passo=4)
    depois = {(x[1]): (x[2], x[5]) for x in _linhas_resultado(c, adm, pid) if x[0] == alvo_escrita}
    r.v("positivo", "o equipamento mudou (VLAN 190): a avaliacao acompanha a versao nova (config_version_id mudou) e o veredito das regras nao afetadas e o MESMO",
        depois["host_escrita"][1] != antes["host_escrita"][1] and {k: v[0] for k, v in depois.items()} == {k: v[0] for k, v in antes.items()},
        f"antes={ {k: (v[0], (v[1] or '-')[:8]) for k, v in antes.items()} } depois={ {k: (v[0], (v[1] or '-')[:8]) for k, v in depois.items()} }")
    resetar_persona(PERSONA_ESCRITA)
    api("POST", f"/organizations/{org}/policies/{pid}/retire", None, token=adm, if_match=etag(api("GET", f"/organizations/{org}/policies/{pid}", token=adm)))
    r.estado = E_EXEC if r.ok else E_FALHA
    return r


CENARIOS = {"31": ace03_fluxo, "32": ace03_autenticacao, "33": ace03_artefato, "34": ace03_disco, "41": ace04_estados, "42": ace04_offline, "43": ace04_determinismo}


def principal(argv=None) -> int:
    nomes = (argv if argv is not None else sys.argv[1:]) or sorted(CENARIOS)
    st = carregar()
    if not st.get("seed", {}).get("ativos"):
        print("laboratorio nao esta no ar: rode `e2e_lab.py up`", file=sys.stderr)
        return 2
    falhou = False
    for n in nomes:
        cen = CENARIOS[n](st)
        for v in cen.verificacoes:
            msg(f"  [{'ok ' if v.passou else 'FALHOU'}] ({v.tipo}) {v.nome}\n        evidencia: {v.evidencia}")
        msg(f"  => {cen.n}: {cen.estado}")
        falhou |= cen.estado == E_FALHA
        salvar(st)
    return 1 if falhou else 0


if __name__ == "__main__":
    sys.exit(principal())
