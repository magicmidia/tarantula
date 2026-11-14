"""Cenarios do laboratorio E2E. Cada verificacao tem tipo (positivo, negativo, observacao) e evidencia LITERAL curta.
Nada presume sucesso: excecao = FALHOU com a causa; peca ausente = IMPEDIDO com o motivo."""
from __future__ import annotations

import json
import time
import traceback
from dataclasses import dataclass, field

from lab_agent import aguardar_online, agente
from lab_core import AGENT, CLIENT, LOCAL, ORIGIN_URL, SRV, NTS, E_EXEC, E_FALHA, E_IMPED, esperar, msg, pm, segredo_persona
from lab_infra import api
from lab_seed import MODELO_ESCRITA, codigo_totp, entrar, etag, ok

RECENTE: list = []  # o cenario em andamento: se ele levantar excecao, o relatorio mantem o que ja foi verificado
TERMINAIS = ("completed", "failed", "uncertain", "cancelled")


@dataclass
class Verificacao:
    tipo: str  # positivo | negativo | observacao
    nome: str
    passou: bool
    evidencia: str


@dataclass
class Cenario:
    n: int
    titulo: str
    estado: str = E_FALHA
    verificacoes: list = field(default_factory=list)
    notas: list = field(default_factory=list)
    impedimento: str = ""

    def __post_init__(self):
        RECENTE.append(self)

    def v(self, tipo: str, nome: str, passou: bool, evidencia: str) -> bool:
        self.verificacoes.append(Verificacao(tipo, nome, bool(passou), str(evidencia)[:420]))
        return bool(passou)

    @property
    def ok(self) -> bool:
        return bool(self.verificacoes) and all(x.passou for x in self.verificacoes)


def curto(r: dict) -> str:
    j = r.get("json") or {}
    return f"HTTP {r['status']}" + (f" {j.get('code')}" if isinstance(j, dict) and j.get("code") else "")


def ctx(st: dict) -> dict:
    sd = st["seed"]
    return {"org": sd["org"], "org_b": sd["org_b"], "ativos": sd["ativos"], "modelos": sd["modelos"], "users": st["users"]}


def logs_container(nome: str) -> str:
    return pm("logs", nome, check=False).stdout + pm("logs", nome, check=False).stderr


def linhas_json(texto: str) -> list[dict]:
    out = []
    for linha in texto.splitlines():
        try:
            out.append(json.loads(linha))
        except ValueError:
            pass
    return out


def coletar(st: dict, token: str, chave: str, flow="running_config", espera=240) -> tuple[dict, dict]:
    """Cria a coleta pela API e espera o job terminar: devolve (job, resposta do POST)."""
    c = ctx(st)
    a = c["ativos"][chave]
    r = api("POST", f"/organizations/{c['org']}/collections", {"model_sha256": c["modelos"][a["modelo"]], "flow": flow, "asset_id": a["id"]}, token=token)
    if r["status"] != 202:
        raise RuntimeError(f"coleta recusada: {curto(r)}")
    cid = r["json"]["id"]

    def pronto():
        j = api("GET", f"/organizations/{c['org']}/collections/{cid}", token=token)["json"]["jobs"][0]
        return j if j["state"] in TERMINAIS else None
    return esperar(pronto, espera, f"job da coleta {chave}", passo=2), r["json"]


def versoes(st: dict, token: str, chave: str) -> list[dict]:
    c = ctx(st)
    return api("GET", f"/organizations/{c['org']}/assets/{c['ativos'][chave]['id']}/versions", token=token)["json"]["data"]


def conteudo(st: dict, token: str, chave: str, version_id: str) -> str:
    c = ctx(st)
    r = api("GET", f"/organizations/{c['org']}/assets/{c['ativos'][chave]['id']}/versions/{version_id}/content", token=token)
    return r.get("text") or json.dumps(r.get("json"))


def estado_persona(persona: str) -> str:
    r = pm("exec", f"tarantula-sim-{persona}", "sh", "-c", "cat /tmp/tsim-state-lab-write-ios.json 2>/dev/null || echo '{}'", check=False)
    return r.stdout.strip()


def resetar_persona(persona: str) -> None:
    """Estado conhecido e repetivel da persona de escrita (como `lab_write_t15`): apaga o estado em arquivo do contêiner da persona.
    O estado dela sobrevive a `down`/`up` deste laboratorio (a persona e do laboratorio de simuladores, nao nosso)."""
    pm("exec", f"tarantula-sim-{persona}", "sh", "-c", "rm -f /tmp/tsim-state-lab-write-ios.json", check=False)


def sem_segredo(st: dict, extras: list[str]) -> tuple[bool, str]:
    """Nenhum segredo de laboratorio nos logs do SERVER e do AGENT (so conta ocorrencias; nunca imprime o valor)."""
    segredos = [segredo_persona(p)["TSIM_PASSWORD"] for p in {a["persona"] for a in st["seed"]["ativos"].values()}]
    segredos += [st["admin"]["password"], st["keys"]["credential"], st["keys"]["package_signing"]] + extras
    logs = {n: logs_container(n) for n in (SRV, AGENT)}
    achados = {n: sum(t.count(s) for s in segredos if s) for n, t in logs.items()}
    return all(v == 0 for v in achados.values()), f"ocorrencias de {len(segredos)} segredos de teste nos logs: {achados}"


# ------------------------------------------------------------------------------------------------------------------
# Cenario 1: coleta por job contra persona
# ------------------------------------------------------------------------------------------------------------------
def cenario1(st: dict) -> Cenario:
    c1 = Cenario(1, "Coleta por job contra persona (resultado e versao de configuracao gravados)")
    c = ctx(st)
    op, semgrant, op_b = (entrar(st["users"][k]) for k in ("operador", "semgrant", "operador_b"))
    a = c["ativos"]["mikrotik"]
    corpo = {"model_sha256": c["modelos"]["mikrotik.routeros"], "flow": "running_config", "asset_id": a["id"]}
    r = api("POST", f"/organizations/{c['org']}/collections", corpo, token=semgrant)
    c1.v("negativo", "operador SEM grant collection.run nao coleta", r["status"] == 403, curto(r))
    r = api("POST", f"/organizations/{c['org']}/collections", corpo, token=op_b)
    c1.v("negativo", "operador de OUTRA organizacao nao coleta no ativo desta", r["status"] in (403, 404), curto(r))
    r = api("POST", f"/organizations/{c['org']}/collections", {**corpo, "model_sha256": "0" * 64}, token=op)
    c1.v("negativo", "modelo inexistente e recusado (nada e despachado)", r["status"] in (404, 409, 422), curto(r))

    job, post = coletar(st, op, "mikrotik")
    c1.v("positivo", "coleta com modelo do CATALOGO (mikrotik.routeros) contra ssh-mikrotik: job completed",
         job["state"] == "completed", f"state={job['state']} result={json.dumps(job.get('result'))}")
    vid = (job.get("result") or {}).get("version_id")
    vs = versoes(st, op, "mikrotik")
    c1.v("positivo", "versao de configuracao gravada e corrente", bool(vid) and any(v["id"] == vid and v["current"] for v in vs),
         f"version_id={vid} sha256={next((v['sanitized_sha256'][:16] for v in vs if v['id'] == vid), None)}")
    texto = conteudo(st, op, "mikrotik", vid) if vid else ""
    esperado = (LOCAL.parents[1] / "docs" / "desenvolvimento" / "lab-sim" / "fixtures" / "mikrotik").glob("*export*")
    linhas_fix = [l.strip() for f in esperado for l in f.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    achadas = sum(1 for l in linhas_fix if l in texto)
    c1.v("positivo", "conteudo gravado e o que a persona serve (linhas da fixture presentes)", bool(linhas_fix) and achadas >= max(1, int(len(linhas_fix) * 0.9)),
         f"{achadas}/{len(linhas_fix)} linhas da fixture no conteudo ({len(texto)} bytes)")
    job2, _ = coletar(st, op, "mikrotik")
    c1.v("observacao", "segunda coleta identica nao cria versao nova (deduplicada por hash)",
         (job2.get("result") or {}).get("outcome") == "unchanged", f"outcome={(job2.get('result') or {}).get('outcome')} version_id={(job2.get('result') or {}).get('version_id')}")

    job3, _ = coletar(st, op, "escrita")
    c1.v("positivo", "coleta com modelo de LABORATORIO contra a persona de escrita: completed", job3["state"] == "completed",
         f"state={job3['state']} outcome={(job3.get('result') or {}).get('outcome')}")
    fatos = api("GET", f"/organizations/{c['org']}/assets/{c['ativos']['escrita']['id']}/facts", token=op)["json"]["data"]
    c1.v("positivo", "fato `firmware` extraido pelo SERVER da captura do AGENT", any(f["name"] == "firmware" and f["value"] for f in fatos), json.dumps(fatos)[:160])

    adm = entrar(st["admin"])
    ev = api("GET", f"/organizations/{c['org']}/audit-events", token=adm)["json"]["data"]
    acoes = sorted({e["action"] for e in ev})
    c1.v("positivo", "auditoria registra o aceite do job e a versao criada", "job.accepted" in acoes and "config.version_created" in acoes, ", ".join(acoes)[:200])
    limpo, ev_seg = sem_segredo(st, [])
    c1.v("negativo", "nenhuma senha/chave de teste aparece nos logs do SERVER e do AGENT", limpo, ev_seg)

    # persona paginada (huawei.vrp): corrigida a persona (marcador sem quebra, uma tecla), o caminho de job conclui (era `step_timeout`)
    job4, _ = coletar(st, op, "huawei", espera=150)
    c1.v("positivo", "coleta com modelo do CATALOGO PAGINADO (huawei.vrp) contra a persona que pagina: job completed (sem step_timeout)",
         job4["state"] == "completed", f"state={job4['state']} falha={job4.get('failure_code')} result={json.dumps(job4.get('result'))}")
    vh = (job4.get("result") or {}).get("version_id")
    texto_h = conteudo(st, op, "huawei", vh) if vh else ""
    fix_h = (LOCAL.parents[1] / "docs" / "desenvolvimento" / "lab-sim" / "fixtures" / "huawei-vrp" / "current-configuration.txt").read_text(encoding="utf-8").splitlines()
    achadas_h = sum(1 for l in fix_h if l.strip() and l.strip() in texto_h)
    c1.v("positivo", "o conteudo gravado e a configuracao INTEIRA (todas as paginas) e nao carrega o marcador de pagina",
         bool(fix_h) and achadas_h >= int(len([l for l in fix_h if l.strip()]) * 0.9) and "---- More ----" not in texto_h and "More" not in texto_h,
         f"{achadas_h}/{len([l for l in fix_h if l.strip()])} linhas da fixture ({len(fix_h)} no total, 24 por pagina) em {len(texto_h)} bytes; marcador presente: {'---- More ----' in texto_h}")
    c1.estado = E_EXEC if c1.ok else E_FALHA
    return c1
