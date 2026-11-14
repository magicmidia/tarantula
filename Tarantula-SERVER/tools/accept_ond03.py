#!/usr/bin/env python3
"""Aceite da OND-03 (03-T22, trilha ACE34): o roteiro "Aceite do fluxo completo" de `docs/desenvolvimento/QUALIDADE.md`
(cadastro, credenciais, coleta, versao de configuracao, diff, retencao/finalizacao) com falha de autenticacao, disco cheio e
artefato corrompido, mais a varredura de segredo nos logs com controle positivo.

Estilo de `accept_ond06.py`: itens numerados com veredito PASSA / FALHA / IMPEDIDO e a PROVA, sem presumir. Duas fontes de prova:
  * o LABORATORIO PONTA A PONTA (`tools/e2e-lab`: SERVER e AGENT reais em contêineres Linux, mTLS real, personas do proprio
    repositorio, rede Podman interna), pelos cenarios de `tools/e2e-lab/lab_ace.py` (31 a 34): E3, simulador, nunca E4/E5;
  * as suites Rust ja existentes, chamadas por `tools/verificar.py run --suites ...` (banco/NATS descartaveis do verificar).
O que o laboratorio nao alcanca e dito com o nome da suite que o cobre; o que nenhuma das duas prova fica IMPEDIDO/NAO EXECUTADO.

Uso (raiz do repositorio; CARGO_TARGET_DIR do slot da trilha; laboratorio no ar: `e2e_lab.py up` com
TARANTULA_E2ELAB_PREFIX=tarantula_ace34_ e `lab_sim.py up`):
    python -X utf8 Tarantula-SERVER/tools/accept_ond03.py [--itens 1,2] [--reusar-suites] [--sem-laboratorio] [--sem-linux] [--md ARQ] [--autoteste]
Saida: `.local/accept_ond03/resultado.json|txt` (+ `logs/`); codigo 0 nenhum item FALHOU, 1 algum FALHOU, 2 uso/ambiente. Nenhum segredo e
impresso: so contagens, codigos e nomes. So biblioteca padrao (DEC-012: Python so em ferramenta).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAIZ = HERE.parents[1]
SAIDA = RAIZ / ".local" / "accept_ond03"
E2E = RAIZ / "tools" / "e2e-lab"
os.environ.setdefault("TARANTULA_E2ELAB_PREFIX", "tarantula_ace34_")
sys.path[:0] = [str(HERE), str(RAIZ / "tools"), str(E2E)]

from accept_ond06 import EXEC, IMPED, NAOEX, PARCIAL, Item, alvo, py, sh, ultimas  # noqa: E402  (so o que ja existe: nada de copia)

TITULOS = {
    1: "Fluxo completo: cadastro, credencial, coleta, versao, diff, retencao e finalizacao",
    2: "Falha de autenticacao e visivel como degradacao, nunca sucesso",
    3: "Disco cheio: coleta nova falha visivel, nada e descartado, recupera ao liberar espaco",
    4: "Artefato corrompido: erro visivel, nunca servido como sucesso",
    5: "Varredura de segredo nos logs (com controle positivo)",
    6: "Roteiro offline: SERVER ausente, reinicio, ACK perdido e replay (suites + evidencia anterior)",
    7: "Relogio regressivo: nenhuma validade extra (DEC-036)",
}

# Suites Rust por item (nome do `verificar.py`: `crate/suite`). Sao as que provam o que o laboratorio nao alcanca.
SUITES = {
    1: ["server/collections_api", "server/config_ingest", "server/diff", "server/diff_api", "server/retention", "server/credentials", "server/assets_api"],
    2: ["agent/collector_ssh_lab", "server/alerts_sources"],
    3: ["agent/storage_guard"],
    4: ["server/artifacts", "agent/artifacts", "agent/artifacts_e2e", "server/evaluation"],
    6: ["agent/spool_recovery", "agent/session_protocol", "agent/schedule_e2e", "agent/jobs_e2e", "server/dispatch", "server/outbox"],
    7: ["agent/time_anchor", "agent/time_anchor_ahead", "agent/nts_time"],
}


# --------------------------------------------------------------------------------------------------------------
# Suites (compartilhadas com accept_ond04)
# --------------------------------------------------------------------------------------------------------------
def rodar_suites(nomes: list[str], saida: Path, reusar: bool = False, env_extra: dict | None = None) -> dict:
    """Um unico `verificar.py run --suites` (o relatorio do worktree e sobrescrito a cada execucao: guarda a copia)."""
    arq = saida / "suites.json"
    if reusar and arq.exists():
        return json.loads(arq.read_text(encoding="utf-8"))
    saida.mkdir(parents=True, exist_ok=True)
    inicio = time.time()
    env = None if not env_extra else {**{k: v for k, v in os.environ.items() if not k.startswith("TARANTULA_")}, "NO_COLOR": "1", "CARGO_TARGET_DIR": str(alvo()), **env_extra}
    cod, out, err = py(str(RAIZ / "tools" / "verificar.py"), "run", "--suites", ",".join(nomes), timeout=7200, env=env)
    rel = RAIZ / ".local" / "verificar" / "ultimo.json"
    dados = json.loads(rel.read_text(encoding="utf-8")) if rel.exists() else {}
    dados["_codigo_verificar"] = cod
    dados["_resumo_stdout"] = ultimas(out + err, 6)
    dados["_fresco"] = rel.exists() and rel.stat().st_mtime >= inicio - 5
    arq.write_text(json.dumps(dados, ensure_ascii=False), encoding="utf-8")
    return dados


def contagem(suites: dict, prefixos: list[str]) -> dict:
    """Estados dos testes cujo id comeca por `crate/suite::` (o `tests` do ultimo.json e uma lista de pares)."""
    testes = suites.get("tests", [])
    pares = testes.items() if isinstance(testes, dict) else testes
    estados: dict = {}
    nao_ok, ignorados = [], []
    for k, v in pares:
        if any(k.startswith(p + "::") for p in prefixos):
            estados[v] = estados.get(v, 0) + 1
            if v == "ignored":  # `#[ignore]` explicito no codigo (medicao manual): nao executado, listado, nao reprova
                ignorados.append(k.split("::", 1)[1])
            elif v not in ("ok", "passed"):
                nao_ok.append(f"{k} = {v}")
    return {"estados": estados, "total": sum(estados.values()), "nao_ok": nao_ok, "ignorados": ignorados}


def por_suites(it: Item, suites: dict, prefixos: list[str], rotulo: str) -> bool:
    """Acrescenta ao item a contagem executados x ignorados das suites; True se todas passaram e algo rodou."""
    if not suites or "tests" not in suites:
        it.impedimento = "suites nao rodaram (verificar.py indisponivel); desbloqueia: ambiente do verificar (Podman para PostgreSQL/NATS)"
        return False
    c = contagem(suites, prefixos)
    it += f"{rotulo}: {c['total']} testes em {len(prefixos)} suite(s) ({', '.join(prefixos)}); estados {c['estados']}"
    if c["total"] == 0:
        it.achados.append(f"{rotulo}: nenhuma suite com esse prefixo no relatorio (nao rodou)")
        return False
    if c["ignorados"]:
        it += f"NAO EXECUTADOS ({len(c['ignorados'])}, `#[ignore]` no proprio teste): {', '.join(c['ignorados'][:6])}"
    for f in c["nao_ok"][:8]:
        it.achados.append(f"{rotulo}: {f}")
    return not c["nao_ok"]


def veredito(it: Item) -> str:
    if it.estado == IMPED:
        return "IMPEDIDO"
    if it.estado == NAOEX or it.ok is None:
        return "NAO EXECUTADO"
    if it.ok is False:
        return "FALHA"
    return "PASSA (parcial: ver impedimento)" if it.estado == PARCIAL else "PASSA"


# --------------------------------------------------------------------------------------------------------------
# Laboratorio (compartilhado com accept_ond04)
# --------------------------------------------------------------------------------------------------------------
def laboratorio_no_ar() -> tuple[bool, str]:
    """O estado do laboratorio (segredos descartaveis em .local/e2elab) e o SERVER dele respondendo `/healthz/ready`."""
    try:
        import lab_core
        from lab_infra import api
    except SystemExit as e:
        return False, str(e)
    st = lab_core.carregar()
    if not st.get("seed", {}).get("ativos"):
        return False, "laboratorio ponta a ponta fora do ar (rode `e2e_lab.py up`, com TARANTULA_E2ELAB_PREFIX=tarantula_ace34_)"
    try:
        ok = api("GET", "/healthz/ready", base="")["status"] == 200
    except Exception as e:  # noqa: BLE001
        return False, f"SERVER do laboratorio nao respondeu: {type(e).__name__}"
    return ok, "" if ok else "SERVER do laboratorio nao esta pronto"


def aplicar_cenario(it: Item, funcao, rotulo: str) -> object:
    """Roda um cenario do `lab_ace` e converte as verificacoes em linhas do item (a falha de uma verificacao e ACHADO)."""
    import lab_core
    st = lab_core.carregar()
    try:
        cen = funcao(st)
    except Exception as e:  # noqa: BLE001 - cenario que quebra e FALHA com a causa, nunca silencio
        it.achados.append(f"{rotulo}: o cenario quebrou: {type(e).__name__}: {str(e)[:240]}")
        lab_core.salvar(st)
        return None
    lab_core.salvar(st)
    it += f"{rotulo}: cenario {cen.n} {cen.estado}, {sum(v.passou for v in cen.verificacoes)}/{len(cen.verificacoes)} verificacoes"
    for v in cen.verificacoes:
        it += f"  [{'ok' if v.passou else 'FALHOU'}] ({v.tipo}) {v.nome} -- {v.evidencia[:260]}"
        if not v.passou:
            it.achados.append(f"{rotulo}: {v.nome} -- {v.evidencia[:200]}")
    for nota in cen.notas:
        it += f"  nota: {nota[:420]}"
    return cen


def sem_laboratorio(it: Item, motivo: str) -> None:
    it.estado, it.impedimento = IMPED, motivo


# --------------------------------------------------------------------------------------------------------------
# Itens
# --------------------------------------------------------------------------------------------------------------
ITENS: dict = {}


def item(n):
    def deco(f):
        ITENS[n] = f
        return f
    return deco


@item(1)
def i1(it, ctx):
    import lab_ace
    suites_ok = por_suites(it, ctx["suites"], SUITES[1], "suites")
    if ctx["lab_ok"]:
        cen = aplicar_cenario(it, lab_ace.ace03_fluxo, "laboratorio")
        it.estado = EXEC if cen is not None else PARCIAL
        it.ok = bool(cen is not None and cen.ok and suites_ok)
    else:
        sem_laboratorio(it, ctx["lab_motivo"])
        it.ok = None if suites_ok else False
        it.estado = IMPED
    it += "o que o laboratorio nao alcanca: retencao com versoes ANTIGAS removidas (carencia de 24 h da politica nova) -- provada em Rust (`retention`); diff de duas versoes pela WEB; exportacao Git (sem `git` na imagem de laboratorio)."


@item(2)
def i2(it, ctx):
    import lab_ace
    suites_ok = por_suites(it, ctx["suites"], SUITES[2], "suites")
    if ctx["lab_ok"]:
        cen = aplicar_cenario(it, lab_ace.ace03_autenticacao, "laboratorio")
        it.estado = EXEC if cen is not None else PARCIAL
        it.ok = bool(cen is not None and cen.ok and suites_ok)
    else:
        sem_laboratorio(it, ctx["lab_motivo"])
        it.ok = None if suites_ok else False


@item(3)
def i3(it, ctx):
    import lab_ace
    suites_ok = por_suites(it, ctx["suites"], SUITES[3], "suites (Windows: o ENOSPC fisico fica de fora, ver abaixo)")
    linux = ctx.get("linux")
    if linux is not None:
        it += f"Linux (Podman, tmpfs de 16 MiB em TARANTULA_TEST_SMALL_VOLUME, `cargo test -p tarantula-agent --test storage_guard --test artifacts`): codigo {linux['codigo']}; {linux['resumo']}"
        linux_ok = (linux["codigo"] == 0 and re.search(r"\b0 failed\b", linux["resumo"]) is not None and re.search(r"\b[1-9]\d* failed\b", linux["resumo"]) is None
                    and not linux.get("puladas"))
        if not linux_ok:
            it.achados.append(f"storage_guard no Linux nao ficou verde (ou pulou testes: {linux.get('puladas')}): {linux['resumo']}")
    else:
        linux_ok = None
        it.impedimento = "ENOSPC fisico (os 3 testes `storage_guard` com volume pequeno) NAO executado nesta rodada (--sem-linux ou Podman indisponivel); a prova deles e a de 13/11/2026 no Linux"
    if ctx["lab_ok"]:
        cen = aplicar_cenario(it, lab_ace.ace03_disco, "laboratorio (segundo AGENT com o estado num tmpfs de 16 MiB)")
        ctx["logs_extra"]["agent_small.log"] = getattr(cen, "logs", "") if cen is not None else ""
        it.estado = EXEC if cen is not None and linux_ok else PARCIAL
        it.ok = bool(cen is not None and cen.ok and suites_ok and linux_ok is not False)
    else:
        sem_laboratorio(it, ctx["lab_motivo"])
        it.ok = None if suites_ok else False


@item(4)
def i4(it, ctx):
    import lab_ace
    suites_ok = por_suites(it, ctx["suites"], SUITES[4], "suites")
    if ctx["lab_ok"]:
        cen = aplicar_cenario(it, lab_ace.ace03_artefato, "laboratorio")
        it.estado = EXEC if cen is not None else PARCIAL
        it.ok = bool(cen is not None and cen.ok and suites_ok)
    else:
        sem_laboratorio(it, ctx["lab_motivo"])
        it.ok = None if suites_ok else False
    it += "nao alcancado: artefato corrompido no SPOOL do AGENT (antes do upload) e o hash divergente no upload: `agent/artifacts`, `agent/artifacts_e2e` (e `server/artifacts`) -- contados acima."


# --- item 5: segredo nos logs ---------------------------------------------------------------------------------
def segredos_do_laboratorio() -> list[str]:
    """Os segredos CONHECIDOS do laboratorio (para contar, nunca imprimir): senhas, chaves, TOTP, token do NATS."""
    import lab_core
    st = lab_core.carregar()
    out: list[str] = []
    for k in ("pw", "keys"):
        out += [str(v) for v in st.get(k, {}).values()]
    out += [st.get("nats_token", ""), st.get("root_pw", ""), st.get("agent_master_key", ""), st.get("admin", {}).get("password", ""), st.get("admin", {}).get("totp", "")]
    for u in st.get("users", {}).values():
        out += [u.get("password", ""), u.get("totp", "")]
    sim = RAIZ / ".local" / "lab-sim" / "sim"
    for env in sim.glob("*/secret.env"):
        for linha in env.read_text(encoding="utf-8").splitlines():
            if "=" in linha and not linha.startswith("#"):
                k, v = linha.split("=", 1)
                if any(p in k for p in ("PASSWORD", "TOKEN", "COMMUNITY", "AUTH", "PRIV")) and len(v.strip()) >= 6:
                    out.append(v.strip().strip("'\""))
    try:
        import lab_ace
        out.append(lab_ace.SENHA_ERRADA)
    except Exception:  # noqa: BLE001
        pass
    return sorted({s for s in out if s and len(s) >= 6})


def ocorrencias(textos: dict[str, str], segredos: list[str]) -> dict[str, int]:
    return {nome: sum(t.count(s) for s in segredos) for nome, t in textos.items()}


@item(5)
def i5(it, ctx):
    import lab_core
    from lab_ace import logs_texto
    if not ctx["lab_ok"]:
        return sem_laboratorio(it, ctx["lab_motivo"])
    pasta = SAIDA / "logs"
    shutil.rmtree(pasta, ignore_errors=True)
    pasta.mkdir(parents=True, exist_ok=True)
    nomes = {"server": lab_core.SRV, "agent": lab_core.AGENT, "nts": lab_core.NTS, "postgres": lab_core.PG, "nats": lab_core.NATS, "client": lab_core.CLIENT}
    textos = {}
    for apelido, c in nomes.items():
        try:
            textos[apelido] = logs_texto(c)
        except Exception:  # noqa: BLE001
            textos[apelido] = ""
    textos.update({k: v for k, v in ctx["logs_extra"].items() if v})
    textos["evidencias_dos_cenarios"] = "\n".join(l for item_ in ctx["itens"] for l in item_.linhas)
    for apelido, t in textos.items():
        (pasta / f"{apelido}.log").write_text(t, encoding="utf-8")
    segredos = segredos_do_laboratorio()
    achados = ocorrencias(textos, segredos)
    it += f"logs varridos: {', '.join(f'{k} {len(v)} B' for k, v in textos.items())}; {len(segredos)} segredos conhecidos do laboratorio (so contagem, nunca impressos)"
    it += f"ocorrencias dos segredos conhecidos por log: {achados}"
    limpo = sum(achados.values()) == 0
    if not limpo:
        it.achados.append(f"segredo conhecido aparece em log: {achados}")
    # controle positivo 1: o MESMO contador acha um segredo plantado numa copia
    amostra = segredos[0]
    plantado = ocorrencias({"copia_do_log_do_server": textos["server"] + f"\nlinha plantada: senha={amostra}\n"}, segredos)
    ctrl1 = plantado["copia_do_log_do_server"] >= 1
    it += f"controle positivo 1 (segredo conhecido plantado numa COPIA do log do SERVER): ocorrencias={plantado['copia_do_log_do_server']} (tem de ser >= 1): {'ok' if ctrl1 else 'FALHOU'}"
    # varredura por padroes (tools/secret_scan.py) sobre os logs + controle positivo (URL com senha plantada)
    cod, out, err = py(str(RAIZ / "tools" / "secret_scan.py"), "scan", "--extra", str(pasta), timeout=900)
    it += f"secret_scan.py scan --extra logs/ => codigo {cod}; {ultimas(out + err, 2)}"
    ctrl_dir = SAIDA / "controle_positivo"
    shutil.rmtree(ctrl_dir, ignore_errors=True)
    ctrl_dir.mkdir(parents=True)
    plantado_url = "postgres://app:" + "Plantado-ace34-9f3k" + "@127.0.0.1/tarantula"  # montado aqui: o proprio script nao contem a URL (o scan do repositorio o acusaria)
    (ctrl_dir / "server.log").write_text(textos["server"] + f"\nconexao: {plantado_url}\n", encoding="utf-8")
    cod2, out2, err2 = py(str(RAIZ / "tools" / "secret_scan.py"), "scan", "--extra", str(ctrl_dir), timeout=900)
    ctrl2 = cod2 == 1 and "url-with-password" in (out2 + err2)
    it += f"controle positivo 2 (URL com senha plantada numa COPIA do log, mesmo scan): codigo {cod2} (tem de ser 1, regra url-with-password): {'ok' if ctrl2 else 'FALHOU'}"
    shutil.rmtree(ctrl_dir, ignore_errors=True)
    it.estado = EXEC
    it.ok = bool(limpo and cod == 0 and ctrl1 and ctrl2)
    if cod != 0:
        it.achados.append(f"secret_scan.py scan --extra logs/ saiu {cod}: {ultimas(out + err, 3)}")
    it += "limite: varre texto de log e as evidencias dos cenarios; NAO varre a memoria dos processos nem o disco do banco (a varredura ponta a ponta de tabelas/artefatos com a senha plantada e Rust: `credentials`, `credential_delivery`, `evaluation`)."


@item(6)
def i6(it, ctx):
    ok = por_suites(it, ctx["suites"], SUITES[6], "suites")
    it += "evidencia ANTERIOR do laboratorio ponta a ponta (NAO reexecutada nesta rodada: o cenario 4 espera 15 min): SERVER parado 75 s, AGENT segue vivo (`sync_unavailable`), volta (`sync_restored`) e entrega `8/8/0` e `4/4/0`; AGENT parado e religado conclui o mesmo job pendente; ver `homologacao/e2e-linux-lab-13-11-2026.md` 4.4"
    it.estado, it.ok = PARCIAL, ok
    it.impedimento = ("ACK perdido, replay e relogio alterado so existem nas suites Rust (nenhum cenario do laboratorio perde ACK de proposito); a prova de 30 dias offline e dimensionamento nao existe (P-70: sem VMs da matriz)")


@item(7)
def i7(it, ctx):
    ok = por_suites(it, ctx["suites"], SUITES[7], "suites")
    it += "regra: apos reinicio com relogio regressivo o AGENT recusa a amostra e fica `Untrusted`; autorizacao/credencial nao ganha validade (`time_anchor`, `time_anchor_ahead`); fonte NTS autenticada (`nts_time`)."
    it.estado, it.ok = EXEC, ok
    it.impedimento = "o mecanismo da referencia entre reinicios e a protecao do relogio do SO continuam PEN-018 (QUALIDADE.md); regressao de relogio de VM/host Windows nao exercitada (sem VM da matriz)"


# --------------------------------------------------------------------------------------------------------------
# Linux (ENOSPC fisico) e execucao
# --------------------------------------------------------------------------------------------------------------
def rodar_linux_storage_guard() -> dict | None:
    """`cargo test -p tarantula-agent --test storage_guard` no contêiner Rust com um tmpfs de 16 MiB como volume pequeno e um volume de
    compilacao PROPRIO (`tarantula_ace34_linux`): nunca o `tarantula-linux-target` de `tools/agent-linux-test.py` (de outro projeto)."""
    import podman_rust
    volume = os.environ.get("TARANTULA_E2ELAB_PREFIX", "tarantula_ace34_") + "linux"
    # o codigo de saida e o do cargo (um `| tail` o mascararia): grava, mostra o fim e sai com o codigo dele
    script = ("codigo=0; cargo test -p tarantula-agent --offline --locked --no-fail-fast --test storage_guard --test artifacts -- --nocapture > /tmp/sg.txt 2>&1 || codigo=$?; "
              "grep -E '^test result' /tmp/sg.txt; tail -n 30 /tmp/sg.txt; exit $codigo")
    extra = ["-v", f"{volume}:/tmp/target", "--tmpfs", "/tmp/small:rw,size=16m", "-e", "TARANTULA_TEST_SMALL_VOLUME=/tmp/small", "-e", "TARANTULA_TEST_REQUIRE_PLATFORM=1"]
    r = podman_rust.run(script, extra_podman_args=extra, capture_stdout=True)
    texto = (r.stdout or b"").decode("utf-8", "replace")
    (SAIDA / "linux_storage_guard.txt").write_text(texto, encoding="utf-8")
    resultados = re.findall(r"test result: [^\n]*", texto)
    puladas = len(re.findall(r"(?i)skipped:|PULADO:|SMALL_VOLUME (?:is )?not set", texto))  # o teste que volta cedo sem volume pequeno nao e ENOSPC fisico
    return {"codigo": r.returncode, "resumo": " || ".join(sorted(set(resultados))) if resultados else ultimas(texto, 2), "volume": volume, "puladas": puladas}


def relatorio(itens, titulo="Aceite da OND-03 (03-T22)"):
    linhas = [f"{titulo}, execucao de {date.today().isoformat()}"]
    for it in itens:
        linhas.append(f"\n[{it.n:>2}] {it.titulo}: {veredito(it)} ({it.estado})")
        linhas += [f"     {l}" for l in it.linhas]
        linhas += [f"     ACHADO: {a}" for a in it.achados]
        if it.impedimento:
            linhas.append(f"     IMPEDIMENTO/LIMITE: {it.impedimento}")
    return "\n".join(linhas)


def markdown(itens):
    out = ["| # | Item | Veredito | Estado | Achados |", "|---:|---|---|---|---:|"]
    out += [f"| {i.n} | {i.titulo} | **{veredito(i)}** | {i.estado} | {len(i.achados)} |" for i in itens]
    for i in itens:
        out += ["", f"#### {i.n}. {i.titulo}", "", f"Veredito: **{veredito(i)}** (estado {i.estado}).", ""]
        out += [(f"  - {l.strip()}" if l.startswith(" ") else f"- {l}") for l in i.linhas]
        out += [f"- **ACHADO:** {a}" for a in i.achados]
        if i.impedimento:
            out.append(f"- **Impedimento/limite:** {i.impedimento}")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--itens", help="lista (ex.: 1,2,5); padrao: todos")
    ap.add_argument("--reusar-suites", action="store_true", help="usa .local/accept_ond03/suites.json em vez de rodar o verificar")
    ap.add_argument("--sem-laboratorio", action="store_true", help="nao usa o laboratorio ponta a ponta (itens que dependem dele ficam IMPEDIDOS)")
    ap.add_argument("--sem-linux", action="store_true", help="nao roda o storage_guard no contêiner Linux (ENOSPC fisico fica NAO EXECUTADO)")
    ap.add_argument("--md", help="grava o resumo e os resultados em Markdown neste arquivo")
    ap.add_argument("--autoteste", action="store_true")
    a = ap.parse_args(argv)
    if a.autoteste:
        return autoteste()
    quer = sorted(int(x) for x in a.itens.split(",")) if a.itens else sorted(ITENS)
    alvo()
    SAIDA.mkdir(parents=True, exist_ok=True)
    nomes = sorted({s for n in quer for s in SUITES.get(n, [])})
    suites = rodar_suites(nomes, SAIDA, a.reusar_suites) if nomes else {}
    lab_ok, motivo = (False, "--sem-laboratorio") if a.sem_laboratorio else laboratorio_no_ar()
    linux = None
    if 3 in quer and not a.sem_linux:
        try:
            linux = rodar_linux_storage_guard()
        except Exception as e:  # noqa: BLE001
            linux = {"codigo": 2, "resumo": f"nao executou: {type(e).__name__}"}
    ctx = {"suites": suites, "lab_ok": lab_ok, "lab_motivo": motivo, "linux": linux, "logs_extra": {}, "itens": []}
    itens = []
    for n in quer:
        it = Item(n, TITULOS[n])
        ctx["itens"] = itens
        try:
            ITENS[n](it, ctx)
        except Exception as e:  # noqa: BLE001 - um item que quebra nao derruba os outros: vira achado dele
            it.estado, it.ok = PARCIAL, False
            it.achados.append(f"o roteiro do item falhou ao executar: {type(e).__name__}: {str(e)[:240]}")
        itens.append(it)
        print(f"[{n:>2}] {it.titulo}: {veredito(it)}", flush=True)
    arq = SAIDA / "resultado.json"  # acumula por item
    antigos = {d["n"]: Item(**d) for d in json.loads(arq.read_text(encoding="utf-8"))} if arq.exists() else {}
    antigos.update({it.n: it for it in itens})
    todos = [antigos[n] for n in sorted(antigos)]
    arq.write_text(json.dumps([i.__dict__ for i in todos], ensure_ascii=False, indent=1), encoding="utf-8")
    texto = relatorio(todos)
    (SAIDA / "resultado.txt").write_text(texto, encoding="utf-8")
    if a.md:
        Path(a.md).write_text(markdown(todos), encoding="utf-8")
    print("\n" + texto)
    return 1 if any(i.ok is False for i in todos) else 0


def autoteste() -> int:
    """Prova os auxiliares com um par bom/ruim, sem laboratorio nem Podman."""
    suites = {"tests": [["agent/x::a", "ok"], ["agent/x::b", "failed"], ["server/y::c", "ok"], ["agent/xx::d", "ok"]]}
    c = contagem(suites, ["agent/x"])
    assert c["total"] == 2 and c["nao_ok"] == ["agent/x::b = failed"], c  # `agent/xx` nao entra no prefixo `agent/x`
    it = Item(0, "t")
    assert not por_suites(it, suites, ["agent/x"], "r") and it.achados  # um teste falhou => item reprova
    it2 = Item(0, "t")
    assert por_suites(it2, suites, ["server/y"], "r") and not it2.achados
    assert not por_suites(Item(0, "t"), suites, ["nao/existe"], "r")  # nada rodou nao e verde
    assert ocorrencias({"a": "senha=Abc123 e Abc123", "b": "limpo"}, ["Abc123"]) == {"a": 2, "b": 0}  # contador acha o plantado
    ok, imp, fail = Item(1, "a"), Item(2, "b"), Item(3, "c")
    ok.estado, ok.ok = EXEC, True
    imp.estado = IMPED
    fail.estado, fail.ok = EXEC, False
    assert (veredito(ok), veredito(imp), veredito(fail)) == ("PASSA", "IMPEDIDO", "FALHA")
    print("autoteste ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
