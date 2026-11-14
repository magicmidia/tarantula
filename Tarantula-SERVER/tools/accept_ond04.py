#!/usr/bin/env python3
"""Aceite da OND-04 (04-T15, trilha ACE34): determinismo da avaliacao, maquina de estados da mudanca com falhas injetadas,
escrita offline autorizada x negada x tempo nao comprovado, prevencao de ciclo, correcao automatica presa ao hash (07-T18),
SMTP/webhook falsos e carga de avaliacao (medida, sem afirmar capacidade).

Estilo de `accept_ond06.py` e de `accept_ond03.py` (que fornece os auxiliares): itens numerados com veredito PASSA / FALHA / IMPEDIDO e
a PROVA. Duas fontes: o laboratorio ponta a ponta (`tools/e2e-lab`: SERVER e AGENT reais em contêineres Linux, persona `lab-write-ios`
com falhas injetadas, cenarios 41 a 43 de `lab_ace.py`; E3, nunca E4/E5) e as suites Rust (`tools/verificar.py run --suites`), que cobrem
o que o laboratorio nao alcanca (dito em cada item). Nada aqui altera equipamento real nem usa rede externa.

Uso (raiz do repositorio; CARGO_TARGET_DIR do slot da trilha; laboratorio no ar com TARANTULA_E2ELAB_PREFIX=tarantula_ace34_):
    python -X utf8 Tarantula-SERVER/tools/accept_ond04.py [--itens 1,2] [--reusar-suites] [--sem-laboratorio] [--carga N] [--md ARQ] [--autoteste]
Saida: `.local/accept_ond04/resultado.json|txt`; codigo 0 nenhum item FALHOU, 1 algum FALHOU, 2 uso/ambiente.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import accept_ond03 as base  # noqa: E402  (auxiliares comuns: suites, laboratorio, veredito, relatorio)
from accept_ond03 import EXEC, IMPED, PARCIAL, Item, aplicar_cenario, contagem, por_suites, sem_laboratorio, veredito  # noqa: E402

RAIZ = base.RAIZ
SAIDA = RAIZ / ".local" / "accept_ond04"

TITULOS = {
    1: "Determinismo da avaliacao: mesmo estado, mesmo resultado",
    2: "Maquina de estados da mudanca com falhas injetadas (rejeitada, parcial, desconexao => uncertain)",
    3: "Escrita offline: autorizada x negada x vencida x relogio nao comprovado (DEC-020/035/036)",
    4: "Prevencao de ciclo de correcao (a 4.a nao nasce)",
    5: "Correcao automatica presa ao hash do que foi autorizado (07-T18, remediation_changed)",
    6: "SMTP e webhook falsos locais (relé de laboratorio), nunca rede real",
    7: "Carga de avaliacao medida (volume moderado, sem afirmar capacidade)",
}

SUITES = {
    1: ["server/evaluation", "server/evaluation_runs", "server/evaluation_api", "server/evaluation_followup", "server/evaluation_guards", "server/policy_simulation"],
    2: ["server/changes", "server/changes_guard", "server/changes_model_rule", "server/changes_review", "agent/change_executor", "agent/change_e2e", "agent/write_e2e"],
    3: ["server/write_authorizations", "server/write_wiring", "agent/write_gate", "agent/time_anchor"],
    4: ["server/changes", "server/automation"],
    5: ["server/automation", "server/write_authorizations"],
    6: ["server/notifications", "server/notifications_egress", "server/notifications_inapp", "server/alerts_sources"],
    7: ["server/evaluation_perf"],
}

# Testes que PRECISAM existir e passar (nome: trecho do id). Quem renomeia o teste sem a prova correspondente reprova o item.
NOMINAIS = {
    1: ["server/evaluation::every_outcome_is_explained_and_the_same_inputs_change_nothing", "server/evaluation::missing_or_old_data_is_never_conformance",
        "server/evaluation::an_altered_or_oversized_artifact_is_an_error_and_never_compliance"],
    2: ["server/changes::an_uncertain_change_leaves_that_state_only_by", "server/changes::rejection_partial_effect", "server/changes_guard::the_database_refuses_every_transition",
        "agent/change_e2e::"],
    3: ["server/automation::writing_offline_needs_the_authorization_the_organization_and_the_ceiling_all_at_once", "agent/write_gate::"],
    4: ["server/automation::the_fourth_correction_in_a_day_does_not_exist"],
    5: ["server/automation::a_policy_republished_with_other_parameters_is_not_covered_until_the_administrator_renews",
        "server/automation::an_authorization_without_the_hash_of_what_it_authorizes_covers_nothing_until_renewed",
        "server/automation::the_database_confirms_only_the_remediation_the_administrator_authorized"],
    6: ["server/notifications::", "server/notifications_egress::"],
    7: ["server/evaluation_perf::measure_the_evaluation_of_many_assets_by_sixty_rules"],
}


def nominais(it: Item, suites: dict, n: int) -> bool:
    """Cada prova nominal do item existe e passou (o teste que sumiu ou foi renomeado nao deixa o item verde por omissao)."""
    pares = dict(suites.get("tests", [])) if isinstance(suites.get("tests", []), list) else suites.get("tests", {})
    ok = True
    for trecho in NOMINAIS.get(n, []):
        achados = {k: v for k, v in pares.items() if trecho in k}
        passou = bool(achados) and all(v in ("ok", "passed") for v in achados.values())
        it += f"prova nominal `{trecho}`: {len(achados)} teste(s), {'passou' if passou else 'NAO passou ou nao existe'}"
        if not passou:
            it.achados.append(f"prova nominal ausente ou falhando: {trecho}")
            ok = False
    return ok


ITENS: dict = {}


def item(n):
    def deco(f):
        ITENS[n] = f
        return f
    return deco


def com_laboratorio(it: Item, ctx: dict, funcao, rotulo: str, suites_ok: bool, noms_ok: bool, **extra) -> None:
    if ctx["lab_ok"]:
        cen = aplicar_cenario(it, funcao, rotulo)
        it.estado = EXEC if cen is not None else PARCIAL
        it.ok = bool(cen is not None and cen.ok and suites_ok and noms_ok)
    else:
        sem_laboratorio(it, ctx["lab_motivo"])
        it.ok = None if (suites_ok and noms_ok) else False


@item(1)
def i1(it, ctx):
    import lab_ace
    s = por_suites(it, ctx["suites"], SUITES[1], "suites")
    nm = nominais(it, ctx["suites"], 1)
    com_laboratorio(it, ctx, lab_ace.ace04_determinismo, "laboratorio (politica sobre configuracao coletada pelo AGENT real)", s, nm)
    it += "o que o laboratorio nao alcanca: o `unchanged` do mesmo estado em escala, a retirada/exclusao e a ordem de varreduras concorrentes -- em Rust (`evaluation_runs`, `evaluation_followup`)."


@item(2)
def i2(it, ctx):
    import lab_ace
    s = por_suites(it, ctx["suites"], SUITES[2], "suites")
    nm = nominais(it, ctx["suites"], 2)
    com_laboratorio(it, ctx, lab_ace.ace04_estados, "laboratorio (AGENT real escrevendo na persona `lab-write-ios`)", s, nm)
    it += ("o que o laboratorio nao alcanca: queda do AGENT/lease no meio da escrita (`uncertain` por lease), relatorio tardio do MESMO AGENT/ficha e de outro (recusado), "
           "cada par (de, para) das transicoes no banco e pelo dono do esquema -- em Rust (`changes`, `changes_guard`, `change_e2e`).")


@item(3)
def i3(it, ctx):
    import lab_ace
    s = por_suites(it, ctx["suites"], SUITES[3], "suites")
    nm = nominais(it, ctx["suites"], 3)
    com_laboratorio(it, ctx, lab_ace.ace04_offline, "laboratorio (NTS e SERVER parados de proposito)", s, nm)
    it.impedimento = ("autorizacao offline VENCIDA nao reexecutada: o teto minimo e 900 s (15 min) e a janela online e fixa em 15 min; a prova no laboratorio e a de 13/11/2026 "
                      "(`e2e-linux-lab-13-11-2026.md` 4.4, equipamento intacto) e a regra em Rust (`write_gate`, `change_e2e`); validade apos relogio regressivo em VM/Windows: sem VM da matriz (P-70)")
    if it.estado == EXEC:
        it.estado = PARCIAL


@item(4)
def i4(it, ctx):
    s = por_suites(it, ctx["suites"], SUITES[4], "suites")
    nm = nominais(it, ctx["suites"], 4)
    it.estado, it.ok = EXEC, bool(s and nm)
    it.impedimento = ("laboratorio ponta a ponta NAO alcanca: o ciclo conta mudancas NAO manuais (aprovacao ou automatica) por (ativo, politica, regra) em 24 h, o que exige politica `fix_*` com "
                      "`remediation`, opt-in da organizacao e da regra e autorizacao de automacao com TOTP; nao foi montado no laboratorio (custo) -- a prova e Rust, com controle positivo na 3.a")
    it.estado = PARCIAL


@item(5)
def i5(it, ctx):
    s = por_suites(it, ctx["suites"], SUITES[5], "suites")
    nm = nominais(it, ctx["suites"], 5)
    it.estado, it.ok = PARCIAL, bool(s and nm)
    it.impedimento = ("laboratorio ponta a ponta NAO alcanca a correcao automatica (mesmo motivo do item 4; alem disso nenhum modelo de PRODUCAO declara `error_patterns`, entao nenhuma acao e gravavel "
                      "fora do laboratorio, 07-T16); provado em Rust: republicar a politica com outros parametros nao e coberto ate o administrador renovar, autorizacao sem hash nao cobre nada, o banco confirma so a correcao autorizada")


@item(6)
def i6(it, ctx):
    s = por_suites(it, ctx["suites"], SUITES[6], "suites")
    nm = nominais(it, ctx["suites"], 6)
    it.estado, it.ok = PARCIAL, bool(s and nm)
    it.impedimento = ("laboratorio ponta a ponta IMPEDIDO: o webhook so fala HTTPS com a cadeia publica (`webpki-roots`; sem CA configuravel na v1, divida registrada em 04-T9) e o relé SMTP exige TLS "
                      "validado; um receptor de laboratorio com CA propria nao e aceito pelo SERVER real. Os receptores FALSOS locais (HTTPS e SMTP com STARTTLS/TLS implicito, CA de teste, resolvedor roteirizado) "
                      "estao nas suites Rust acima, em loopback, sem rede real")


@item(7)
def i7(it, ctx):
    s = por_suites(it, ctx["suites"], SUITES[7], "suites")
    nm = nominais(it, ctx["suites"], 7)
    saida = ctx["carga_saida"]
    medida = saida.read_text(encoding="utf-8").strip() if saida.exists() else ""
    it += f"carga: EVAL_PERF_ASSETS={ctx['carga']} ativos x 60 regras, banco descartavel do verificar, saida do proprio teste: {medida[:700] or '(sem arquivo de saida)'}"
    if not medida:
        it.achados.append("a medicao nao gravou saida (EVAL_PERF_OUT): numero nao registrado")
    it += "NAO e capacidade: nao ha SLA, nem projecao para 10 000 ativos (DEC-015); o teste so afirma o que vale em qualquer tamanho: todo par e avaliado, a segunda passada nao escreve e a trilha tem uma mudanca por regra."
    it.estado, it.ok = EXEC, bool(s and nm and medida)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--itens", help="lista (ex.: 1,2,3); padrao: todos")
    ap.add_argument("--reusar-suites", action="store_true", help="usa .local/accept_ond04/suites.json em vez de rodar o verificar")
    ap.add_argument("--sem-laboratorio", action="store_true")
    ap.add_argument("--carga", type=int, default=500, help="ativos da medicao de carga (padrao 500; o teste usa 12 sem isto)")
    ap.add_argument("--md", help="grava o resumo e os resultados em Markdown neste arquivo")
    ap.add_argument("--autoteste", action="store_true")
    a = ap.parse_args(argv)
    if a.autoteste:
        return autoteste()
    quer = sorted(int(x) for x in a.itens.split(",")) if a.itens else sorted(ITENS)
    base.alvo()
    SAIDA.mkdir(parents=True, exist_ok=True)
    carga_saida = SAIDA / "carga.txt"
    if not a.reusar_suites:  # com --reusar-suites a medicao da rodada anterior (carga.txt) continua valendo
        carga_saida.unlink(missing_ok=True)
    nomes = sorted({s for n in quer for s in SUITES.get(n, [])})
    suites = base.rodar_suites(nomes, SAIDA, a.reusar_suites, env_extra={"EVAL_PERF_ASSETS": str(a.carga), "EVAL_PERF_OUT": str(carga_saida)}) if nomes else {}
    lab_ok, motivo = (False, "--sem-laboratorio") if a.sem_laboratorio else base.laboratorio_no_ar()
    ctx = {"suites": suites, "lab_ok": lab_ok, "lab_motivo": motivo, "carga": a.carga, "carga_saida": carga_saida}
    itens = []
    for n in quer:
        it = Item(n, TITULOS[n])
        try:
            ITENS[n](it, ctx)
        except Exception as e:  # noqa: BLE001 - um item que quebra nao derruba os outros
            it.estado, it.ok = PARCIAL, False
            it.achados.append(f"o roteiro do item falhou ao executar: {type(e).__name__}: {str(e)[:240]}")
        itens.append(it)
        print(f"[{n:>2}] {it.titulo}: {veredito(it)}", flush=True)
    arq = SAIDA / "resultado.json"
    antigos = {d["n"]: Item(**d) for d in json.loads(arq.read_text(encoding="utf-8"))} if arq.exists() else {}
    antigos.update({it.n: it for it in itens})
    todos = [antigos[n] for n in sorted(antigos)]
    arq.write_text(json.dumps([i.__dict__ for i in todos], ensure_ascii=False, indent=1), encoding="utf-8")
    texto = base.relatorio(todos, "Aceite da OND-04 (04-T15)")
    (SAIDA / "resultado.txt").write_text(texto, encoding="utf-8")
    if a.md:
        Path(a.md).write_text(base.markdown(todos), encoding="utf-8")
    print("\n" + texto)
    return 1 if any(i.ok is False for i in todos) else 0


def autoteste() -> int:
    """Par bom/ruim das provas nominais (sem laboratorio nem Podman)."""
    suites = {"tests": [["server/x::the_fourth_one", "ok"], ["server/x::other", "failed"], ["server/y::z", "ok"]]}
    NOMINAIS[99] = ["server/x::the_fourth_one"]
    it = Item(99, "t")
    assert nominais(it, suites, 99) and not it.achados
    NOMINAIS[98] = ["server/x::other"]  # existe mas falhou
    assert not nominais(Item(98, "t"), suites, 98)
    NOMINAIS[97] = ["server/x::renomeado"]  # sumiu
    it97 = Item(97, "t")
    assert not nominais(it97, suites, 97) and it97.achados
    assert contagem(suites, ["server/x"])["total"] == 2
    print("autoteste ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
