#!/usr/bin/env python3
"""Paridade OpenAPI <-> CLI <-> TUI (06-T7 do CONTRATO-CLI).

Liga `protocol/admin.openapi.yaml` ao manifesto `crates/cli/parity.json`: toda operacao tem comando da CLI E tela da
TUI, ou uma isencao documentada (texto, decisao, quem aprovou); isencao sem operacao e entrada sem operacao tambem
falham. A outra ponta (manifesto <-> codigo) e dos testes Rust (`crates/cli/tests/coverage.rs`, `src/tui/registry.rs`).

Uso (de qualquer pasta, Windows incluido):
    python -X utf8 tools/check_parity.py [--estrito | --informativo] [--json] [--exigir-decisao]
    python -X utf8 tools/check_parity.py --tabela             # tabela oficial operacao -> comando -> tela -> isencao
    python -X utf8 tools/check_parity.py --verificar-doc      # o inventario de 06-T4-cli.md nao envelheceu
    python -X utf8 tools/check_parity.py --atualizar-doc      # reescreve o trecho entre os marcadores
    python -X utf8 tools/check_parity.py --autoteste          # prova cada regra com um par bom/ruim

Codigos de saida: 0 conforme (ou modo informativo); 1 violacoes em modo estrito; 2 OpenAPI, manifesto ou documento
fora do formato lido (nenhuma regra avaliada). O padrao e o informativo ate o aceite da OND-06 (06-T11); o CI e
`tools/verificar.py` usam `--estrito`. So biblioteca padrao; o YAML e lido por `openapi_lint` (sem PyYAML). A saida
nunca traz trecho do corpo da OpenAPI nem segredo: so nomes de operacao, comando e tela.
"""

import contextlib
import io
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import openapi_lint  # noqa: E402  (mesma pasta; leitor de YAML sem PyYAML)

RAIZ = Path(__file__).resolve().parent.parent
OPENAPI = RAIZ / "protocol" / "admin.openapi.yaml"
MANIFESTO = RAIZ / "crates" / "cli" / "parity.json"
DOC = RAIZ.parent / "docs" / "arquitetura" / "ond06" / "06-T4-cli.md"
INICIO, FIM = "<!-- parity:begin -->", "<!-- parity:end -->"
ACESSO = {"role": "R", "denied": "D", "self": "T"}  # coluna `token` do inventario
COMPARTILHADOS = {"whoami"}  # unico comando que o contrato (06-T4) manda unir duas operacoes de proposito
DECISAO = re.compile(r"(DEC-\d+|Pergunta \d+)")  # `--exigir-decisao`: a decisao citada e uma DEC ou uma Pergunta
SUPERFICIES = ("cli", "tui")

CATEGORIAS = {
    "sem_entrada": "operacao da OpenAPI sem entrada no manifesto",
    "sem_cli": "sem comando da CLI e sem isencao `exempt.cli`",
    "sem_tui": "sem tela da TUI e sem isencao `exempt.tui`",
    "isencao": "isencao citada que nao existe em `exemptions` ou sem text/decision/approved_by",
    "isencao_conflito": "tem comando/tela E isencao para a mesma superficie",
    "isencao_orfa": "isencao definida e nunca usada",
    "obsoleta": "entrada do manifesto sem operacao na OpenAPI",
    "acesso": "`x-service-access` ausente ou fora de role/denied/self",
    "colisao": "mesmo comando para operacoes diferentes sem `shared: true`",
    "shared": "`shared: true` sem `shared_reason`, ou em comando que o contrato nao nomeia (so `whoami`)",
    "vazio": "`cli`/`tui` presente mas vazio (texto em branco, lista ou objeto vazio)",
    "decisao": "(`--exigir-decisao`) isencao com `approved_by` pendente ou `decision` que nao cita DEC-n/Pergunta n",
    "pending": "item de `pending` sem onda/data, ou que ja tem operacao na OpenAPI",
}


class ErroFormato(Exception):
    pass


def ler_operacoes(texto):
    """`operationId -> (METODO, caminho, x-service-access)` na ordem do documento."""
    doc, _avisos = openapi_lint.ler_contrato(texto)
    ops = {}
    for caminho, metodo, op, _item in openapi_lint._operacoes(doc):
        ident = op.get("operationId")
        if not isinstance(ident, str) or ident in ops:
            raise ErroFormato(f"operationId ausente ou repetido em {metodo.upper()} {caminho}")
        ops[ident] = (metodo.upper(), caminho, op.get("x-service-access"))
    return ops


def validar_manifesto(m):
    if not isinstance(m, dict) or m.get("version") != 1:
        raise ErroFormato("manifesto: `version` precisa ser 1")
    if not isinstance(m.get("operations"), dict) or not isinstance(m.get("exemptions"), dict):
        raise ErroFormato("manifesto: `operations` e `exemptions` precisam ser objetos")
    if not isinstance(m.get("pending", []), list):
        raise ErroFormato("manifesto: `pending` precisa ser lista")
    for ident, e in m["operations"].items():
        if not isinstance(e, dict) or not isinstance(e.get("exempt", {}), dict):
            raise ErroFormato(f"manifesto: entrada `{ident}` malformada")


def avaliar(ops, m, exigir_decisao=False):
    """`categoria -> [textos]` (so as categorias com achado)."""
    validar_manifesto(m)
    ach = defaultdict(list)
    entradas, isencoes = m["operations"], m["exemptions"]
    usadas = set()
    for ident in ops:
        if ident not in entradas:
            ach["sem_entrada"].append(ident)
    for ident, e in entradas.items():
        if ident not in ops:
            ach["obsoleta"].append(ident)
            continue
        isentas = e.get("exempt", {})
        for sup in SUPERFICIES:
            if sup in e and not (isinstance(e[sup], str) and e[sup].strip()):
                ach["vazio"].append(f"{ident}: {sup}")
            codigo = isentas.get(sup)
            if codigo is not None:
                usadas.add(codigo)
                d = isencoes.get(codigo)
                ok = isinstance(d, dict) and all(isinstance(d.get(k), str) and d[k].strip() for k in ("text", "decision", "approved_by"))
                if not ok:
                    ach["isencao"].append(f"{ident}: {codigo} ({sup})")
            if sup in e and codigo is not None:
                ach["isencao_conflito"].append(f"{ident}: {sup}")
            elif sup not in e and codigo is None:
                ach["sem_" + sup].append(ident)
        if ops[ident][2] not in ACESSO:
            ach["acesso"].append(ident)
    for codigo in isencoes:
        if codigo not in usadas:
            ach["isencao_orfa"].append(codigo)
    if exigir_decisao:
        for codigo, d in isencoes.items():
            if not isinstance(d, dict):
                continue
            if "pendente" in str(d.get("approved_by", "")).lower() or not DECISAO.search(str(d.get("decision", ""))):
                ach["decisao"].append(codigo)
    comandos = defaultdict(list)
    for ident, e in entradas.items():
        if isinstance(e.get("cli"), str) and ident in ops:
            comandos[e["cli"]].append(ident)
        if e.get("shared") is True and (not str(e.get("shared_reason", "")).strip() or e.get("cli") not in COMPARTILHADOS):
            ach["shared"].append(ident)
    for cmd, ids in comandos.items():
        if len(ids) > 1 and not all(entradas[i].get("shared") is True for i in ids):
            ach["colisao"].append(f"`{cmd}`: {', '.join(sorted(ids))}")
    for item in m.get("pending", []):
        nome = item.get("capability", "?") if isinstance(item, dict) else "?"
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item[k].strip() for k in ("capability", "wave", "date")):
            ach["pending"].append(f"{nome}: falta capability/wave/date")
            continue
        if not isinstance(item.get("operations", []), list):
            ach["pending"].append(f"{nome}: `operations` precisa ser lista")
            continue
        for ident in item.get("operations", []):
            if ident in ops:
                ach["pending"].append(f"{nome}: `{ident}` ja existe na OpenAPI (saia de pending)")
    return dict(ach)


def contagens(ops, m):
    e = m["operations"]
    return {
        "operacoes": len(ops),
        "com_cli": sum(1 for i in ops if "cli" in e.get(i, {})),
        "com_tui": sum(1 for i in ops if "tui" in e.get(i, {})),
        "isencoes": sum(len(x.get("exempt", {})) for i, x in e.items() if i in ops),
        "pending": len(m.get("pending", [])),
    }


def tabela(ops, m):
    """O trecho oficial do inventario, marcadores incluidos (a fonte do `--verificar-doc`)."""
    e = m["operations"]
    linhas = [INICIO, "| operationId | método e rota (`/api/v1`) | CLI | TUI (tela:ação) | token | isenção |", "|---|---|---|---|---|---|"]
    for ident, (metodo, caminho, acesso) in ops.items():
        x = e.get(ident, {})
        isentas = x.get("exempt", {})
        cli = f"`tarantula {x['cli']}`" if "cli" in x else "—"
        tui = f"`{x['tui']}`" if "tui" in x else "—"
        rota = caminho.replace("/organizations/{organizationId}", "/o/{o}")
        linhas.append(f"| `{ident}` | {metodo} `{rota}` | {cli} | {tui} | {ACESSO.get(acesso, '?')} | {', '.join(isentas[s] for s in SUPERFICIES if s in isentas)} |")
    c = contagens(ops, m)
    linhas += ["", f"Gerado por `tools/check_parity.py --tabela`: **{c['operacoes']}** operações, **{c['com_cli']}** com comando da CLI, **{c['com_tui']}** com tela da TUI, **{c['isencoes']}** isenções, **{c['pending']}** pendentes.", FIM]
    return "\n".join(linhas)


def trecho(texto):
    i, f = texto.find(INICIO), texto.find(FIM)
    if i < 0 or f < i:
        raise ErroFormato("o documento nao tem os marcadores parity:begin/parity:end")
    return i, f + len(FIM)


def comparar_doc(texto, ops, m):
    """Lista de diferencas entre o trecho do documento e o gerado (vazia = em dia)."""
    i, f = trecho(texto)
    atual = texto[i:f].replace("\r\n", "\n")
    novo = tabela(ops, m)
    if atual == novo:
        return []
    antigas = {l for l in atual.splitlines()}
    novas = {l for l in novo.splitlines()}
    return [f"falta no documento: {l[:90]}" for l in novo.splitlines() if l not in antigas][:15] + [
        f"sobra no documento: {l[:90]}" for l in atual.splitlines() if l not in novas
    ][:15]


def relatorio(achados, c, estrito):
    print(f"check_parity ({'estrito' if estrito else 'informativo'}): {c['operacoes']} operações, {c['com_cli']} com CLI, "
          f"{c['com_tui']} com TUI, {c['isencoes']} isenções, {c['pending']} pendentes")
    total = 0
    for cat, itens in achados.items():
        total += len(itens)
        print(f"VIOLAÇÃO {cat} ({CATEGORIAS.get(cat, cat)}): {len(itens)}")
        for item in itens[:30]:
            print(f"  - {item}")
    print(f"Resumo: {total} violação(ões)")
    return total


def codigo(total, estrito):
    return 1 if total and estrito else 0


def principal(argv):
    if "--autoteste" in argv:
        return autoteste()
    estrito = "--estrito" in argv
    try:
        ops = ler_operacoes(OPENAPI.read_text(encoding="utf-8"))
        m = json.loads(MANIFESTO.read_text(encoding="utf-8"))
        validar_manifesto(m)
        if "--tabela" in argv:
            print(tabela(ops, m))
            return 0
        doc = DOC.read_text(encoding="utf-8") if "--verificar-doc" in argv or "--atualizar-doc" in argv else ""
        if "--atualizar-doc" in argv:
            i, f = trecho(doc)
            DOC.write_text(doc[:i] + tabela(ops, m) + doc[f:], encoding="utf-8", newline="")
            print(f"check_parity: trecho atualizado em {DOC}")
            return 0
        achados = avaliar(ops, m, "--exigir-decisao" in argv)
        if "--verificar-doc" in argv:
            dif = comparar_doc(doc, ops, m)
            if dif:
                achados["inventario_desatualizado"] = dif + ["rode `--atualizar-doc`"]
    except (OSError, ValueError, openapi_lint.ErroYAML, ErroFormato) as erro:
        print(f"ERRO: {erro}")
        return 2
    c = contagens(ops, m)
    if "--json" in argv:
        print(json.dumps({"contagens": c, "violacoes": achados}, ensure_ascii=False, indent=1))
        total = sum(len(v) for v in achados.values())
    else:
        total = relatorio(achados, c, estrito)
    return codigo(total, estrito)


# --- autoteste: um par bom/ruim por regra -----------------------------------------------------------------------------


def _yaml(*ids, acesso="role"):
    corpo = "".join(f"  /r{i}:\n    get:\n      operationId: {i}\n      x-service-access: {acesso}\n" for i in ids)
    return "openapi: 3.1.0\npaths:\n" + corpo


def _op(cli="a b", tui="tela:view"):
    return {"cli": cli, "tui": tui}


def _manifesto(operations, exemptions=None, pending=None):
    return {"version": 1, "operations": operations, "exemptions": exemptions or {}, "pending": pending or []}


_ISENCAO = {"E-1": {"text": "motivo da isencao", "decision": "DEC-1", "approved_by": "Gerente"}}


def autoteste():
    erros = []

    def caso(nome, ops, m, categoria):
        """O ruim dispara exatamente `categoria`; `categoria=None` e o bom (nenhuma violacao)."""
        obtido = sorted(avaliar(ops, m))
        esperado = [categoria] if categoria else []
        if obtido != esperado:
            erros.append(f"{nome}: obtido {obtido}, esperado {esperado}")

    um = ler_operacoes(_yaml("opA"))
    caso("bom: operacao completa", um, _manifesto({"opA": _op()}), None)
    caso("1 operacao sem entrada", um, _manifesto({}), "sem_entrada")
    caso("1 fantasma (controle positivo)", ler_operacoes(_yaml("opA", "opFantasma")), _manifesto({"opA": _op()}), "sem_entrada")
    caso("2 sem CLI", um, _manifesto({"opA": {"tui": "t:v"}}), "sem_cli")
    caso("2 sem TUI", um, _manifesto({"opA": {"cli": "a b"}}), "sem_tui")
    caso("2 isencao de TUI documentada", um, _manifesto({"opA": {"cli": "a b", "exempt": {"tui": "E-1"}}}, _ISENCAO), None)
    caso("2 isencao inexistente", um, _manifesto({"opA": {"cli": "a b", "exempt": {"tui": "E-9"}}}), "isencao")
    caso("2 isencao sem decisao", um, _manifesto({"opA": {"cli": "a b", "exempt": {"tui": "E-1"}}}, {"E-1": {"text": "x", "decision": " ", "approved_by": "G"}}), "isencao")
    caso("2 isencao orfa", um, _manifesto({"opA": _op()}, _ISENCAO), "isencao_orfa")
    caso("2 comando e isencao juntos", um, _manifesto({"opA": {"cli": "a b", "tui": "t:v", "exempt": {"tui": "E-1"}}}, _ISENCAO), "isencao_conflito")
    caso("3 entrada obsoleta", um, _manifesto({"opA": _op(), "opB": _op("c d")}), "obsoleta")
    caso("4 x-service-access ausente", ler_operacoes(_yaml("opA").replace("      x-service-access: role\n", "")), _manifesto({"opA": _op()}), "acesso")
    caso("4 x-service-access invalido", ler_operacoes(_yaml("opA", acesso="maybe")), _manifesto({"opA": _op()}), "acesso")
    dois = ler_operacoes(_yaml("opA", "opB"))
    caso("5 colisao de comando", dois, _manifesto({"opA": _op(), "opB": _op()}), "colisao")
    comp = {"shared": True, "shared_reason": "une duas operacoes de proposito"}
    caso("5 comando compartilhado de proposito", dois, _manifesto({"opA": {**_op("whoami"), **comp}, "opB": {**_op("whoami"), **comp}}), None)
    caso("5 shared so de um lado ainda colide", dois, _manifesto({"opA": {**_op("whoami"), **comp}, "opB": _op("whoami")}), "colisao")
    caso("5 shared com motivo e comando nomeado", ler_operacoes(_yaml("opA")), _manifesto({"opA": {**_op("whoami"), **comp}}), None)
    caso("5 shared sem motivo", ler_operacoes(_yaml("opA")), _manifesto({"opA": {**_op("whoami"), "shared": True}}), "shared")
    caso("5 shared em comando que o contrato nao nomeia", ler_operacoes(_yaml("opA")), _manifesto({"opA": {**_op(), **comp}}), "shared")
    caso("7 cli vazio", um, _manifesto({"opA": {"cli": " ", "tui": "t:v"}}), "vazio")
    caso("7 tui lista vazia", um, _manifesto({"opA": {"cli": "a b", "tui": []}}), "vazio")
    pend = {"capability": "backup", "wave": "OND-07", "date": "2026-11-12"}
    caso("6 pending bem formado", um, _manifesto({"opA": _op()}, pending=[pend]), None)
    caso("6 pending sem onda", um, _manifesto({"opA": _op()}, pending=[{"capability": "x", "date": "2026-11-12"}]), "pending")
    caso("6 pending.operations nao e lista", um, _manifesto({"opA": _op()}, pending=[{**pend, "operations": "opA"}]), "pending")
    caso("6 pending que ja existe", um, _manifesto({"opA": _op()}, pending=[{**pend, "operations": ["opA"]}]), "pending")

    # `--exigir-decisao`: so aparece com a flag; a isencao com DEC e aprovador definido passa
    pendente = {"E-1": {"text": "x", "decision": "DEC-7", "approved_by": "pendente (provisorio)"}}
    solta = {"E-1": {"text": "x", "decision": "Gerente, 12/11", "approved_by": "Gerente"}}
    isenta = _manifesto({"opA": {"cli": "a b", "exempt": {"tui": "E-1"}}}, pendente)
    if avaliar(um, isenta) or avaliar(um, isenta, True) != {"decisao": ["E-1"]}:
        erros.append("--exigir-decisao: aprovador pendente")
    if avaliar(um, _manifesto(isenta["operations"], solta), True) != {"decisao": ["E-1"]}:
        erros.append("--exigir-decisao: decisao fora de DEC-n/Pergunta n")
    if avaliar(um, _manifesto(isenta["operations"], _ISENCAO), True):
        erros.append("--exigir-decisao: isencao em ordem acusada")
    # tabela e documento: bom passa, uma celula alterada falha, restaurar passa
    m = _manifesto({"opA": _op()})
    bloco = tabela(um, m)
    doc = f"antes\n{bloco}\ndepois\n"
    if comparar_doc(doc, um, m):
        erros.append("doc em dia foi acusado")
    if not comparar_doc(doc.replace("tarantula a b", "tarantula a c"), um, m):
        erros.append("celula alterada nao foi acusada")
    if comparar_doc(doc.replace("\n", "\r\n"), um, m):
        erros.append("fim de linha CRLF acusado")
    if not comparar_doc(doc, ler_operacoes(_yaml("opA", "opB")), _manifesto({"opA": _op(), "opB": _op("c d")})):
        erros.append("operacao nova fora do documento nao foi acusada")
    try:
        trecho("sem marcadores")
        erros.append("documento sem marcadores aceito")
    except ErroFormato:
        pass
    # o modo estrito falha e o informativo nao: o mesmo achado, o codigo muda
    for e, esperado in ((True, 1), (False, 0)):
        with contextlib.redirect_stdout(io.StringIO()):
            total = relatorio(avaliar(um, _manifesto({})), contagens(um, _manifesto({})), e)
        if codigo(total, e) != esperado:
            erros.append(f"estrito={e}: codigo de saida inesperado")
    for e in erros:
        print("FALHA:", e)
    print("autoteste:", "OK" if not erros else f"{len(erros)} falha(s)")
    return 0 if not erros else 1


if __name__ == "__main__":
    sys.exit(principal(sys.argv[1:]))
