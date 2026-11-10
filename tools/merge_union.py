#!/usr/bin/env python3
"""Resolve conflitos MECANICOS de integracao quando os dois lados apenas ACRESCENTAM.

Subcomandos (Python stdlib; Windows: `python -X utf8 tools/merge_union.py ...`):

  manifest <arquivo>
      tests/fixtures/migrations.sha256: remove os marcadores, une as linhas, ordena por numero/nome
      da migracao e preserva o fim de linha do arquivo (CRLF ou LF). Recusa a mesma migracao com
      hashes diferentes (migracao integrada e imutavel) e linha fora do formato `sha256  nome`.

  openapi <ours> <theirs> <base> <saida>
      Une `paths` e `components.schemas|parameters|responses` NOVOS do lado `theirs` sobre `ours`
      (tres arquivos sem marcadores, por exemplo `git show :2:f`, `:3:f`, `:1:f`). Chave que existe
      nos dois lados com conteudo diferente, ou chave existente que `theirs` alterou/removeu, nao e
      acrescimo: recusa, avisa e nao escreve a saida. Depois rode
      `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py <saida>`.

  text <arquivo>
      Documento (Markdown etc.) com marcadores onde os dois lados acrescentam secoes: mantem
      os dois (primeiro ours, depois theirs). Com marcadores diff3 (`|||||||`) confere que cada lado
      contem a base; sem base, avisa para conferir.

FORA DO ESCOPO: Rust (enum, `match`, matriz de capacidades, registro de rotas) e qualquer conflito em
que um lado altera o que o outro tambem alterou. Esses se resolvem a mao. Codigos de saida: 0 resolvido
(ou sem conflito), 2 recusado/erro (nada foi escrito).
"""
import argparse
import re
import sys
from pathlib import Path

MARKER = re.compile(r"^(<{7}|={7}|>{7}|\|{7})(?: .*)?$")


class Refuse(Exception):
    pass


def read_text(path):
    return Path(path).read_bytes().decode("utf-8")


def detect_eol(text):
    return "\r\n" if "\r\n" in text else "\n"


def hunks(lines):
    """Divide linhas (com EOL) em ('plain', [l]) e ('conflict', ours, base|None, theirs)."""
    out, plain, i = [], [], 0
    while i < len(lines):
        m = MARKER.match(lines[i].rstrip("\r\n"))
        if not m:
            plain.append(lines[i])
            i += 1
            continue
        if m.group(1) != "<" * 7:
            raise Refuse("marcador fora de lugar na linha %d: %r" % (i + 1, lines[i].rstrip()))
        if plain:
            out.append(("plain", plain))
            plain = []
        ours, base, theirs, start = [], None, [], i + 1
        cur = ours
        i += 1
        while True:
            if i >= len(lines):
                raise Refuse("conflito aberto na linha %d sem fechamento" % start)
            kind = MARKER.match(lines[i].rstrip("\r\n"))
            if kind and kind.group(1) == "|" * 7:
                base = []
                cur = base
            elif kind and kind.group(1) == "=" * 7:
                cur = theirs
            elif kind and kind.group(1) == ">" * 7:
                i += 1
                break
            elif kind:
                raise Refuse("marcador aninhado na linha %d" % (i + 1))
            else:
                cur.append(lines[i])
            i += 1
        out.append(("conflict", ours, base, theirs))
    if plain:
        out.append(("plain", plain))
    return out


# ---------- manifest ----------

LINE = re.compile(r"^([0-9a-f]{64})  (\S+)$")


def merge_manifest(text):
    eol = detect_eol(text)
    entries, n_conflicts = {}, 0
    for h in hunks(text.splitlines(keepends=True)):
        parts = [h[1]] if h[0] == "plain" else [h[1], h[3]]  # a base (h[2]) e descartada
        n_conflicts += h[0] == "conflict"
        for part in parts:
            for raw in part:
                line = raw.rstrip("\r\n")
                if not line.strip():
                    continue
                m = LINE.match(line)
                if not m:
                    raise Refuse("linha fora do formato `sha256  nome`: %r" % line)
                digest, name = m.groups()
                if entries.get(name, digest) != digest:
                    raise Refuse("migracao %s com dois hashes (%s... e %s...): migracao integrada e imutavel; nao e acrescimo"
                                 % (name, entries[name][:12], digest[:12]))
                entries[name] = digest

    def key(name):
        num = re.match(r"\d+", name)
        return (int(num.group()) if num else 10**9, name)

    body = "".join("%s  %s%s" % (entries[n], n, eol) for n in sorted(entries, key=key))
    return body, n_conflicts


# ---------- text ----------

def merge_text(text):
    eol = detect_eol(text)
    warnings, out, n = [], [], 0
    for h in hunks(text.splitlines(keepends=True)):
        if h[0] == "plain":
            out.extend(h[1])
            continue
        _, ours, base, theirs = h
        n += 1

        def is_subsequence(needle, hay):
            it = iter(hay)
            return all(any(x == y for y in it) for x in needle)

        if base is None:
            warnings.append("conflito %d sem base (diff3): confira que os dois lados so acrescentam" % n)
        elif not (is_subsequence(base, ours) and is_subsequence(base, theirs)):
            raise Refuse("conflito %d: um dos lados altera ou remove texto da base; nao e acrescimo" % n)
        if ours == theirs:
            out.extend(ours)
            continue
        if ours and not ours[-1].endswith("\n"):
            ours = ours[:-1] + [ours[-1] + eol]
        out.extend(ours)
        first = theirs[0].strip() if theirs else ""
        if ours and first.startswith("#") and ours[-1].strip():
            out.append(eol)
        out.extend(theirs)
    return "".join(out), n, warnings


# ---------- openapi ----------

def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _is_content(line):
    return line.strip() != "" and not line.lstrip().startswith("#")


def _region_end(lines, start, max_indent):
    """Primeira linha apos `start` com recuo <= max_indent (conteudo), ou o fim."""
    for i in range(start, len(lines)):
        if _is_content(lines[i]) and _indent(lines[i]) <= max_indent:
            return i
    return len(lines)


def _blocks(lines, start, end, indent):
    blocks, cur = {}, None
    for i in range(start, end):
        line = lines[i]
        if _is_content(line) and _indent(line) == indent and ":" in line:
            cur = line.strip().split(":", 1)[0].strip("'\"")
            if cur in blocks:
                raise Refuse("chave duplicada `%s` no mesmo arquivo" % cur)
            blocks[cur] = []
        if cur is not None:
            blocks[cur].append(line)
    return {k: "\n".join(_trim(v)) for k, v in blocks.items()}, {k: _trim(v) for k, v in blocks.items()}


def _trim(block):
    block = list(block)
    while block and not block[-1].strip():
        block.pop()
    return block


def _sections(lines):
    """nome -> (inicio, fim, recuo dos itens). paths: itens a 2 espacos; components.*: a 4."""
    found = {}
    for i, line in enumerate(lines):
        if line == "paths:":
            found["paths"] = (i + 1, _region_end(lines, i + 1, 0), 2)
        elif line == "components:":
            end = _region_end(lines, i + 1, 0)
            for j in range(i + 1, end):
                m = re.match(r"^  (schemas|parameters|responses):\s*$", lines[j])
                if m:
                    found[m.group(1)] = (j + 1, _region_end(lines, j + 1, 2), 4)
    return found


def merge_openapi(ours_t, theirs_t, base_t):
    eol = detect_eol(ours_t)
    split = lambda t: t.replace("\r\n", "\n").split("\n")
    ours, theirs, base = split(ours_t), split(theirs_t), split(base_t)
    for name, lines in (("ours", ours), ("theirs", theirs), ("base", base)):
        if any(MARKER.match(x) for x in lines):
            raise Refuse("%s ainda tem marcadores de conflito; passe os tres arquivos limpos" % name)
    so, st, sb = _sections(ours), _sections(theirs), _sections(base)
    problems, plan = [], []
    for sec in ("paths", "schemas", "parameters", "responses"):
        if sec not in st:
            continue
        if sec not in so:
            problems.append("secao `%s` existe em theirs e nao em ours" % sec)
            continue
        indent = so[sec][2]
        o_txt, o_lines = _blocks(ours, so[sec][0], so[sec][1], indent)
        t_txt, t_lines = _blocks(theirs, st[sec][0], st[sec][1], indent)
        b_txt = _blocks(base, sb[sec][0], sb[sec][1], indent)[0] if sec in sb else {}
        add = []
        for k, v in t_txt.items():
            if k in b_txt:
                if v != b_txt[k] and o_txt.get(k) != v:
                    problems.append("%s: `%s` existia na base e theirs a alterou (nao e acrescimo)" % (sec, k))
            elif k in o_txt:
                if o_txt[k] != v:
                    problems.append("%s: `%s` existe nos dois lados com conteudo diferente" % (sec, k))
            else:
                add.append(k)
        for k in b_txt:
            if k not in t_txt:
                problems.append("%s: `%s` foi removida por theirs (nao e acrescimo)" % (sec, k))
        if add:
            plan.append((so[sec], [line for k in add for line in t_lines[k]], add, sec))
    if problems:
        raise Refuse("\n".join(problems))
    added = []
    for (start, end, _), new_lines, keys, sec in sorted(plan, key=lambda p: -p[0][0]):
        at = max(i for i in range(start, end) if _is_content(ours[i]) and _indent(ours[i]) > 0) + 1
        ours[at:at] = new_lines
        added.extend("%s/%s" % (sec, k) for k in keys)
    return eol.join(ours), added


# ---------- CLI ----------

def _write(path, text):
    Path(path).write_bytes(text.encode("utf-8"))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("manifest").add_argument("arquivo")
    p = sub.add_parser("openapi")
    for a in ("ours", "theirs", "base", "saida"):
        p.add_argument(a)
    sub.add_parser("text").add_argument("arquivo")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "manifest":
            text = read_text(args.arquivo)
            body, n = merge_manifest(text)
            if n:
                _write(args.arquivo, body)
            print("manifest: %d conflito(s) resolvido(s), %d linha(s)" % (n, body.count("\n")))
        elif args.cmd == "text":
            text = read_text(args.arquivo)
            body, n, warnings = merge_text(text)
            if n:
                _write(args.arquivo, body)
            for w in warnings:
                print("AVISO:", w, file=sys.stderr)
            print("text: %d conflito(s) resolvido(s)" % n)
        else:
            body, added = merge_openapi(read_text(args.ours), read_text(args.theirs), read_text(args.base))
            _write(args.saida, body)
            print("openapi: %d chave(s) acrescentada(s): %s" % (len(added), ", ".join(added) or "-"))
            print("Proximo passo: python -X utf8 Tarantula-SERVER/tools/openapi_lint.py %s" % args.saida)
    except Refuse as e:
        print("RECUSADO (nada escrito):\n%s" % e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
