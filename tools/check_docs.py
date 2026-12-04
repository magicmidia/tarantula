#!/usr/bin/env python3
"""Verificador e gerador da documentação de operação (07-T12): só biblioteca padrão.

Uso (Windows: `python -X utf8`):
    python -X utf8 tools/check_docs.py              # verifica docs/operacao/**: 0 violações = saída 0
    python -X utf8 tools/check_docs.py --gerar      # reescreve os trechos gerados (API, compatibilidade, variáveis)
    python -X utf8 tools/check_docs.py --autoteste  # planta defeitos e prova que o verificador os acusa
    python -X utf8 tools/check_docs.py ARQ.md ...   # só esses arquivos (relativos ao diretório atual)

O que é verificado (cada violação sai como `arquivo:linha: [categoria] texto`):
  link      link relativo para arquivo ou diretório que não existe; âncora (#...) que o alvo .md não tem
  comando   em blocos bash/sh/powershell e em `código inline` que começa por tarantula, tarantula-server ou
            tarantula-agent: executável desconhecido, subcomando ou opção que a fonte não tem, script que não existe
  variavel  TARANTULA_* citada que não existe em nenhum arquivo-fonte do repositório (sufixo `*` = prefixo)
  numero    número com unidade de contagem/tamanho/tempo (operações, migrações, testes, MiB, ms...) sem
            `[fonte: caminho "trecho literal"]` no mesmo bloco, ou fonte que não existe / não contém o trecho
  gerado    trecho entre `<!-- gerado:NOME:inicio -->` e `...:fim -->` diferente do que `--gerar` produz
  cobertura variável TARANTULA_* lida pelo código sem descrição em docs/operacao/variaveis.json (ou descrição obsoleta)

Fontes dos comandos (nada é inventado aqui): `Tarantula-SERVER/src/main.rs` e os módulos de cada subcomando (strings
literais), `Tarantula-SERVER/crates/cli/parity.json` + comandos locais da CLI, a constante USAGE do AGENT. Limite: opções
de `tarantula <grupo> <verbo>` são conferidas contra os textos de `crates/cli/src` (não contra o `--help` de cada verbo).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
import tempfile
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
DOCS = RAIZ / "docs" / "operacao"
VARIAVEIS_JSON = DOCS / "variaveis.json"
SERVER = RAIZ / "Tarantula-SERVER"
AGENT = RAIZ / "Tarantula-AGENT"

PODAR = {".git", "target", "node_modules", "vendor", ".local", "docs", "__pycache__", ".claude", "graphify-out"}
EXTENSOES = {".rs", ".php", ".py", ".sh", ".yaml", ".yml", ".toml", ".env", ".example", ".service", ".conf", ".nginx",
             ".ts", ".vue", ".js", ".cjs", ".json", ".ini", ""}

# Executáveis do sistema que os blocos de comando podem usar (nada do repositório aqui).
CONHECIDOS = {
    "systemctl", "journalctl", "apt", "apt-get", "dpkg", "install", "head", "od", "tr", "cat", "chmod", "chown", "ln",
    "nginx", "sudo", "ls", "stat", "openssl", "podman", "docker", "sh", "bash", "cp", "mkdir", "echo", "printf",
    "cd", "export", "psql", "pg_dump", "pg_restore", "sha256sum", "python", "python3", "systemd-run", "systemd-creds",
    "id", "df", "date", "timedatectl", "chronyc", "ss", "curl", "Get-Content", "Get-FileHash", "Get-Service",
    "Get-Date", "cargo", "Out-File", "Set-Location", "New-Item", "icacls", "wsl", "set",
    # guia do servidor Ubuntu (ubuntu-26-04-servidor.md): ferramentas do sistema que o operador usa
    "ufw", "nats-server", "rm", "mv", "grep", "tail", "sed", "pg_isready", "apt-cache", "apt-mark", "runuser", "getent",
    "dpkg-deb", "nano", "hostnamectl", "free", "ip", "ssh", "sort", "userdel", "groupdel", "systemd-analyze", "du",
}
INSTALADOS = {  # caminho de instalação -> verificação equivalente
    "/usr/bin/tarantula-server": "tarantula-server",
    "/usr/bin/tarantula": "tarantula",
    "/usr/bin/tarantula-agent": "tarantula-agent",
    "/usr/local/bin/tarantula-agent": "tarantula-agent",
}
ENTRYPOINT = "/usr/lib/tarantula-server/entrypoint.sh"
EXECUTAVEIS_PROPRIOS = {"tarantula", "tarantula-server", "tarantula-agent"}
SCRIPTS_RELATIVOS = {  # `sh gen-secrets.sh` dentro de packaging/oci/compose; os scripts de operação instalados pelo pacote
    "gen-secrets.sh": "packaging/oci/compose/gen-secrets.sh",
    "./gen-secrets.sh": "packaging/oci/compose/gen-secrets.sh",
    "tarantula-setup": "packaging/ops/tarantula-setup",
    "tarantula-agentctl": "packaging/ops/tarantula-agentctl",
}
# Módulos cujas strings literais definem os subcomandos/opções de cada `tarantula-server <topo>`.
SERVER_FONTES = {
    "migrate": ["src/doctor.rs", "src/maintenance.rs"],
    "doctor": ["src/doctor.rs"],
    "config": ["src/doctor.rs", "src/server_config.rs"],
    "backup": ["src/backup.rs"],
    "maintenance": ["src/maintenance.rs"],
    "pki": ["src/pki/cli.rs"],
    "models": ["src/models.rs"],
    "collections": ["src/collections_cli.rs"],
    "bootstrap": [], "recover-account": [], "recover-with-material": [], "rotate-recovery-material": [], "serve": [],
}
# Opções globais da CLI (saída de `tarantula --help`, 13/11/2026) e quais levam valor.
CLI_GLOBAIS_VALOR = {"--profile", "--server", "-o", "--organization", "--output", "--timeout", "--ca-file",
                     "--wait-timeout", "--token-file", "--if-match", "--idempotency-key", "--set", "--data-file",
                     "--secret-file", "--secret-out", "--limit", "--cursor", "--max-items", "--filter", "--user"}
CLI_GLOBAIS_BOOL = {"--pretty", "--no-color", "--quiet", "--yes", "--wait", "--token-stdin", "--secret-stdin",
                    "--password-stdin", "--all", "--help", "-h", "--version", "-V", "--json"}
CLI_LOCAIS = ["version", "profile add", "profile list", "profile use", "profile remove", "token store", "token forget",
              "doctor", "status", "sync", "tui"]

# Variáveis TARANTULA_* que aparecem na fonte mas não são configuração de operação (motivo em cada uma).
NAO_OPERACAO = {
    r"^TARANTULA_TEST_": "só testes",
    r"^TARANTULA_UPDATE_GOLDEN$": "regrava golden de teste",
    r"^TARANTULA_(A|B|OTHER)$": "chaves fictícias dos testes do leitor de --env-file (winsvc)",
    r"^TARANTULA_AGENT_RESTART_CHILD_": "mecanismo interno de teste do AGENT",
    r"^TARANTULA_ENROLL_TOKEN$": "o AGENT RECUSA o token no ambiente (agent-enroll.md)",
    r"^TARANTULA_EVENTS$": "nome do stream NATS, não variável",
    r"_V\d+$": "nome de tipo de evento do protocolo",
    r"_$": "fragmento de prefixo em mensagem de erro",
}

CATEGORIAS = ("link", "comando", "variavel", "numero", "gerado", "cobertura")


class Viol:
    def __init__(self, arquivo, linha, cat, msg):
        self.arquivo, self.linha, self.cat, self.msg = arquivo, linha, cat, msg

    def __str__(self):
        try:
            nome = Path(self.arquivo).resolve().relative_to(RAIZ).as_posix()
        except ValueError:
            nome = str(self.arquivo)
        return f"{nome}:{self.linha}: [{self.cat}] {self.msg}"


def ler(caminho: Path) -> str:
    return caminho.read_text(encoding="utf-8").replace("\r\n", "\n")


# ---------------------------------------------------------------- fontes (carregadas uma vez)
class Fontes:
    def __init__(self, raiz: Path = RAIZ):
        self.raiz = raiz
        self._vars = None
        self._cli = None
        self._server_top = None
        self._cache_txt = {}
        self._agent = None

    def txt(self, rel: str) -> str:
        if rel not in self._cache_txt:
            p = self.raiz / rel
            self._cache_txt[rel] = ler(p) if p.exists() else ""
        return self._cache_txt[rel]

    def arquivos(self, bases, so_producao=False):
        for base in bases:
            b = self.raiz / base
            if b.is_file():
                yield b
                continue
            for dp, dn, fn in os.walk(b):
                dn[:] = [d for d in dn if d not in PODAR]
                for f in fn:
                    p = Path(dp) / f
                    if p.suffix.lower() in EXTENSOES and p.name != "README.Debian":
                        if so_producao and ("tests" in p.parts or "provas" in p.parts):
                            continue
                        yield p

    def todas_variaveis(self):
        """Todo TARANTULA_* de qualquer arquivo-fonte (inclusive testes e ferramentas): é a base da existência."""
        if self._vars is None:
            self._vars = set()
            for p in self.arquivos(["Tarantula-SERVER", "Tarantula-AGENT", "Tarantula-WEB", "packaging", "tools"]):
                if p.name == "check_docs.py":  # o autoteste planta nomes falsos de propósito
                    continue
                try:
                    t = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                self._vars.update(re.findall(r"TARANTULA_[A-Z0-9_]+", t))
        return self._vars

    def variaveis_de_operacao(self):
        """{variável: [arquivos relativos]} lida por código de produção (sem testes)."""
        achadas = {}
        bases = ["Tarantula-SERVER/src", "Tarantula-SERVER/crates", "Tarantula-AGENT/src", "Tarantula-WEB/app",
                 "Tarantula-WEB/config", "packaging"]
        for p in self.arquivos(bases, so_producao=True):
            try:
                t = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for v in set(re.findall(r"TARANTULA_[A-Z0-9_]+", t)):
                achadas.setdefault(v, set()).add(p.relative_to(self.raiz).as_posix())
        return {v: sorted(a) for v, a in achadas.items() if not nao_operacao(v)}

    def server_topo(self):
        if self._server_top is None:
            t = self.txt("Tarantula-SERVER/src/main.rs")
            palavras = set(re.findall(r'Some\("([a-z][a-z-]*)"\)', t))
            for grupo in re.findall(r"command @ \(([^)]*)\)", t):
                palavras.update(re.findall(r'"([a-z-]+)"', grupo))
            # `service` (só Windows) é tratado antes do analisador, em winservice.rs
            palavras.update(re.findall(r'word == "([a-z][a-z-]*)"', self.txt("Tarantula-SERVER/src/winservice.rs")))
            self._server_top = palavras
        return self._server_top

    def cli(self):
        """(folhas, grupos): comandos completos e seus prefixos."""
        if self._cli is None:
            folhas = set(CLI_LOCAIS)
            p = self.raiz / "Tarantula-SERVER/crates/cli/parity.json"
            if p.exists():
                for e in json.loads(ler(p)).get("operations", {}).values():
                    if e.get("cli"):
                        folhas.add(e["cli"])
            grupos = set()
            for f in folhas:
                w = f.split()
                for i in range(1, len(w) + 1):
                    grupos.add(" ".join(w[:i]))
            self._cli = (folhas, grupos)
        return self._cli

    def cli_longs(self):
        """Opções `.long("x")` declaradas na árvore do clap (`tree.rs`)."""
        return set(re.findall(r'\.long\("([a-z-]+)"\)', self.txt("Tarantula-SERVER/crates/cli/src/tree.rs")))

    def cli_consultas(self, folha):
        """Opções de consulta (`query: &[("nome", Q::...)]`) do comando `folha` em `table.rs`."""
        for bloco in self.txt("Tarantula-SERVER/crates/cli/src/table.rs").split("    Cmd {")[1:]:
            m = re.search(r'words: "([^"]+)"', bloco)
            if m and m.group(1) == folha:
                q = re.search(r"query: &\[(.*?)\],\n", bloco, re.S)
                return {n.replace("_", "-") for n in re.findall(r'\("([a-z_]+)",\s*Q::', q.group(1))} if q else set()
        return set()

    def cli_textos(self):
        return "\n".join(self.txt(f"Tarantula-SERVER/crates/cli/src/{n}.rs")
                         for n in ("table", "tree", "dispatch", "args", "local", "app"))

    def ops(self):
        """Vocabulário do comando de operação (`packaging/ops/tarantula`): as listas OPS_* declaradas no próprio script."""
        txt = self.txt("packaging/ops/tarantula")
        return {n: set(((re.search(rf'^{n}="([^"]*)"', txt, re.M) or [None, ""])[1]).split())
                for n in ("OPS_VERBS", "OPS_COMPONENTS", "OPS_COMPONENT_VERBS", "OPS_CONFIG_VERBS", "OPS_MAINTENANCE_VERBS")}

    def agent_palavras(self):
        if self._agent is None:
            t = self.txt("Tarantula-AGENT/src/main.rs")
            m = re.search(r'const USAGE: &str = "([^"]*)"', t)
            u = m.group(1) if m else ""
            ps = set(re.findall(r"tarantula-agent (?!<)([a-z][a-z-]*)", u))
            for alt in re.findall(r"<([^>]*)>", u):
                ps.update(x.split()[0] for x in alt.split("|"))
            ps.update(re.findall(r'word == "([a-z][a-z-]*)"', self.txt("Tarantula-AGENT/src/winservice.rs")))
            self._agent = ps
        return self._agent


def nao_operacao(nome: str) -> bool:
    return any(re.search(p, nome) for p in NAO_OPERACAO)


# ---------------------------------------------------------------- markdown
def slug(titulo: str) -> str:
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", titulo)
    s = s.replace("`", "").strip().lower()
    s = re.sub(r"[^\w\- ]", "", s, flags=re.UNICODE)
    return s.replace(" ", "-")


def separar(texto: str):
    """(blocos, prosa): blocos = [(linguagem, [linhas], linha_inicial)]; prosa = texto sem os blocos (mesmas linhas)."""
    blocos, prosa, atual, lang, ini, marca = [], [], None, "", 0, ""
    for n, linha in enumerate(texto.split("\n"), 1):
        m = re.match(r"^\s*(`{3,}|~{3,})\s*([\w+-]*)", linha)
        if atual is None and m:
            atual, lang, ini, marca = [], m.group(2).lower(), n, m.group(1)[0]
            prosa.append("")
        elif atual is not None and re.match(rf"^\s*{re.escape(marca)}{{3,}}\s*$", linha):
            blocos.append((lang, atual, ini))
            atual = None
            prosa.append("")
        elif atual is not None:
            atual.append(linha)
            prosa.append("")
        else:
            prosa.append(linha)
    return blocos, "\n".join(prosa)


def ancoras(texto: str):
    _b, prosa = separar(texto)
    vistas, saida = {}, set()
    for linha in prosa.split("\n"):
        m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", linha)
        if m:
            s = slug(m.group(1))
            n = vistas.get(s, 0)
            vistas[s] = n + 1
            saida.add(s if n == 0 else f"{s}-{n}")
    return saida


def sem_inline(linha: str) -> str:
    return re.sub(r"`[^`]*`", "", linha)


# ---------------------------------------------------------------- links
def verificar_links(arq: Path, prosa: str, texto: str, v):
    for n, linha in enumerate(prosa.split("\n"), 1):
        for alvo in re.findall(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", sem_inline(linha)):
            if re.match(r"^[a-z][a-z0-9+.-]*:", alvo, re.I):
                continue
            caminho, _, frag = alvo.partition("#")
            if caminho:
                destino = (arq.parent / caminho).resolve()
                if not destino.exists():
                    v.append(Viol(arq, n, "link", f"alvo inexistente: {alvo}"))
                    continue
            else:
                destino = arq
            if frag and destino.is_file() and destino.suffix == ".md":
                alvo_txt = texto if destino == arq.resolve() or destino == arq else ler(destino)
                if frag.lower() not in ancoras(alvo_txt):
                    v.append(Viol(arq, n, "link", f"âncora inexistente: {alvo}"))


# ---------------------------------------------------------------- comandos
def dividir_segmentos(linha: str):
    """Quebra em `&&`, `||`, `;` e `|` fora de aspas."""
    segs, atual, aspas, i = [], "", "", 0
    while i < len(linha):
        c = linha[i]
        if aspas:
            atual += c
            if c == aspas:
                aspas = ""
        elif c in "'\"":
            aspas = c
            atual += c
        elif linha.startswith("&&", i) or linha.startswith("||", i):
            segs.append(atual)
            atual = ""
            i += 1
        elif c in ";|":
            segs.append(atual)
            atual = ""
        else:
            atual += c
        i += 1
    segs.append(atual)
    return [s.strip() for s in segs if s.strip()]


def linhas_logicas(linhas, powershell: bool):
    cont = "`" if powershell else "\\"
    buf, ini, saida = "", 0, []
    for k, l in enumerate(linhas):
        s = l.rstrip()
        if not buf:
            ini = k
        if s.endswith(cont):
            buf += s[:-1] + " "
            continue
        buf += s
        saida.append((ini, buf.strip()))
        buf = ""
    if buf:
        saida.append((ini, buf.strip()))
    return saida


def tokens(seg: str, powershell: bool):
    try:
        return shlex.split(seg, posix=not powershell)
    except ValueError:
        return seg.split()


def verificar_comando(toks, fontes: Fontes, onde, v, arq, linha):
    """toks: tokens de UM segmento. Acrescenta violações a v."""
    def viol(msg):
        v.append(Viol(arq, linha, "comando", f"{msg}  ({onde})"))

    while toks and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]) or toks[0] == "sudo"):
        toks = toks[1:]
    if not toks or toks[0].startswith(("$", "#")):
        return
    exe, resto = toks[0], toks[1:]
    base = INSTALADOS.get(exe, exe)
    if exe == ENTRYPOINT:
        if not (fontes.raiz / "packaging/common/entrypoint.sh").exists():
            viol("entrypoint.sh não existe em packaging/common")
        if resto:
            verificar_comando(resto, fontes, onde, v, arq, linha)
        return
    if base == "systemd-run":
        i = 0
        while i < len(resto) and resto[i].startswith("-"):
            i += 2 if resto[i] in ("-p", "--property", "-u", "--unit") else 1
        if i < len(resto):
            verificar_comando(resto[i:], fontes, onde, v, arq, linha)
        return
    if base in ("python", "python3"):
        i = 0
        while i < len(resto) and resto[i].startswith("-"):
            i += 2 if resto[i] == "-X" else 1
        if i >= len(resto):
            return
        script = resto[i]
        if not (fontes.raiz / script).is_file():
            viol(f"script inexistente: {script}")
            return
        _verificar_script(script, resto[i + 1:], fontes, viol)
        return
    if base in ("sh", "bash") and resto and not resto[0].startswith("-"):
        alvo = SCRIPTS_RELATIVOS.get(resto[0], resto[0])
        if not (fontes.raiz / alvo).is_file():
            viol(f"script inexistente: {resto[0]}")
        return
    if base in SCRIPTS_RELATIVOS:
        if not (fontes.raiz / SCRIPTS_RELATIVOS[base]).is_file():
            viol(f"script inexistente: {exe}")
        return
    if base in EXECUTAVEIS_PROPRIOS:
        {"tarantula": _cli, "tarantula-server": _server, "tarantula-agent": _agent}[base](resto, fontes, viol)
        return
    if base in CONHECIDOS:
        return
    if re.match(r"^(tools|packaging)/", base):
        if not (fontes.raiz / base).is_file():
            viol(f"script inexistente: {base}")
        return
    viol(f"executável desconhecido: {exe}")


def _verificar_script(script, args, fontes, viol):
    t = fontes.txt(script)
    pos = [a for a in args if not a.startswith("-")]
    for a in args:
        if a.startswith("--") and a.split("=")[0] not in t:
            viol(f"opção inexistente em {script}: {a}")
    if pos and re.match(r"^[a-z][a-z-]*$", pos[0]) and f'"{pos[0]}"' not in t and f"'{pos[0]}'" not in t:
        viol(f"subcomando inexistente em {script}: {pos[0]}")


def _server(args, fontes, viol):
    if not args or args[0].startswith("-"):
        return
    topo = args[0]
    if topo not in fontes.server_topo():
        viol(f"subcomando inexistente em tarantula-server: {topo}")
        return
    srcs = "\n".join(fontes.txt(f"Tarantula-SERVER/{r}") for r in SERVER_FONTES.get(topo, []) + ["src/main.rs"])
    resto = args[1:]
    if resto and re.match(r"^[a-z][a-z-]*$", resto[0]) and SERVER_FONTES.get(topo):
        if f'"{resto[0]}"' not in srcs:
            viol(f"subcomando inexistente: tarantula-server {topo} {resto[0]}")
    for a in resto:
        if a.startswith("--") and SERVER_FONTES.get(topo) and not _citado(a, srcs):
            viol(f"opção inexistente: tarantula-server {topo} ... {a}")


def _citado(flag, texto):
    """A opção aparece como string literal (`"--out"` ou, em analisadores por nome, `"out"`)."""
    nome = flag.split("=")[0]
    return f'"{nome}"' in texto or f'"{nome[2:]}"' in texto


def _agent(args, fontes, viol):
    if not args:
        return
    if args[0].startswith("-"):
        return
    if args[0] not in fontes.agent_palavras():
        viol(f"subcomando inexistente em tarantula-agent: {args[0]}")
    elif args[0] == "time" and (len(args) < 2 or args[1] != "reset-anchor"):
        viol("tarantula-agent time: só existe `reset-anchor`")
    txt = fontes.txt("Tarantula-AGENT/src/main.rs") + fontes.txt("Tarantula-AGENT/src/diag.rs")
    for a in args:
        if a.startswith("--") and not _citado(a, txt):
            viol(f"opção inexistente em tarantula-agent: {a}")


def _ops(palavras, opcoes, fontes, viol):
    """`tarantula status|start|...|setup` do pacote tarantula-server (/usr/sbin): vocabulário e opções vêm do próprio script. True se é dele."""
    o = fontes.ops()
    p0, p1 = palavras[0], (palavras[1] if len(palavras) > 1 else None)
    if p0 in o["OPS_COMPONENTS"]:
        ok = p1 is None or p1 in o["OPS_COMPONENT_VERBS"]
    elif p0 in o["OPS_VERBS"]:
        if p0 == "config":
            ok = p1 is None or p1 in o["OPS_CONFIG_VERBS"]
        elif p0 == "maintenance":
            ok = p1 is None or p1 in o["OPS_MAINTENANCE_VERBS"]
        elif p0 in o["OPS_COMPONENT_VERBS"]:
            ok = p1 is None or p1 in o["OPS_COMPONENTS"] | {"all"}
        else:
            ok = True
    else:
        return False
    if not ok:
        viol(f"comando inexistente no comando de operação: tarantula {' '.join(palavras)}")
        return True
    texto = fontes.txt("packaging/ops/tarantula") + (fontes.txt("packaging/ops/tarantula-setup") if p0 == "setup" else "")
    for a in opcoes:
        if a.startswith("--") and a.split("=")[0] not in texto:
            viol(f"opção inexistente no comando de operação: tarantula {p0} ... {a}")
    return True


def _cli(args, fontes, viol):
    folhas, grupos = fontes.cli()
    aceitas = CLI_GLOBAIS_VALOR | CLI_GLOBAIS_BOOL | {"--" + x for x in fontes.cli_longs()}
    palavras, i = [], 0
    while i < len(args):  # globais antes do comando, depois as palavras do comando
        a = args[i]
        if a.startswith("-") and not palavras:
            nome = a.split("=")[0]
            if nome not in aceitas:
                viol(f"opção desconhecida da CLI: {a}")
            i += 2 if (nome in CLI_GLOBAIS_VALOR and "=" not in a) else 1
        elif re.match(r"^[a-z][a-z-]*$", a):
            palavras.append(a)
            i += 1
        else:
            break
    if not palavras:
        return
    # o maior prefixo que é um comando completo, ou o texto inteiro é um grupo
    folha = next((c for c in (" ".join(palavras[:k]) for k in range(len(palavras), 0, -1)) if c in folhas), None)
    if folha is None:
        if " ".join(palavras) not in grupos and not _ops(palavras, args[i:], fontes, viol):
            viol(f"comando inexistente na CLI: tarantula {' '.join(palavras)} (nem no comando de operação)")
        return
    validas = aceitas | {"--" + q for q in fontes.cli_consultas(folha)}
    for a in args[i:]:
        if a.startswith("-") and a.split("=")[0] not in validas:
            viol(f"opção inexistente em `tarantula {folha}`: {a}")


def verificar_comandos(arq: Path, blocos, prosa: str, fontes: Fontes, v):
    for lang, linhas, ini in blocos:
        if lang not in ("bash", "sh", "shell", "powershell", "ps1", "pwsh"):
            continue
        ps = lang in ("powershell", "ps1", "pwsh")
        for k, logica in linhas_logicas(linhas, ps):
            if not logica or logica.startswith("#"):
                continue
            logica = re.sub(r"^(\$|PS>|>)\s+", "", logica)
            if re.match(r"^\$env:", logica):
                continue
            for seg in dividir_segmentos(logica):
                verificar_comando(tokens(seg, ps), fontes, f"bloco {lang}", v, arq, ini + 1 + k)
    for n, linha in enumerate(prosa.split("\n"), 1):
        for trecho in re.findall(r"`([^`]+)`", linha):
            if re.match(r"^(tarantula|tarantula-server|tarantula-agent) [a-z]", trecho):
                # um trecho inline é UM comando: `a|b` e `(x | y)` são alternativas de uso, não pipes
                verificar_comando(tokens(trecho, False), fontes, "código inline", v, arq, n)


# ---------------------------------------------------------------- variáveis
def verificar_variaveis(arq: Path, texto: str, fontes: Fontes, v):
    todas = fontes.todas_variaveis()
    for n, linha in enumerate(texto.split("\n"), 1):
        for m in re.finditer(r"TARANTULA_[A-Z0-9_]+\*?", linha):
            nome = m.group(0)
            ok = any(x.startswith(nome[:-1]) for x in todas) if nome.endswith("*") else nome in todas
            if not ok:
                v.append(Viol(arq, n, "variavel", f"{nome} não existe no código-fonte"))


# ---------------------------------------------------------------- números e fontes
CONTAGEM = re.compile(r"(?<![\w.])\d[\d.,]*\s*(?:operações|migrações|verificações|testes|AGENTs|capacidades|rotas|"
                      r"MiB|GiB|KiB|MB|GB|ms)\b")
FONTE = re.compile(r"\[fonte:\s*([^\]\"\s]+)(?:\s+\"([^\"]+)\")?\s*\]")


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace("`", "")).strip()


def unidades(prosa: str):
    """Blocos de texto: cada linha de tabela, cada item de lista e cada parágrafo."""
    saida, buf, ini = [], [], 0

    def fecha():
        nonlocal buf
        if buf:
            saida.append((ini, " ".join(buf)))
        buf = []

    for n, linha in enumerate(prosa.split("\n"), 1):
        s = linha.strip()
        if not s:
            fecha()
        elif s.startswith("|") or re.match(r"^([-*+]|\d+[.)])\s", s):
            fecha()
            saida.append((n, s))
        else:
            if not buf:
                ini = n
            buf.append(s)
    fecha()
    return saida


def verificar_numeros(arq: Path, prosa: str, fontes: Fontes, v):
    # o número pode vir logo antes da fonte (item de lista inteiro conta como um bloco)
    for n, bloco in unidades(chr(10).join(sem_inline(l) for l in prosa.split(chr(10)))):
        fts = FONTE.findall(bloco)
        for caminho, literal in fts:
            p = fontes.raiz / caminho
            if not p.is_file():
                v.append(Viol(arq, n, "numero", f"fonte inexistente: {caminho}"))
            elif literal and _norm(literal) not in _norm(ler(p)):
                v.append(Viol(arq, n, "numero", f"o trecho \"{literal}\" não está em {caminho}"))
        sem = FONTE.sub("", bloco)
        achados = CONTAGEM.findall(sem)
        if achados and not fts:
            v.append(Viol(arq, n, "numero", f"número sem [fonte: caminho \"trecho\"]: {achados[0].strip()}"))


# ---------------------------------------------------------------- trechos gerados
MARCA = re.compile(r"(<!-- gerado:([a-z-]+):inicio -->\n)(.*?)(<!-- gerado:\2:fim -->)", re.S)


def sem_gerados(texto: str) -> str:
    """Troca o miolo gerado por linhas em branco (mesmas linhas): números ali são verificados pelo gerador."""
    return MARCA.sub(lambda m: m.group(1) + "\n" * m.group(3).count("\n") + m.group(4), texto)


def verificar_gerados(arq: Path, texto: str, geradores, v):
    for m in MARCA.finditer(texto):
        nome = m.group(2)
        n = texto[:m.start(3)].count("\n") + 1
        if nome not in geradores:
            v.append(Viol(arq, n, "gerado", f"gerador desconhecido: {nome}"))
        elif m.group(3) != geradores[nome]():
            v.append(Viol(arq, n, "gerado", f"trecho `{nome}` desatualizado: rode `python -X utf8 tools/check_docs.py --gerar`"))


def aplicar_gerados(texto: str, geradores) -> str:
    return MARCA.sub(lambda m: m.group(1) + geradores[m.group(2)]() + m.group(4) if m.group(2) in geradores else m.group(0),
                     texto)


# ---------------------------------------------------------------- geradores
def _openapi():
    sys.path.insert(0, str(SERVER / "tools"))
    import openapi_lint  # noqa: E402
    doc, _ = openapi_lint.ler_contrato(ler(SERVER / "protocol" / "admin.openapi.yaml"))
    ops = []
    for caminho, metodo, op, _item in openapi_lint._operacoes(doc):
        ops.append((caminho, metodo.upper(), op, openapi_lint._autenticada(doc, op)))
    return ops


def _rotas_servico():
    t = ler(SERVER / "src" / "service_routes.rs")
    pad = re.compile(r'\(\s*"([A-Z]+)",\s*"([^"]+)",\s*Access::(Role\(Some\(Capability::(\w+)\)\)|Role\(None\)|Denied|SelfOnly)\s*,?\s*\)')
    return {(m.group(1), m.group(2)): m.group(4) or ("(sem escopo)" if m.group(3) == "Role(None)" else "—")
            for m in pad.finditer(t)}


def _grupo(caminho: str) -> str:
    seg = [s for s in caminho.split("/") if s]
    if seg[0] == "organizations":
        if len(seg) >= 3:
            return seg[2]
        return "organizations"
    return seg[0]


def gerar_api() -> str:
    ops = _openapi()
    rotas = _rotas_servico()
    parity = json.loads(ler(SERVER / "crates" / "cli" / "parity.json"))["operations"]
    grupos = {}
    for caminho, metodo, op, aut in ops:
        acesso = op.get("x-service-access")
        if not aut:
            autz = "pública (sem sessão)"
        else:
            autz = {"role": "sessão ou token de serviço", "denied": "só sessão (token de serviço recusado)",
                    "self": "token de serviço (o próprio)"}.get(acesso, "?")
        cap = rotas.get((metodo, caminho), "n/d")
        cli = parity.get(op.get("operationId", ""), {})
        cmd = f"`tarantula {cli['cli']}`" if cli.get("cli") else "(isenção na CLI)"
        grupos.setdefault(_grupo(caminho), []).append((caminho, metodo, op.get("operationId", ""), autz, cap, cmd))
    saida = [f"**{len(ops)} operações** em {len(grupos)} grupos, lidas de `Tarantula-SERVER/protocol/admin.openapi.yaml` "
             "(caminhos relativos a `/api/v1`). Capacidade = a que o portão de conta de serviço exige "
             "(`Tarantula-SERVER/src/service_routes.rs`); `—` = fechada a token ou sem escopo de capacidade; "
             "`n/d` = a rota não está na tabela do portão.", ""]
    for g in sorted(grupos):
        saida += [f"#### Grupo `{g}` ({len(grupos[g])})", "",
                  "| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |", "|---|---|---|---|---|---|"]
        for caminho, metodo, oid, autz, cap, cmd in sorted(grupos[g]):
            saida.append(f"| {metodo} | `{caminho}` | `{oid}` | {autz} | {cap} | {cmd} |")
        saida.append("")
    return "\n".join(saida) + "\n"


def _evidencia():
    arqs = sorted((RAIZ / "docs" / "desenvolvimento" / "lab-sim" / "evidence").glob("*-catalogo.json"))
    return arqs[-1], json.loads(ler(arqs[-1]))


def gerar_compat() -> str:
    arq, d = _evidencia()
    golden = {}
    for linha in ler(SERVER / "models" / "catalog.sha256").split("\n"):
        p = linha.split()
        if len(p) == 2:
            golden[p[1]] = p[0]
    evid = {c["modelo"]: c["sha256"] for c in d.get("catalogo", [])}
    linhas = []
    for m in sorted(d["matriz"], key=lambda x: (x["modelo"], x["protocolo"], x["versao_snmp"] or "")):
        proto = m["protocolo"] + (f" {m['versao_snmp']}" if m["versao_snmp"] else "")
        try:
            vendor = json.loads(ler(SERVER / "models" / "catalog" / f"{m['modelo']}.json"))["identity"]["vendor"]
        except (OSError, KeyError, ValueError):
            vendor = "?"
        decl, exe = len(m["fluxos_declarados"]), len(m["fluxos_executados"])
        if m["estado"] == "executado_em_simulador_E3":
            if evid.get(m["modelo"]) != golden.get(m["modelo"]):
                nivel = "E3 de OUTRA versão do modelo (hash difere do catálogo atual): refazer a evidência"
            else:
                nivel = "E3 (validado em simulador)"
            notas = []
            if m["adaptacoes"]:
                notas.append("paginação por casca de teste")
            if m["protocolo"] == "snmp":
                notas.append("Net-SNMP do laboratório, não o motor do AGENT")
            if m["fluxos_nao_executados"]:
                notas.append("fluxo não exercitado (a persona não o serve): " + ", ".join(m["fluxos_nao_executados"]))
            persona = f"`{m['persona']}`"
        else:
            nivel = "E2 (só o modelo; protocolo não exercitado)"
            notas = ["sem persona de laboratório"]
            persona = "—"
        linhas.append(f"| {vendor} | `{m['modelo']}` | {proto} | {nivel} | {exe}/{decl} | {persona} | {'; '.join(notas) or '—'} |")
    rel = arq.relative_to(RAIZ).as_posix()
    cab = [f"Fonte: `{rel}` (execução de {d['gerado_em_utc']}; imagem do laboratório `{d['imagem']['image_id_sha256'][:12]}`; "
           f"Podman {d['podman']}) e `Tarantula-SERVER/models/catalog.sha256`. {len(d['matriz'])} linhas.", "",
           "| Fabricante (do modelo) | Modelo | Protocolo | Nível de evidência | Fluxos exercitados/declarados | Persona simulada | Ressalvas |",
           "|---|---|---|---|---|---|---|"]
    return "\n".join(cab + linhas) + "\n"


def gerar_variaveis() -> str:
    f = Fontes()
    descr = json.loads(ler(VARIAVEIS_JSON)) if VARIAVEIS_JSON.exists() else {}
    comp = lambda rel: ("CLI" if "crates/cli" in rel else "SERVER" if rel.startswith("Tarantula-SERVER") else
                        "AGENT" if rel.startswith("Tarantula-AGENT") else "WEB" if rel.startswith("Tarantula-WEB") else "pacote/imagem")
    linhas = ["| Variável | Componente | Lida em | O que é |", "|---|---|---|---|"]
    for nome, arqs in sorted(f.variaveis_de_operacao().items()):
        cs = ", ".join(sorted({comp(a) for a in arqs}))
        onde = "<br>".join(f"`{a}`" for a in arqs[:2]) + (f"<br>(+{len(arqs) - 2})" if len(arqs) > 2 else "")
        linhas.append(f"| `{nome}` | {cs} | {onde} | {descr.get(nome, {}).get('resumo', 'SEM DESCRIÇÃO')} |")
    return "\n".join(linhas) + "\n"


GERADORES = {"api": gerar_api, "compatibilidade": gerar_compat, "variaveis": gerar_variaveis}


def verificar_cobertura(v):
    f = Fontes()
    descr = json.loads(ler(VARIAVEIS_JSON)) if VARIAVEIS_JSON.exists() else {}
    lidas = f.variaveis_de_operacao()
    for nome in sorted(lidas):
        if not descr.get(nome, {}).get("resumo"):
            v.append(Viol(VARIAVEIS_JSON, 1, "cobertura", f"{nome} é lida por {lidas[nome][0]} e não tem descrição"))
    for nome in sorted(descr):
        if nome not in lidas:
            v.append(Viol(VARIAVEIS_JSON, 1, "cobertura", f"descrição obsoleta: {nome} não é mais lida pelo código"))


# ---------------------------------------------------------------- orquestração
def verificar_arquivo(arq: Path, fontes: Fontes, geradores=None) -> list:
    v = []
    texto = ler(arq)
    blocos, prosa = separar(texto)
    verificar_links(arq, prosa, texto, v)
    verificar_comandos(arq, blocos, prosa, fontes, v)
    verificar_variaveis(arq, texto, fontes, v)
    verificar_numeros(arq, separar(sem_gerados(texto))[1], fontes, v)
    if geradores is not None:
        verificar_gerados(arq, texto, geradores, v)
    return v


def principal(argv) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("arquivos", nargs="*")
    ap.add_argument("--gerar", action="store_true")
    ap.add_argument("--autoteste", action="store_true")
    a = ap.parse_args(argv)
    if a.autoteste:
        return autoteste()
    arqs = [Path(x).resolve() for x in a.arquivos] or sorted(DOCS.glob("*.md"))
    if a.gerar:
        for p in arqs:
            novo = aplicar_gerados(ler(p), GERADORES)
            if novo != ler(p):
                p.write_text(novo, encoding="utf-8", newline="\n")
                print(f"gerado: {p.relative_to(RAIZ).as_posix()}")
        return 0
    f, v = Fontes(), []
    for p in arqs:
        v += verificar_arquivo(p, f, GERADORES)
    if not a.arquivos:
        verificar_cobertura(v)
    for x in v:
        print(x)
    por = {c: sum(1 for x in v if x.cat == c) for c in CATEGORIAS if any(x.cat == c for x in v)}
    print(f"check_docs: {len(arqs)} arquivo(s); {len(v)} violação(ões)" + (f" {por}" if por else ""))
    return 1 if v else 0


# ---------------------------------------------------------------- autoteste
PLANTADO = """# Título bom

## Seção existente

Veja [outro](outro.md#nao-existe) e [vazio](sumiu.md) e [certo](#secao-existente).

Contagem sem fonte: 271 operações no total.

Contagem com fonte falsa: 12 testes [fonte: Tarantula-SERVER/README.md "frase que nunca existiu xyz"].

Variável inventada: `TARANTULA_NAO_EXISTE_XYZ` e prefixo `TARANTULA_SEM_NADA_*`.

Comando inline errado: `tarantula-server fantasma2 --x` e o certo `tarantula-server doctor --json`.

```powershell
Invoke-Naoexiste -Chave valor
```

```bash
tarantula-server fantasma
tarantula-server backup inexistente --out x
tarantula-server backup create --opcao-que-nao-existe y
tarantula assets inexistente
tarantula maintenance set --if-match 1 --enabled true
tarantula-agent voar --config a.toml
programa-que-nao-existe --opcao
python -X utf8 tools/nao_existe.py
```
"""
LIMPO = """# Título limpo

## Alvo

Ver [alvo](#alvo) e [índice](outro.md#alvo-b).

Número com fonte verdadeira: 5 migrações [fonte: Tarantula-SERVER/README.md "Migrações 0040 a 0042"].

Variável real: `TARANTULA_DATABASE_URL`, prefixo `TARANTULA_METRICS_*`, `tarantula-server doctor --offline`.

```bash
tarantula-server backup create --out /srv/pacote
tarantula-server migrate plan
tarantula maintenance get
tarantula --output json assets list
tarantula-agent enroll --config /etc/tarantula-agent/agent.toml --token-stdin
python -X utf8 tools/check_docs.py --autoteste
systemctl status tarantula-server
```
"""


def autoteste() -> int:
    f = Fontes()
    erros = []
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        (dd / "plantado.md").write_text(PLANTADO, encoding="utf-8")
        (dd / "limpo.md").write_text(LIMPO, encoding="utf-8")
        (dd / "outro.md").write_text("# Outro\n\n## Alvo B\n", encoding="utf-8")
        ruim = [str(x) for x in verificar_arquivo(dd / "plantado.md", f)]
        bom = [str(x) for x in verificar_arquivo(dd / "limpo.md", f)]
        esperado = {
            "âncora quebrada": "âncora inexistente: outro.md#nao-existe",
            "arquivo quebrado": "alvo inexistente: sumiu.md",
            "subcomando de tarantula-server": "subcomando inexistente em tarantula-server: fantasma",
            "subcomando de backup": "subcomando inexistente: tarantula-server backup inexistente",
            "comando da CLI": "comando inexistente na CLI: tarantula assets inexistente",
            "opção da CLI": "opção inexistente em `tarantula maintenance set`: --enabled",
            "comando do agent": "subcomando inexistente em tarantula-agent: voar",
            "executável": "executável desconhecido: programa-que-nao-existe",
            "inline": "subcomando inexistente em tarantula-server: fantasma2",
            "powershell": "executável desconhecido: Invoke-Naoexiste",
            "opção de backup": "opção inexistente: tarantula-server backup ... --opcao-que-nao-existe",
            "script": "script inexistente: tools/nao_existe.py",
            "variável": "TARANTULA_NAO_EXISTE_XYZ não existe",
            "prefixo": "TARANTULA_SEM_NADA_* não existe",
            "número sem fonte": "número sem [fonte",
            "fonte falsa": "não está em Tarantula-SERVER/README.md",
        }
        for nome, trecho in esperado.items():
            if not any(trecho in x for x in ruim):
                erros.append(f"NÃO acusou: {nome} (esperava `{trecho}`)")
        if bom:
            erros.append("acusou no arquivo limpo (controle positivo): " + "; ".join(bom))
        # gerado desatualizado
        gerado = "<!-- gerado:teste:inicio -->\nvelho\n<!-- gerado:teste:fim -->\n"
        (dd / "gerado.md").write_text(gerado, encoding="utf-8")
        g = [str(x) for x in verificar_arquivo(dd / "gerado.md", f, {"teste": lambda: "novo\n"})]
        if not any("desatualizado" in x for x in g):
            erros.append("NÃO acusou trecho gerado desatualizado")
        if verificar_arquivo(dd / "gerado.md", f, {"teste": lambda: "velho\n"}):
            erros.append("acusou trecho gerado em dia (controle positivo)")
        if aplicar_gerados(gerado, {"teste": lambda: "novo\n"}) != gerado.replace("velho", "novo"):
            erros.append("aplicar_gerados não reescreveu o trecho")
    for e in erros:
        print("autoteste FALHOU:", e)
    if not erros:
        print(f"autoteste: OK ({len(esperado)} defeitos plantados acusados; arquivo limpo e trecho gerado em dia sem violação)")
    return 1 if erros else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(principal(sys.argv[1:]))
