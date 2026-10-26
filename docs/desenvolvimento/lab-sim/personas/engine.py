"""Motor de personas de CLI do laboratório de simuladores (DEC-113/DEC-126; roadmap §4.2 L3).

Só biblioteca padrão (Python 3.11 da imagem Debian). Dados sintéticos. Não executa nada do sistema:
a saída de cada comando é o conteúdo de um arquivo da fixture (fixtures/<persona>/), casado pelo
manifest.json. Comando desconhecido ou fora do modo recebe a mensagem de erro do manifest; no estilo
IOS, com marcador '^' na coluna do primeiro token não reconhecido. Ação "mode" troca a visão
(ex.: VRP system-view -> visão "config"); o prompt de cada visão vem de manifest["prompts"].

Uso (dentro da imagem, via ssh-persona.sh):
  python3 -I engine.py --fixture DIR [--secret ARQ]      (stdin/stdout do sshd; login já feito pelo sshd)
O transporte Telnet (telnet_server.py) reutiliza Session com login próprio.
Autoteste (no host, sem contêiner): python -X utf8 -B docs/desenvolvimento/lab-sim/test_engine.py
"""
import argparse
import json
import re
import sys
from pathlib import Path

EXIT = "exit"
WORD = re.compile(r"\S+")


def load_secret(path):
    """Lê KEY=VALUE (segredos de teste gerados por lab_sim.py; nunca versionados)."""
    values = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


class LineIO:
    """stdin/stdout (sessão do sshd): linhas UTF-8, sem eco."""

    def __init__(self, rfile, wfile):
        self.rfile = rfile
        self.wfile = wfile

    def readline(self):
        raw = self.rfile.readline()
        if not raw:
            return None
        return raw.decode("utf-8", "replace").replace("\x00", "").rstrip("\r\n")

    def write(self, text):
        self.wfile.write(text.encode("utf-8"))
        self.wfile.flush()


class Persona:
    def __init__(self, fixture_dir, secret):
        self.dir = Path(fixture_dir)
        self.m = json.loads((self.dir / "manifest.json").read_text(encoding="utf-8"))
        self.secret = secret
        self.host = self.m["hostname"]
        self.page = int(self.m.get("page_size", 0))  # 0 = sem paginação

    def read(self, name):
        return (self.dir / name).read_text(encoding="utf-8")

    def prompt(self, mode, user):
        return self.m["prompts"][mode].format(host=self.host, user=user)


class Session:
    def __init__(self, persona, io, login=False):
        self.p = persona
        self.io = io
        self.login_required = login
        self.mode = "user"
        self.page = persona.page
        self.user = persona.secret.get("TSIM_USER", "tsim")

    def run(self):
        if self.login_required and not self.login():
            return
        while True:
            self.io.write(self.p.prompt(self.mode, self.user))
            line = self.io.readline()
            if line is None or self.handle(line) == EXIT:
                return

    def login(self):
        """Login do transporte Telnet: 3 tentativas, depois encerra (IOS: '% Bad passwords')."""
        self.io.write(self.p.read(self.p.m["banner"]))
        for _ in range(3):
            self.io.write("Username: ")
            user = self.io.readline()
            if user is None:
                return False
            self.io.write("Password: ")
            password = self.io.readline()
            if password is None:
                return False
            if user == self.user and password == self.p.secret.get("TSIM_PASSWORD"):
                return True
            self.io.write("% Login invalid\n\n")
        self.io.write("% Bad passwords\n")
        return False

    def handle(self, line):
        words = line.split()
        if not words:
            return None
        cut = words.index("|") if "|" in words else len(words)
        pipe = " ".join(words[cut + 1:]).lower() if cut < len(words) else None
        toks = [w.lower() for w in words[:cut]]
        hit = self.match(toks)
        if hit is None:
            return self.invalid(line, toks, words)
        cmd, form = hit
        action = cmd["action"]
        if action == "exit":
            return EXIT
        if action == "mode":  # troca de visão (VRP: system-view / return / quit)
            self.mode = cmd["to"]
            return None
        if action == "page_len":
            arg = toks[len(form):]
            if len(arg) != 1 or not arg[0].isdigit():
                return self.invalid(line, toks, words)
            self.page = int(arg[0])
            return None
        if action == "enable":
            self.io.write("Password: ")
            answer = self.io.readline()
            if answer is not None and answer == self.p.secret.get(cmd.get("secret_env", "TSIM_ENABLE_PASSWORD")):
                self.mode = "priv"
            else:
                self.io.write("% Access denied\n")
            return None
        if action == "disable":
            self.mode = "user"
            return None
        if action == "file":
            name = cmd.get("file") if pipe is None else cmd.get("pipes", {}).get(pipe)
            if name is None:
                return self.invalid(line, toks, words)
            self.emit(self.p.read(name))
            return None
        raise ValueError(f"ação desconhecida no manifest: {action}")

    def match(self, toks):
        """Casa a linha com um formato de comando do modo atual (o mais longo vence). Retorna (comando, tokens) ou None.
        Comandos de outro modo não casam: assim 'quit' pode ser saída no modo usuário e volta no modo configuração."""
        best = None
        for cmd in self.p.m["commands"]:
            allowed = cmd.get("modes")
            if allowed and self.mode not in allowed:
                continue
            for form in cmd["forms"]:
                ft = form.split()
                extra_ok = cmd["action"] == "page_len" and len(toks) == len(ft) + 1
                if toks[:len(ft)] == ft and (len(toks) == len(ft) or extra_ok):
                    if best is None or len(ft) > len(best[1]):
                        best = (cmd, ft)
        return best

    def common_prefix(self, toks):
        best = 0
        for cmd in self.p.m["commands"]:
            for form in cmd["forms"]:
                ft = form.split()
                n = 0
                while n < len(toks) and n < len(ft) and toks[n] == ft[n]:
                    n += 1
                best = max(best, n)
        return best

    def invalid(self, line, toks, words):
        k = self.common_prefix(toks)
        index = k if k < len(toks) else 0  # primeiro token que não casa com nenhum formato
        if self.p.m.get("caret"):
            columns = [m.start() for m in WORD.finditer(line)]
            col = len(self.p.prompt(self.mode, self.user)) + (columns[index] if columns else 0)
            self.io.write(" " * col + "^\n")
        bad = words[index] if words else ""
        self.io.write(self.p.m["errors"]["invalid"].format(word=bad) + "\n")
        return None

    def emit(self, text):
        """Paginação: a cada `page` linhas escreve o marcador e aguarda uma linha ('q' interrompe)."""
        size = self.page
        for idx, line in enumerate(text.splitlines(keepends=True)):
            if size and idx and idx % size == 0:
                self.io.write(self.p.m["more"] + "\n")
                answer = self.io.readline()
                if answer is None or answer.strip().lower() == "q":
                    return
            self.io.write(line)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Motor de personas (sintético, sem execução do sistema).")
    ap.add_argument("--fixture", required=True, help="diretório da fixture (contém manifest.json)")
    ap.add_argument("--secret", default="/etc/tsim/secret.env", help="KEY=VALUE de teste")
    args = ap.parse_args(argv)
    persona = Persona(args.fixture, load_secret(args.secret))
    Session(persona, LineIO(sys.stdin.buffer, sys.stdout.buffer), login=False).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
