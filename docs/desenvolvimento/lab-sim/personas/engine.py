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
import os
import re
import sys
import threading
from pathlib import Path

EXIT = "exit"
ARG_ACTIONS = ("page_len", "vlan", "vlan_name")  # ações cujo comando leva exatamente um argumento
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

    def read_key(self):
        """UM caractere (a tecla de página: o equipamento real avança sem esperar fim de linha). None = fim da entrada."""
        raw = self.rfile.read(1)
        return raw.decode("utf-8", "replace") if raw else None

    def write(self, text):
        self.wfile.write(text.encode("utf-8"))
        self.wfile.flush()


class Persona:
    def __init__(self, fixture_dir, secret, state_file=None):
        self.dir = Path(fixture_dir)
        self.m = json.loads((self.dir / "manifest.json").read_text(encoding="utf-8"))
        self.secret = secret
        self.host = self.m["hostname"]
        self.page = int(self.m.get("page_size", 0))  # 0 = sem paginação
        # Estado de configuração de uma persona de ESCRITA (só ela muta; ver "vlan" e "state_file" abaixo). Em
        # memória do processo (Telnet: um processo, várias sessões); o SSH roda um processo por sessão e por isso
        # grava o mesmo estado em `state_file` (dentro do contêiner, nunca no host, nunca versionado).
        self.vlans = {}
        self.lock = threading.Lock()
        self.state_file = state_file

    def load_state(self):
        if self.state_file and os.path.exists(self.state_file):
            raw = json.loads(Path(self.state_file).read_text(encoding="utf-8"))
            self.vlans = {int(k): v for k, v in raw["vlans"].items()}

    def save_state(self):
        if self.state_file:
            tmp = f"{self.state_file}.tmp"
            Path(tmp).write_text(json.dumps({"vlans": {str(k): v for k, v in self.vlans.items()}}), encoding="utf-8")
            os.replace(tmp, self.state_file)

    def running_config(self):
        """A fixture com o estado mutado acrescentado antes do `end` final: `show running-config` reflete a escrita."""
        lines = self.read(self.m["state"]["file"]).splitlines()
        body = [ln for ln in lines if ln != "end"]
        for number in sorted(self.vlans):
            body += [f"vlan {number}", f" name {self.vlans[number]}", "!"]
        return "\n".join(body + ["end"]) + "\n"

    def read(self, name):
        return (self.dir / name).read_text(encoding="utf-8")

    def prompt(self, mode, user):
        return self.m["prompts"][mode].format(host=self.host, user=user)


class Session:
    def __init__(self, persona, io, login=False):
        self.p = persona
        self.io = io
        self.login_required = login
        self.mode = persona.m.get("initial_mode", "user")  # "priv": usuário de privilégio 15 já entra em `#`
        self.vlan = None  # a VLAN aberta no modo "vlan"
        self.page = persona.page
        self.user = persona.secret.get("TSIM_USER", "tsim")

    def run(self):
        if self.login_required and not self.login():
            return
        self.p.load_state()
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
        if action == "state_file":  # `show running-config` de uma persona de escrita
            self.emit(self.p.running_config())
            return None
        if action in ("vlan", "vlan_name"):
            return self.config_write(action, cmd, line, toks, words, form)
        raise ValueError(f"ação desconhecida no manifest: {action}")

    def config_write(self, action, cmd, line, toks, words, form):
        """Escrita de configuração (persona de laboratório `lab-write-ios`): muta o estado e o mostra depois.
        Argumento inválido recebe o erro do manifest (como qualquer comando). `drop_after_apply` encerra a conexão
        DEPOIS de aplicar, sem responder: o cliente não sabe se valeu (estado incerto)."""
        if len(words) == len(form):  # comando sem o argumento
            self.io.write(self.p.m["errors"]["incomplete"] + "\n")
            return None
        arg = words[len(form)]
        if action == "vlan":
            # VLANs reservadas (manifest `reserved_vlans`) são recusadas pelo equipamento mesmo dentro do intervalo
            # válido: o que o MODELO aceita e o equipamento nega (a rejeição que só o equipamento conhece).
            if not (arg.isdigit() and 1 <= int(arg) <= 4094) or int(arg) in self.p.m.get("reserved_vlans", []):
                return self.invalid(line, toks, words)
            # `vlan_replies` (manifest): o equipamento responde com um texto e NÃO abre a VLAN (ex.: VTP em modo cliente).
            if arg in self.p.m.get("vlan_replies", {}):
                self.io.write(self.p.m["vlan_replies"][arg] + "\n")
                return None
            with self.p.lock:
                self.p.load_state()  # outro processo (SSH) pode ter mudado o estado entre os comandos
                self.p.vlans.setdefault(int(arg), f"VLAN{int(arg):04d}")
                self.p.save_state()
            self.vlan = int(arg)
            self.mode = cmd["to"]
        else:
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", arg) or self.vlan is None:
                return self.invalid(line, toks, words)
            # `name_replies` (manifest): aviso do equipamento ao nomear a VLAN, sem mudar o nome.
            if str(self.vlan) in self.p.m.get("name_replies", {}):
                self.io.write(self.p.m["name_replies"][str(self.vlan)] + "\n")
                return None
            with self.p.lock:
                self.p.load_state()
                self.p.vlans[self.vlan] = arg
                self.p.save_state()
        if line.strip() in self.p.m.get("drop_after_apply", []):
            return EXIT
        return None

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
                extra_ok = cmd["action"] in ARG_ACTIONS and len(toks) == len(ft) + 1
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
        """Paginação como o equipamento real: a cada `page` linhas escreve o marcador SEM fim de linha (fica como a linha
        em andamento), espera UMA tecla (`q` ou Ctrl-C interrompe; qualquer outra avança), apaga o marcador (CR, espaços,
        CR) e segue. O cliente que avança com uma linha (Enter) também funciona: o primeiro caractere é a tecla."""
        size = self.page
        marker = self.p.m["more"]
        for idx, line in enumerate(text.splitlines(keepends=True)):
            if size and idx and idx % size == 0:
                self.io.write(marker)
                key = self.io.read_key()
                self.io.write("\r" + " " * len(marker) + "\r")
                if key is None or key in ("q", "Q", "\x03"):
                    return
            self.io.write(line)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Motor de personas (sintético, sem execução do sistema).")
    ap.add_argument("--fixture", required=True, help="diretório da fixture (contém manifest.json)")
    ap.add_argument("--secret", default="/etc/tsim/secret.env", help="KEY=VALUE de teste")
    ap.add_argument("--state", default=None, help="arquivo do estado de configuração (persona de escrita via SSH)")
    args = ap.parse_args(argv)
    persona = Persona(args.fixture, load_secret(args.secret), args.state)
    Session(persona, LineIO(sys.stdin.buffer, sys.stdout.buffer), login=False).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
