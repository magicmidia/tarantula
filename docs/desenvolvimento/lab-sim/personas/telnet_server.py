"""Persona Telnet legada (DEC-038/DEC-113/DEC-126; roadmap §4.2 L3). Só biblioteca padrão.

Desligada por padrão: sobe somente com `lab_sim.py up --telnet`. Negociação RFC 854/855 mínima: responde
WONT/DONT a todas as opções (sem RFC 1143, sem NAWS/TTYPE), trata IAC IAC e ignora subnegociações.
Usa o mesmo motor de persona do SSH (engine.Session), com login Username/Password próprio.
"""
import argparse
import os
import socketserver
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import Persona, Session, load_secret  # noqa: E402

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


class TelnetIO:
    """Mesma interface de LineIO, com IAC tratado na leitura e '\\n' -> CRLF na escrita."""

    def __init__(self, sock):
        self.sock = sock
        self.pending = bytearray()

    def _byte(self):
        while not self.pending:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.pending.extend(chunk)
        return self.pending.pop(0)

    def _data_byte(self):
        """Próximo byte de DADOS: a negociação (IAC) é recusada/ignorada aqui e IAC IAC é o byte 255. None = conexão fechada."""
        while True:
            b = self._byte()
            if b != IAC:
                return b
            cmd = self._byte()
            if cmd is None:
                return None
            if cmd == IAC:
                return IAC
            if cmd in (DO, DONT, WILL, WONT):
                opt = self._byte()
                if opt is None:
                    return None
                if cmd == DO:
                    self.sock.sendall(bytes([IAC, WONT, opt]))
                elif cmd == WILL:
                    self.sock.sendall(bytes([IAC, DONT, opt]))
            elif cmd == SB:
                prev = 0
                while True:
                    x = self._byte()
                    if x is None:
                        return None
                    if prev == IAC and x == SE:
                        break
                    prev = x

    def readline(self):
        line = bytearray()
        while True:
            b = self._data_byte()
            if b is None:
                return line.decode("utf-8", "replace") if line else None
            if b == 0x0A:
                return line.decode("utf-8", "replace")
            if b in (0x0D, 0x00):  # CR e NUL (CR NUL e CRLF) são ignorados
                continue
            line.append(b)

    def read_key(self):
        """UM caractere (a tecla de página). CR seguido de LF/NUL já recebido conta como uma tecla só."""
        b = self._data_byte()
        if b is None:
            return None
        if b == 0x0D and self.pending[:1] in (b"\n", b"\x00"):
            self.pending.pop(0)
        return chr(b) if b < 0x80 else "?"

    def write(self, text):
        self.sock.sendall(text.replace("\n", "\r\n").encode("utf-8"))


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            Session(self.server.persona, TelnetIO(self.request), login=True).run()
        except OSError:
            pass  # cliente encerrou a conexão no meio


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(argv=None):
    ap = argparse.ArgumentParser(description="Persona Telnet (sintética, legada, desligada por padrão).")
    ap.add_argument("--fixture", required=True)
    ap.add_argument("--secret", default="/etc/tsim/secret.env")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=23)
    args = ap.parse_args(argv)
    server = Server((args.host, args.port), Handler)
    server.persona = Persona(args.fixture, load_secret(args.secret))
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
