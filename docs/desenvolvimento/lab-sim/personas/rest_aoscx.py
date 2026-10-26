"""Persona REST/HTTPS no estilo ArubaOS-CX REST API v10.08 (DEC-113/DEC-126; roadmap §4.2 L3). Só biblioteca padrão.

Autenticação em duas etapas, como na API do AOS-CX: POST /rest/v10.08/login (form-urlencoded username/password)
devolve Set-Cookie "id=<sessão>"; as demais rotas exigem esse cookie. POST /rest/v10.08/logout encerra a sessão.
Sessões ficam só em memória do processo (sem expiração nesta versão). Usuário e senha: segredo `password`
(TSIM_USER / TSIM_PASSWORD), nunca na imagem.
Rotas de sucesso: GET /rest/v10.08/system -> fixtures/<f>/rest/system.json;
GET /rest/v10.08/system/interfaces -> fixtures/<f>/rest/system-interfaces.json.
Sem cookie ou com cookie inválido/encerrado: 401. Login errado: 401. Caminho fora das rotas: 404.
Método diferente de GET/POST nas rotas: 405 com Allow. Não reproduz a API real além destas rotas.
"""
import argparse
import hmac
import http.server
import json
import os
import secrets
import ssl
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import load_secret  # noqa: E402

PREFIX = "/rest/v10.08"
ROUTES = {
    f"{PREFIX}/system": "system.json",
    f"{PREFIX}/system/interfaces": "system-interfaces.json",
}
SESSION_COOKIE = "id"


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "TarantulaSIM/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # só método e caminho (sem query, sem cabeçalhos, sem corpo)
        sys.stderr.write(f"{self.command} {self.path.partition('?')[0]}\n")

    def _session(self):
        """Cookie de sessão válido (comparado em tempo constante) ou None."""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                for known in list(self.server.sessions):  # cópia: outra conexão pode alterar o conjunto
                    if hmac.compare_digest(known.encode(), value.encode()):
                        return known
        return None

    def _send(self, status, body=b"", ctype="application/json", extra=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, message):
        body = json.dumps({"title": message, "status": status}).encode()
        self._send(status, body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(min(length, 4096)).decode("utf-8", "replace") if length else ""

    def do_POST(self):
        path = self.path.partition("?")[0]
        if path == f"{PREFIX}/login":
            return self._login()
        if path == f"{PREFIX}/logout":
            session = self._session()
            if session is None:
                return self._error(401, "Unauthorized")
            self.server.sessions.discard(session)
            return self._send(200, b"{}")
        if path in ROUTES:
            return self._not_allowed(path)
        return self._error(404, "Not Found")

    def _login(self):
        form = urllib.parse.parse_qs(self._body(), keep_blank_values=True)
        user = (form.get("username") or [""])[0]
        password = (form.get("password") or [""])[0]
        ok = hmac.compare_digest(user.encode(), self.server.user.encode()) and \
            hmac.compare_digest(password.encode(), self.server.password.encode())
        if not ok:
            return self._error(401, "Unauthorized")
        token = secrets.token_hex(16)
        self.server.sessions.add(token)
        return self._send(200, b"{}", extra=[("Set-Cookie", f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; Secure")])

    def do_GET(self):
        path = self.path.partition("?")[0]
        if self._session() is None:
            return self._error(401, "Unauthorized")
        if path in ROUTES:
            return self._send(200, (self.server.fixture / "rest" / ROUTES[path]).read_bytes())
        if path == f"{PREFIX}/login" or path == f"{PREFIX}/logout":
            return self._not_allowed(path)
        return self._error(404, "Not Found")

    def _not_allowed(self, path):
        self.send_response(405)
        self.send_header("Allow", "GET" if path in ROUTES else "POST")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_PUT = do_DELETE = do_PATCH = lambda self: self._not_allowed(self.path.partition("?")[0])


class Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(argv=None):
    ap = argparse.ArgumentParser(description="Persona REST/HTTPS AOS-CX (sintética, TLS com a PKI de teste).")
    ap.add_argument("--fixture", required=True)
    ap.add_argument("--cert", required=True, help="cadeia do servidor (folha + intermediária)")
    ap.add_argument("--key", required=True)
    ap.add_argument("--secret", default="/etc/tsim/secret.env")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=443)
    args = ap.parse_args(argv)
    secret = load_secret(args.secret)
    if not secret.get("TSIM_USER") or not secret.get("TSIM_PASSWORD"):
        raise SystemExit("TSIM_USER/TSIM_PASSWORD ausentes")
    server = Server((args.host, args.port), Handler)
    server.user = secret["TSIM_USER"]
    server.password = secret["TSIM_PASSWORD"]
    server.sessions = set()
    server.fixture = Path(args.fixture)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    # ponytail: handshake feito no accept (uma conexão por vez no laço principal); aceitável para laboratório.
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
