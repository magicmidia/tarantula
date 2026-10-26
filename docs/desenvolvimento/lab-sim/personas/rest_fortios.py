"""Persona REST/HTTPS no estilo FortiOS (DEC-113/DEC-126; roadmap §4.2 L3). Só biblioteca padrão (http.server + ssl).

Autenticação: `Authorization: Bearer <TSIM_API_TOKEN>` (sem token na query string). Rotas de sucesso:
  GET /api/v2/monitor/system/status -> fixtures/fortios/rest/monitor-system-status.json
  GET /api/v2/cmdb/system/global    -> fixtures/fortios/rest/cmdb-system-global.json
Cenários negativos (com token): /api/v2/monitor/redirect (302 para outro host, que o cliente não deve seguir),
/api/v2/monitor/huge (corpo de 8 MiB) e /api/v2/monitor/deep (JSON com 2000 níveis).
Demais caminhos: 404; métodos diferentes de GET: 405. Não reproduz a API real do FortiOS além destas rotas.
"""
import argparse
import hmac
import http.server
import json
import os
import ssl
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import load_secret  # noqa: E402

ROUTES = {
    "/api/v2/monitor/system/status": "monitor-system-status.json",
    "/api/v2/cmdb/system/global": "cmdb-system-global.json",
}
REDIRECT_TARGET = "https://outro-host.test/api/v2/monitor/system/status"
HUGE_BYTES = 8 * 1024 * 1024
DEEP_LEVELS = 2000
CHUNK = b"A" * 65536


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "TarantulaSIM/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # sem query string e sem cabeçalhos (nada sensível no log)
        sys.stderr.write(f"{self.command} {self.path.partition('?')[0]}\n")

    def _authorized(self):
        expected = f"Bearer {self.server.token}".encode()
        return hmac.compare_digest(self.headers.get("Authorization", "").encode(), expected)

    def _send(self, status, body=b"", ctype="application/json", extra=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, message):
        body = json.dumps({"http_method": self.command, "status": "error", "http_status": status,
                           "error": -1, "message": message}).encode()
        self._send(status, body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if not self._authorized():
            return self._error(401, "Unauthorized")
        if path in ROUTES:
            return self._send(200, (self.server.fixture / "rest" / ROUTES[path]).read_bytes())
        if path == "/api/v2/monitor/redirect":
            return self._send(302, extra=[("Location", REDIRECT_TARGET)], ctype="text/plain")
        if path == "/api/v2/monitor/huge":
            return self._huge()
        if path == "/api/v2/monitor/deep":
            return self._send(200, ('{"a":' * DEEP_LEVELS + "1" + "}" * DEEP_LEVELS).encode())
        return self._error(404, "Not Found")

    def _huge(self):
        prefix, suffix = b'{"results":"', b'"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(prefix) + HUGE_BYTES + len(suffix)))
        self.end_headers()
        self.wfile.write(prefix)
        remaining = HUGE_BYTES
        while remaining:
            n = min(remaining, len(CHUNK))
            self.wfile.write(CHUNK[:n])
            remaining -= n
        self.wfile.write(suffix)

    def _not_allowed(self):
        if not self._authorized():
            return self._error(401, "Unauthorized")
        self.send_response(405)
        self.send_header("Allow", "GET")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_PUT = do_DELETE = do_PATCH = _not_allowed


class Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(argv=None):
    ap = argparse.ArgumentParser(description="Persona REST/HTTPS (sintética, TLS com a PKI de teste).")
    ap.add_argument("--fixture", required=True)
    ap.add_argument("--cert", required=True, help="cadeia do servidor (folha + intermediária)")
    ap.add_argument("--key", required=True)
    ap.add_argument("--secret", default="/etc/tsim/secret.env")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=443)
    args = ap.parse_args(argv)
    secret = load_secret(args.secret)
    if not secret.get("TSIM_API_TOKEN"):
        raise SystemExit("TSIM_API_TOKEN ausente")
    server = Server((args.host, args.port), Handler)
    server.token = secret["TSIM_API_TOKEN"]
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
