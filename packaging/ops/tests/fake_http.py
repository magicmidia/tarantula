"""Servidor HTTP de mentira para os testes do comando `tarantula` (só loopback). Uso: fake_http.py PORTA ARQUIVO_DE_MODO

O modo (conteúdo do arquivo, relido a cada requisição): ok | maint | degraded | fail. Responde /healthz/ready e /up; o resto é 404.
"""
import http.server
import sys

PORT, MODE_FILE = int(sys.argv[1]), sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        mode = open(MODE_FILE, encoding="utf-8").read().strip()
        if self.path not in ("/healthz/ready", "/up"):
            code, body = 404, b"{}"
        elif mode == "fail":
            code, body = 500, b"{}"
        elif mode == "maint":
            code, body = 200, b'{"status":"ready","maintenance": true}'
        elif mode == "degraded":
            code, body = 200, b'{"status":"ready","messaging":"degraded"}'
        else:
            code, body = 200, b'{"status":"ready","maintenance":false}'
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silencioso
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
