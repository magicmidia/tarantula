#!/usr/bin/env python3
"""Cliente de teste que roda DENTRO do espaco de rede do SERVER (o REST so escuta em loopback, server_config.rs:179-184).

Le um pedido JSON da entrada padrao e imprime a resposta JSON. So biblioteca padrao (Python 3.11 da imagem do laboratorio).
  pedido:   {"method": "GET", "path": "/api/v1/instance", "headers": {...}, "body": {...}|null, "raw_body": "..."|null}
  resposta: {"status": 200, "headers": {...}, "json": {...}|null, "text": "..."}   (texto so se nao for JSON)
Uso interno de laboratorio; nunca fala com outro endereco que nao 127.0.0.1:8080 (ou o `--port` informado).
"""
import http.client
import json
import sys


def main() -> int:
    port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else 8080
    req = json.load(sys.stdin)
    body = req.get("raw_body")
    if body is None and req.get("body") is not None:
        body = json.dumps(req["body"])
    headers = {"Accept": "application/json", **req.get("headers", {})}
    if body is not None:
        headers.setdefault("Content-Type", "application/json")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=req.get("timeout", 60))
    conn.request(req["method"], req["path"], body=body.encode() if isinstance(body, str) else body, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    out = {"status": resp.status, "headers": {k.lower(): v for k, v in resp.getheaders()}}
    try:
        out["json"] = json.loads(raw) if raw else None
    except ValueError:
        out["json"] = None
        out["text"] = raw.decode("utf-8", "replace")[:4000]
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
