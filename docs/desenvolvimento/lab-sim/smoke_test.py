"""Teste de fumaça do laboratório de simuladores (roadmap §4.2 L2). Somente biblioteca padrão; só 127.0.0.1.

Prova, contra os contêineres do lab_sim.py up:
  1. NATS 2.15.1 com JetStream habilitado: monitoramento HTTP (/healthz, /varz, /jsz) e API $JS.API
     pelo protocolo cliente: conta, stream em arquivo, publicação com PubAck, estado e remoção.
  2. toxiproxy 2.12.0 repassa uma conexão TCP real ao NATS, aplica latência (800 ms), corta a conexão
     aberta ao desabilitar o proxy, recusa novas conexões e volta a repassar após reabilitar.

Saída 0 somente se todas as verificações passarem. Não é prova de persistência após reinício.
"""
import json
import secrets
import socket
import sys
import time
import urllib.error
import urllib.request

HOST = "127.0.0.1"
NATS_CLIENT = 16422
NATS_MONITOR = 16822
TOXI_API = 16474
TOXI_PORT = 16520
PROXY = "tarantula-sim-nats"
UPSTREAM = "tarantula-sim-nats:4222"  # DNS da rede interna tarantula-sim-net
STREAM = "TSIM_SMOKE"
TIMEOUT = 5
LATENCY_MS = 800

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
results: list[bool] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" -- {detail}" if detail else ""))


def http(method: str, port: int, path: str, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(f"http://{HOST}:{port}{path}", data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with _opener.open(request, timeout=TIMEOUT) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


class Wire:
    """Cliente NATS mínimo sobre socket (protocolo texto documentado pelo NATS)."""

    def __init__(self, port: int):
        self.sock = socket.create_connection((HOST, port), timeout=TIMEOUT)
        self.buf = b""
        self.sid = 0

    def close(self) -> None:
        self.sock.close()

    def _fill(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("conexão encerrada pelo servidor")
        self.buf += chunk

    def line(self) -> bytes:
        while b"\r\n" not in self.buf:
            self._fill()
        out, self.buf = self.buf.split(b"\r\n", 1)
        return out

    def take(self, size: int) -> bytes:
        while len(self.buf) < size + 2:
            self._fill()
        data, self.buf = self.buf[:size], self.buf[size + 2:]
        return data

    def handshake(self) -> dict:
        info = self.line()
        if not info.startswith(b"INFO "):
            raise RuntimeError(f"esperado INFO, recebido {info[:40]!r}")
        connect = {"verbose": False, "pedantic": False, "lang": "python", "version": "stdlib",
                   "protocol": 1, "headers": True, "no_responders": True}
        self.sock.sendall(b"CONNECT " + json.dumps(connect).encode() + b"\r\nPING\r\n")
        self.wait_pong()
        return json.loads(info[5:])

    def wait_pong(self) -> None:
        while True:
            current = self.line()
            if current == b"PONG":
                return
            if current == b"PING":
                self.sock.sendall(b"PONG\r\n")
            elif current.startswith(b"-ERR"):
                raise RuntimeError(current.decode(errors="replace"))

    def ping(self) -> None:
        self.sock.sendall(b"PING\r\n")
        self.wait_pong()

    def request(self, subject: str, payload: bytes = b"") -> dict:
        """Requisição com resposta única: inbox nova com SID próprio e UNSUB ao final."""
        self.sid += 1
        sid = str(self.sid)
        inbox = "_INBOX." + secrets.token_hex(8)
        self.sock.sendall(f"SUB {inbox} {sid}\r\n".encode())
        self.sock.sendall(f"PUB {subject} {inbox} {len(payload)}\r\n".encode() + payload + b"\r\n")
        while True:
            current = self.line()
            if current.startswith(b"MSG ") or current.startswith(b"HMSG "):
                parts = current.split(b" ")
                if current.startswith(b"MSG "):
                    body = self.take(int(parts[-1]))
                else:
                    header_len, total = int(parts[-2]), int(parts[-1])
                    body = self.take(total)[header_len:]
                self.sock.sendall(f"UNSUB {sid}\r\n".encode())
                return json.loads(body)
            if current == b"PING":
                self.sock.sendall(b"PONG\r\n")
            elif current.startswith(b"-ERR"):
                raise RuntimeError(current.decode(errors="replace"))


def js(wire: Wire, api: str, payload: dict | None = None) -> dict:
    return wire.request(f"$JS.API.{api}", b"" if payload is None else json.dumps(payload).encode())


def test_monitor() -> None:
    status, raw = http("GET", NATS_MONITOR, "/healthz")
    check("NATS /healthz responde 200", status == 200 and json.loads(raw).get("status") == "ok", f"HTTP {status}")
    _, raw = http("GET", NATS_MONITOR, "/varz")
    varz = json.loads(raw)
    check("NATS versao 2.15.1", varz.get("version") == "2.15.1", str(varz.get("version")))
    check("JetStream habilitado (/varz)", isinstance(varz.get("jetstream"), dict))
    _, raw = http("GET", NATS_MONITOR, "/jsz")
    config = json.loads(raw).get("config", {})
    check("JetStream com diretorio de armazenamento em /data", str(config.get("store_dir", "")).startswith("/data"),
          str(config.get("store_dir")))


def test_jetstream() -> None:
    wire = Wire(NATS_CLIENT)
    try:
        info = wire.handshake()
        check("cliente NATS (porta 16422) recebe INFO e PONG", info.get("version") == "2.15.1")
        check("INFO anuncia jetstream=true", info.get("jetstream") is True)
        account = js(wire, "INFO")
        check("API JetStream responde account_info", "error" not in account and "memory" in account,
              str(account.get("type", ""))[:60])
        js(wire, f"STREAM.DELETE.{STREAM}")  # resíduo de execução anterior, se houver
        created = js(wire, f"STREAM.CREATE.{STREAM}", {
            "name": STREAM, "subjects": ["tsim.smoke.>"], "storage": "file", "retention": "limits", "max_msgs": 100})
        check("stream em armazenamento de arquivo criado", "error" not in created
              and created.get("config", {}).get("storage") == "file", str(created.get("error", "")))
        ack = wire.request("tsim.smoke.1", b'{"smoke": 1}')
        check("publicacao com PubAck do JetStream", ack.get("stream") == STREAM and ack.get("seq") == 1,
              str(ack.get("error", ack))[:80])
        state = js(wire, f"STREAM.INFO.{STREAM}")
        check("stream contem 1 mensagem armazenada", state.get("state", {}).get("messages") == 1)
        deleted = js(wire, f"STREAM.DELETE.{STREAM}")
        check("stream de teste removido", deleted.get("success") is True)
    finally:
        wire.close()


def toxi(method: str, path: str, body=None):
    return http(method, TOXI_API, path, body)


def proxy_body(enabled: bool) -> dict:
    return {"name": PROXY, "listen": f"0.0.0.0:{TOXI_PORT}", "upstream": UPSTREAM, "enabled": enabled}


def timed_handshake() -> tuple[float, dict]:
    started = time.monotonic()
    wire = Wire(TOXI_PORT)
    try:
        info = wire.handshake()
        return time.monotonic() - started, info
    finally:
        wire.close()


def test_toxiproxy() -> None:
    status, raw = toxi("GET", "/version")
    check("toxiproxy API responde /version", status == 200, f"HTTP {status} {raw[:40]!r}")
    toxi("DELETE", f"/proxies/{PROXY}")  # resíduo de execução anterior
    status, _ = toxi("POST", "/proxies", proxy_body(True))
    check("proxy tarantula-sim-nats criado", status == 201, f"HTTP {status}")
    try:
        elapsed, info = timed_handshake()
        check("repasse: INFO do NATS atravessa o toxiproxy", info.get("version") == "2.15.1", f"{elapsed:.3f} s")
        wire = Wire(TOXI_PORT)
        try:
            wire.handshake()
            wire.ping()
            check("repasse: PING/PONG do NATS pelo proxy", True)
        finally:
            wire.close()

        status, _ = toxi("POST", f"/proxies/{PROXY}/toxics", {
            "name": "lat-down", "type": "latency", "stream": "downstream", "toxicity": 1.0,
            "attributes": {"latency": LATENCY_MS, "jitter": 0}})
        check("toxic de latencia aceito", status == 200, f"HTTP {status}")
        elapsed, _ = timed_handshake()
        check(f"latencia aplicada: handshake NATS leva >= {LATENCY_MS - 100} ms", elapsed >= (LATENCY_MS - 100) / 1000,
              f"{elapsed:.3f} s")
        toxi("DELETE", f"/proxies/{PROXY}/toxics/lat-down")

        kept = Wire(TOXI_PORT)
        kept.handshake()
        kept.ping()
        status, _ = toxi("POST", f"/proxies/{PROXY}", proxy_body(False))
        check("proxy desabilitado (corte)", status == 200, f"HTTP {status}")
        cut = False
        try:
            kept.ping()
        except socket.timeout:
            cut = False
        except OSError:
            cut = True
        finally:
            kept.close()
        check("corte: conexao aberta e encerrada ao desabilitar o proxy", cut)
        dropped = False  # toxiproxy 2.12 aceita o TCP e fecha sem dados (ou recusa, conforme a versão)
        try:
            probe = socket.create_connection((HOST, TOXI_PORT), timeout=TIMEOUT)
            try:
                dropped = probe.recv(65536) == b""
            except ConnectionResetError:
                dropped = True
            finally:
                probe.close()
        except ConnectionRefusedError:
            dropped = True
        check("novas conexoes com proxy desabilitado sao encerradas sem dados (EOF ou recusa)", dropped)

        status, _ = toxi("POST", f"/proxies/{PROXY}", proxy_body(True))
        check("proxy reabilitado", status == 200, f"HTTP {status}")
        wire = Wire(TOXI_PORT)
        try:
            wire.handshake()
            wire.ping()
            check("restauracao: proxy volta a repassar PING/PONG", True)
        finally:
            wire.close()
    finally:
        toxi("DELETE", f"/proxies/{PROXY}")


def main() -> int:
    for step in (test_monitor, test_jetstream, test_toxiproxy):
        try:
            step()
        except Exception as error:  # registra a falha e segue para as demais verificações
            check(f"{step.__name__} executou sem excecao", False, repr(error))
    passed, total = sum(results), len(results)
    print(f"RESULTADO: {passed}/{total} verificacoes aprovadas")
    return 0 if total > 0 and passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
