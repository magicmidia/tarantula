#!/usr/bin/env python3
"""Cliente WebSocket de teste do terminal (RFC 6455 a mao, so biblioteca padrao), para rodar no espaco de rede do SERVER.

Entrada (JSON na entrada padrao): {"origin": "...", "path": "/api/v1/terminal/ws", "subprotocol": "tarantula.terminal.v1",
 "steps": [...]}. Passos: {"send_text": {obj}}, {"send_input": "texto"}, {"expect_text": "ready", "timeout": s},
 {"expect_output": "trecho", "timeout": s}, {"sleep": s}, {"expect_close": s}. Cada binario recebido e confirmado com
 {"t":"ack","bytes":n} (o credito do protocolo, 05-T7). Saida: {"handshake": {...}, "events": [...], "output": "...", "ok": bool}.
O ticket e enviado pelo chamador no primeiro quadro (`send_text` com `{"t":"hello","ticket":...}`), nunca na URL.
"""
import base64
import json
import os
import socket
import struct
import sys
import time


def frame(opcode: int, payload: bytes) -> bytes:
    mask = os.urandom(4)
    n = len(payload)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


class Wire:
    def __init__(self, sock: socket.socket):
        self.sock, self.buf = sock, b""

    def read_frame(self, timeout: float):
        """(opcode, payload) | None se o prazo acabou | 'eof'."""
        deadline = time.monotonic() + timeout
        while True:
            parsed = self.parse()
            if parsed:
                return parsed
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, TimeoutError):
                return None
            except OSError:
                return "eof"
            if not chunk:
                return "eof"
            self.buf += chunk

    def parse(self):
        b = self.buf
        if len(b) < 2:
            return None
        n, at = b[1] & 0x7F, 2
        if n == 126:
            if len(b) < 4:
                return None
            n, at = struct.unpack(">H", b[2:4])[0], 4
        elif n == 127:
            if len(b) < 10:
                return None
            n, at = struct.unpack(">Q", b[2:10])[0], 10
        if len(b) < at + n:
            return None
        opcode, payload = b[0] & 0x0F, b[at:at + n]
        self.buf = b[at + n:]
        return opcode, payload


def main() -> int:
    plan = json.load(sys.stdin)
    port = plan.get("port", 8080)
    proto = plan.get("subprotocol", "tarantula.terminal.v1")
    key = base64.b64encode(os.urandom(16)).decode()
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    headers = [f"GET {plan.get('path', '/api/v1/terminal/ws')} HTTP/1.1", f"Host: 127.0.0.1:{port}", "Upgrade: websocket",
               "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
    if proto:
        headers.append(f"Sec-WebSocket-Protocol: {proto}")
    if plan.get("origin") is not None:
        headers.append(f"Origin: {plan['origin']}")
    sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = sock.recv(4096)
        if not chunk:
            break
        raw += chunk
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
    hdrs = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
    out = {"handshake": {"status": status, "subprotocol": hdrs.get("sec-websocket-protocol"),
                         "extensions": hdrs.get("sec-websocket-extensions")}, "events": [], "output": "", "ok": True}
    if status != 101:
        out["ok"] = status == plan.get("expect_status")
        out["handshake"]["body"] = rest.decode("utf-8", "replace")[:600]
        json.dump(out, sys.stdout)
        return 0
    wire, t0, collected = Wire(sock), time.monotonic(), bytearray()
    wire.buf = rest

    def log(kind, **kw):
        out["events"].append({"t": round(time.monotonic() - t0, 2), "kind": kind, **kw})

    def pump(timeout, want_text=None, want_output=None):
        """Le ate a condicao, o fim da conexao ou o prazo; devolve True se a condicao valeu."""
        deadline = time.monotonic() + timeout
        while True:
            if want_output is not None and want_output.encode() in bytes(collected):
                return True
            left = deadline - time.monotonic()
            got = wire.read_frame(max(left, 0.01)) if left > 0 else None
            if got is None:
                return False
            if got == "eof":
                log("eof")
                return want_text == "eof"
            opcode, payload = got
            if opcode == 1:
                try:
                    obj = json.loads(payload)
                except ValueError:
                    obj = {"t": "?", "raw": payload[:80].decode("utf-8", "replace")}
                log("text", **{k: v for k, v in obj.items() if k != "ticket"})
                if want_text is not None and obj.get("t") == want_text:
                    return True
            elif opcode == 2:
                collected.extend(payload)
                log("binary", bytes=len(payload))
                sock.sendall(frame(1, json.dumps({"t": "ack", "bytes": len(payload)}).encode()))
            elif opcode == 8:
                log("close", code=struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else None)
                return want_text == "eof"
            elif opcode == 9:
                sock.sendall(frame(10, payload))

    for step in plan["steps"]:
        ok = True
        if "send_text" in step:
            sock.sendall(frame(1, json.dumps(step["send_text"]).encode()))
            log("sent_text", t_=step["send_text"].get("t"))
        elif "send_input" in step:
            sock.sendall(frame(2, step["send_input"].encode()))
            log("sent_input", bytes=len(step["send_input"].encode()))
        elif "expect_text" in step:
            ok = pump(step.get("timeout", 20), want_text=step["expect_text"])
        elif "expect_output" in step:
            ok = pump(step.get("timeout", 20), want_output=step["expect_output"])
        elif "sleep" in step:
            pump(step["sleep"])
        elif "expect_close" in step:
            ok = pump(step["expect_close"], want_text="eof")
        if not ok:
            out["ok"] = False
            log("step_failed", step={k: v for k, v in step.items() if k != "send_text"})
            break
    out["output"] = collected.decode("utf-8", "replace")[-6000:]
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
