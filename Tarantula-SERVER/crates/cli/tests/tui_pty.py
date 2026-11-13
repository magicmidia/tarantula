#!/usr/bin/env python3
"""A TUI num pseudo-terminal de verdade (Linux/macOS; 06-T5). Sem dependencia: so a biblioteca padrao.

Uso: python3 tui_pty.py CAMINHO_DO_BINARIO_TARANTULA

Prova (docs/arquitetura/ond06/06-T5-tui.md, "Provas exigidas"):
  1. `tarantula tui` sobe, desenha a tela (o menu) e sai com codigo 0 no Ctrl+C;
  2. o `termios` do terminal volta ao estado de antes (modo cru desfeito, eco de volta);
  3. a tela alternativa e deixada (a sequencia de saida aparece) e nunca deixa o cursor escondido;
  4. `TERM=dumb` recusa com o codigo 11 e uma mensagem, sem desenhar nada.
Sai com 0 se tudo passou, 1 com a lista do que falhou.
"""
import fcntl
import os
import pty
import select
import signal
import struct
import sys
import tempfile
import termios
import time

CTRL_C = b"\x03"
ROWS, COLS = 40, 120  # em Linux o pty nasce 0x0 e a TUI não desenha sem janela (mínimo 80x24)
EXIT_GRACE = 5.0  # prazo para o filho terminar depois da leitura; passado isso ele leva SIGKILL


def reap(pid):
    """Espera o filho por até EXIT_GRACE s; se não terminar, mata. Devolve True se terminou sozinho."""
    end = time.time() + EXIT_GRACE
    while time.time() < end:
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return True
        except ChildProcessError:
            return True
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except (ProcessLookupError, ChildProcessError):
        pass
    return False


def run_in_pty(binary, env_extra, keys, config_dir, wait_for=b"Menu", timeout=15.0):
    """Roda `sh -c 'stty -g > antes; tarantula tui; echo EXIT=$?; stty -g > depois'` num pty e devolve
    (saida_bruta, codigo, antes, depois, morto). `morto`: o filho não terminou no prazo e levou SIGKILL."""
    antes = os.path.join(config_dir, "antes")
    depois = os.path.join(config_dir, "depois")
    script = (
        f'stty -g > "{antes}"; "{binary}" tui --server http://127.0.0.1:9; '
        f'echo "EXIT=$?"; stty -g > "{depois}"'
    )
    env = dict(os.environ, TARANTULA_CONFIG_DIR=config_dir, **env_extra)
    pid, fd = pty.fork()
    if pid == 0:  # filho: o stdin é o lado escravo do pty
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
        os.execvpe("sh", ["sh", "-c", script], env)
    buf = b""
    sent = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
        if keys and not sent and wait_for in buf:
            time.sleep(0.3)
            os.write(fd, keys)
            sent = True
        if b"EXIT=" in buf and sent or (not keys and b"EXIT=" in buf):
            time.sleep(0.2)
            break
    killed = not reap(pid)
    os.close(fd)  # o hangup do pty leva junto qualquer neto que sobrou
    code = None
    marker = buf.rfind(b"EXIT=")
    if marker >= 0:
        digits = b""
        for ch in buf[marker + 5:]:
            if 48 <= ch <= 57:
                digits += bytes([ch])
            else:
                break
        code = int(digits) if digits else None
    read = lambda p: open(p).read().strip() if os.path.exists(p) else None
    return buf, code, read(antes), read(depois), killed


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    binary = os.path.abspath(sys.argv[1])
    failures = []
    with tempfile.TemporaryDirectory() as config_dir:
        out, code, before, after, killed = run_in_pty(binary, {"TERM": "xterm-256color"}, CTRL_C, config_dir)
        if killed:
            failures.append(f"a TUI não terminou em {EXIT_GRACE:.0f} s (foi morta com SIGKILL)")
        if b"Menu" not in out:
            failures.append("a TUI não desenhou o menu")
        if code != 0:
            failures.append(f"Ctrl+C devia sair com 0, saiu com {code}")
        if before is None or before != after:
            failures.append(f"o termios não voltou ao estado inicial: {before!r} != {after!r}")
        if b"\x1b[?1049l" not in out:
            failures.append("a tela alternativa não foi deixada (falta ESC[?1049l)")
        if b"\x1b[?25l" in out.rsplit(b"\x1b[?1049l", 1)[-1]:
            failures.append("o cursor ficou escondido depois da saída")
        if b"\x1b]52" in out or b"\x07" in out.replace(b"\x1b]", b""):
            failures.append("a saída tem OSC 52 ou BEL")
    with tempfile.TemporaryDirectory() as config_dir:
        out, code, _, _, killed = run_in_pty(binary, {"TERM": "dumb"}, b"", config_dir, wait_for=b"EXIT=")
        if killed:
            failures.append(f"TERM=dumb não terminou em {EXIT_GRACE:.0f} s (foi morta com SIGKILL)")
        if code != 11:
            failures.append(f"TERM=dumb devia recusar com 11, saiu com {code}")
        if b"Menu" in out:
            failures.append("TERM=dumb não devia desenhar a tela")
    if failures:
        print("FALHOU:\n- " + "\n- ".join(failures))
        return 1
    print("ok: sobe, desenha, sai com 0 no Ctrl+C, termios restaurado, TERM=dumb recusa com 11")
    return 0


if __name__ == "__main__":
    sys.exit(main())
