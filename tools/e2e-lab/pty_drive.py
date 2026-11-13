#!/usr/bin/env python3
"""Aciona um comando INTERATIVO (que recusa rodar sem terminal) por um pseudoterminal, so biblioteca padrao.
Roda dentro de um contêiner de laboratorio (Linux). Ambiente: PTY_SCRIPT = JSON [[regex_do_que_esperar, texto_a_enviar], ...].
Uso: python3 pty_drive.py comando args...   Saida (stdout): JSON {"exit": codigo, "falhou_em": regex|null, "transcricao": "..."}.
O que o usuario digita em prompt sem eco nao aparece na transcricao (o terminal nao o ecoa)."""
import json
import os
import pty
import re
import select
import sys
import time


def main() -> int:
    script = json.loads(os.environ["PTY_SCRIPT"])
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(sys.argv[1], sys.argv[1:])
    transcript, falhou = "", None
    buf = ""
    for esperar, enviar in script:
        fim = time.time() + 90
        while not re.search(esperar, buf, re.I | re.S):
            if time.time() > fim:
                falhou = esperar
                break
            pronto, _, _ = select.select([fd], [], [], 1.0)
            if not pronto:
                continue
            try:
                dados = os.read(fd, 4096)
            except OSError:
                dados = b""
            if not dados:
                falhou = esperar
                break
            texto = dados.decode("utf-8", "replace")
            buf += texto
            transcript += texto
        if falhou:
            break
        buf = ""
        time.sleep(0.3)
        os.write(fd, (enviar + "\n").encode())
    # le o resto ate o fim do processo
    final = None
    fim = time.time() + 8
    while time.time() < fim:
        pronto, _, _ = select.select([fd], [], [], 1.0)
        if pronto:
            try:
                dados = os.read(fd, 4096)
            except OSError:
                break
            if not dados:
                break
            transcript += dados.decode("utf-8", "replace")
        else:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                final = os.waitstatus_to_exitcode(status)
                break
    try:
        if final is not None:
            raise ChildProcessError
        done, status = os.waitpid(pid, os.WNOHANG)
        if not done:  # ainda esperando entrada: encerra (o roteiro acabou)
            os.kill(pid, 15)
            time.sleep(1)
            done, status = os.waitpid(pid, os.WNOHANG)
        codigo = os.waitstatus_to_exitcode(status) if done else -15
    except ChildProcessError:
        codigo = final if final is not None else -1
    print(json.dumps({"exit": codigo, "falhou_em": falhou, "transcricao": re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", transcript)[-3500:]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
