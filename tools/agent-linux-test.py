#!/usr/bin/env python3
"""Roda `cargo test -p tarantula-agent` num conteiner Linux (Podman), sem rede.

Cobre os caminhos so-Unix do AGENT (modos 0600/0700, symlinks, O_EXCL,
credencial systemd) que o host Windows nao executa. Argumentos apos `--` vao
ao `cargo test` (ex.: `-- --test identity`). O alvo de compilacao fica no
volume Podman `tarantula-linux-target` (cache entre execucoes); remova com
`podman volume rm tarantula-linux-target`. Testes que dependem de PostgreSQL
ficam sem TARANTULA_TEST_* e se auto-ignoram.

    python -X utf8 tools/agent-linux-test.py -- --lib
"""
from __future__ import annotations

import shlex
import sys

from podman_rust import run

VOLUME = "tarantula-linux-target"


def main() -> int:
    arguments = sys.argv[1:]
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    script = (
        "cargo test -p tarantula-agent --offline --locked --no-fail-fast "
        + " ".join(shlex.quote(argument) for argument in arguments)
    )
    result = run(script, extra_podman_args=["-v", f"{VOLUME}:/tmp/target"])
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
