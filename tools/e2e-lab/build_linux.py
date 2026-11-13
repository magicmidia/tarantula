#!/usr/bin/env python3
"""Compila SERVER, CLI, AGENT e o auxiliar de bootstrap (lab-helper) para Linux, no conteiner Rust, sem rede.

Infraestrutura de laboratorio (nao e entrega de produto). Reaproveita `tools/podman_rust.py` (tar do repositorio por
stdin, registro de crates do host somente-leitura). O alvo fica no volume `tarantula_e2elab_target`; os binarios saem
em `.local/e2elab/bin/` (ignorado pelo Git). Uso: python -X utf8 tools/e2e-lab/build_linux.py
"""
from __future__ import annotations

import io
import json
import os
import sys
import tarfile
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ / "tools"))
import podman_rust  # noqa: E402

# O volume de cache pode ser outro por trilha (TFIX usa `tarantula_tfix_target`): TARANTULA_E2ELAB_TARGET_VOLUME; o `down --purge` so remove o padrao.
VOLUME = os.environ.get("TARANTULA_E2ELAB_TARGET_VOLUME", "tarantula_e2elab_target")
BIN = RAIZ / ".local" / "e2elab" / "bin"
HELPER_ORIGEM = RAIZ / "docs" / "desenvolvimento" / "lab-visual" / "lab-helper"
NTS_ORIGEM = Path(__file__).resolve().parent / "nts-lab"
BINARIOS = ["tarantula-server", "tarantula", "tarantula-agent", "tarantula-lab-helper", "tarantula-lab-nts"]

SCRIPT = """
cargo build --release --locked --offline -p tarantula-server -p tarantula-cli -p tarantula-agent >&2
mkdir -p /tmp/helper
cp -r /helper-src/. /tmp/helper/
cp /work/Cargo.lock /tmp/helper/Cargo.lock
(cd /tmp/helper && CARGO_TARGET_DIR=/tmp/target/helper cargo build --release --offline >&2)
mkdir -p /tmp/nts && cp -r /nts-src/. /tmp/nts/ && cp /work/Cargo.lock /tmp/nts/Cargo.lock
(cd /tmp/nts && CARGO_TARGET_DIR=/tmp/target/nts cargo build --release --offline >&2)
mkdir -p /tmp/out
for b in tarantula-server tarantula tarantula-agent; do cp /tmp/target/release/$b /tmp/out/$b; done
cp /tmp/target/helper/release/tarantula-lab-helper /tmp/out/tarantula-lab-helper
cp /tmp/target/nts/release/tarantula-lab-nts /tmp/out/tarantula-lab-nts
strip --strip-unneeded /tmp/out/* >&2
tar -c -C /tmp/out tarantula-server tarantula tarantula-agent tarantula-lab-helper tarantula-lab-nts
"""


def construir() -> int:
    stage = RAIZ / ".local" / "e2elab" / "helper-src"
    (stage / "src").mkdir(parents=True, exist_ok=True)
    toml = (HELPER_ORIGEM / "Cargo.toml").read_text(encoding="utf-8").replace(
        '"../../../../Tarantula-SERVER"', '"/work/Tarantula-SERVER"')
    (stage / "Cargo.toml").write_bytes(toml.replace("\r\n", "\n").encode())
    (stage / "src" / "main.rs").write_bytes((HELPER_ORIGEM / "src" / "main.rs").read_bytes().replace(b"\r\n", b"\n"))
    r = podman_rust.run(SCRIPT, capture_stdout=True,
                        extra_podman_args=["-v", f"{VOLUME}:/tmp/target", "-v", f"{stage}:/helper-src:ro", "-v", f"{NTS_ORIGEM}:/nts-src:ro"])
    if r.returncode != 0:
        print(f"build_linux: falhou (codigo {r.returncode})", file=sys.stderr)
        return r.returncode
    BIN.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tar:
        for membro in tar.getmembers():
            (BIN / membro.name).write_bytes(tar.extractfile(membro).read())
    print(json.dumps({n: (BIN / n).stat().st_size for n in BINARIOS}))
    return 0


if __name__ == "__main__":
    sys.exit(construir())
