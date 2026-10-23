"""Execucao reproduzivel de cargo dentro do conteiner Rust (Podman), sem rede.

Usado por gen-proto.py (02-T8) e agent-linux-test.py. O repositorio e enviado
por stdin como tar em memoria (LF), o registro de crates do host entra
somente-leitura e o conteiner nunca escreve no repositorio.
"""
from __future__ import annotations

import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "docker.io/library/rust:1.97.1-bookworm"
# Entradas minimas para o workspace Cargo (SERVER, contracts, AGENT).
TREE = ["Cargo.toml", "Cargo.lock", "Tarantula-SERVER", "Tarantula-AGENT"]
SKIP_DIRS = {"target", "provas", ".git", "node_modules", "vendor", "spool"}
TEXT_SUFFIXES = {".rs", ".toml", ".lock", ".proto", ".sql", ".yaml", ".md", ".json"}

# Prepara CARGO_HOME: indice copiado (cargo grava nele), cache .crate por link
# simbolico somente-leitura. `--offline --locked` impede resolver versoes novas.
SETUP = """
set -eu
export CARGO_HOME=/cargo CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/tmp/target
mkdir -p /cargo/registry /work
cp -r /host-registry/index /cargo/registry/index
ln -s /host-registry/cache /cargo/registry/cache
tar -x -C /work
cd /work
"""


def normalize(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def build_context() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:

        def add(path: Path) -> None:
            data = path.read_bytes()
            if path.suffix in TEXT_SUFFIXES:
                data = normalize(data)
            info = tarfile.TarInfo(path.relative_to(ROOT).as_posix())
            info.size = len(data)
            info.mode = 0o644
            # mtime real: o cargo decide recompilar por mtime no volume de cache.
            info.mtime = int(path.stat().st_mtime)
            archive.addfile(info, io.BytesIO(data))

        for entry in TREE:
            base = ROOT / entry
            if base.is_file():
                add(base)
                continue
            for current, directories, files in os.walk(base):
                directories[:] = sorted(d for d in directories if d not in SKIP_DIRS)
                for name in sorted(files):
                    add(Path(current) / name)
    return buffer.getvalue()


def cargo_registry() -> Path:
    home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    registry = home / "registry"
    if not (registry / "index").is_dir() or not (registry / "cache").is_dir():
        sys.exit(f"registro de crates ausente em {registry}: rode o build offline antes")
    return registry


def run(script: str, *, extra_podman_args: list[str] | None = None,
        capture_stdout: bool = False) -> subprocess.CompletedProcess:
    """Roda SETUP + `script` no conteiner; o tar do repositorio vai por stdin."""
    command = [
        "podman", "run", "--rm", "-i", "--pull=never", "--network", "none",
        "-v", f"{cargo_registry()}:/host-registry:ro",
        *(extra_podman_args or []),
        IMAGE, "sh", "-c", SETUP + script,
    ]
    return subprocess.run(
        command,
        input=build_context(),
        stdout=subprocess.PIPE if capture_stdout else None,
    )
