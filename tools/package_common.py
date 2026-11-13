"""Apoio comum de tools/package_oci.py e tools/package_deb.py (07-T4/07-T2). Só biblioteca padrão.

* `rust_context(dest)`: contexto de build do workspace Rust (o mesmo recorte e a mesma normalização CRLF->LF de
  tools/podman_rust.py, porque os checksums das migrações embutidas dependem do fim de linha) + `packaging/`.
* `web_context(dest)`: Tarantula-WEB sem vendor, node_modules, testes, .env, banco e artefatos locais.
* `podman(...)`: chamada ao Podman; `Report`: contagem de verificações no formato PASS/FAIL (sem sucesso presumido).
"""
from __future__ import annotations

import io
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import podman_rust  # noqa: E402  (mesmo diretório)

ROOT = podman_rust.ROOT
WORK = ROOT / ".local" / "package"  # ignorado pelo Git (.gitignore da raiz cobre .local)
VERSION = "0.1.0"  # SemVer 0.x até o aceite G5 (DEC-133); o Cargo.toml dos crates também declara 0.1.0

WEB_SKIP_DIRS = {"vendor", "node_modules", "tests", "provas", "logs", "build", "hot"}
WEB_SKIP_NAMES = {".phpunit.result.cache", "hot", "playwright.config.ts", "playwright.geometry.config.ts", "phpunit.xml"}
WEB_SKIP_PREFIXES = (".env",)
WEB_SKIP_SUFFIXES = (".sqlite", ".sqlite-journal", ".log")


def lf_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    if b"\0" not in data[:4096]:  # texto: LF (CRLF do checkout no Windows não entra no contexto)
        data = data.replace(b"\r\n", b"\n")
    dst.write_bytes(data)


def clean(dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)


def copy_packaging(dest: Path) -> None:
    for path in sorted((ROOT / "packaging").rglob("*")):
        if path.is_file():
            lf_copy(path, dest / path.relative_to(ROOT))


def rust_context(dest: Path) -> Path:
    clean(dest)
    with tarfile.open(fileobj=io.BytesIO(podman_rust.build_context())) as archive:
        archive.extractall(dest, filter="data")
    copy_packaging(dest)
    return dest


def web_context(dest: Path) -> Path:
    clean(dest)
    web = ROOT / "Tarantula-WEB"
    for path in sorted(web.rglob("*")):
        relative = path.relative_to(web)
        if not path.is_file() or any(part in WEB_SKIP_DIRS for part in relative.parts[:-1]):
            continue
        if path.name in WEB_SKIP_NAMES or path.name.startswith(WEB_SKIP_PREFIXES) or path.name.endswith(WEB_SKIP_SUFFIXES):
            continue
        if relative.parts[0] == "storage" and path.name != ".gitkeep" and path.name != ".gitignore":
            continue
        lf_copy(path, dest / "web" / relative)
    copy_packaging(dest)
    return dest


def podman(*args: str, check: bool = True, input: bytes | None = None, timeout: int | None = None,
           capture: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(["podman", *args], input=input, capture_output=capture, timeout=timeout)
    if check and result.returncode != 0:
        sys.exit(f"podman {' '.join(args[:3])} falhou ({result.returncode}): "
                 f"{(result.stderr or b'').decode('utf-8', 'replace')[-2000:]}")
    return result


def text(result: subprocess.CompletedProcess) -> str:
    return ((result.stdout or b"") + (result.stderr or b"")).decode("utf-8", "replace").replace("\r", "")


class Report:
    """PASS/FAIL por verificação; `exit_code` é 1 se alguma falhou."""

    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append((name, bool(ok), detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""), flush=True)
        return bool(ok)

    @property
    def exit_code(self) -> int:
        return 0 if self.rows and all(ok for _, ok, _ in self.rows) else 1

    def summary(self) -> None:
        passed = sum(ok for _, ok, _ in self.rows)
        print(f"-- {passed}/{len(self.rows)} verificações passaram", flush=True)


# Segredo plantado de propósito (controle positivo da varredura): valor fictício e inconfundível.
CANARY = "TARANTULA-CANARY-7f3a91c2d8e04b56a1f0c9e2b3d4a5f6-NAO-E-SEGREDO"


# Bloco PEM de chave privada COMPLETO (o cabeçalho sozinho aparece como texto em bibliotecas TLS).
PRIVATE_KEY_BLOCK = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=\s]{40,}-----END ")


def scan_tar(archive_bytes: bytes, needles: list[str]) -> list[str]:
    """Varre um `podman export` (tar do sistema de arquivos): arquivos de segredo pelo nome, bloco de chave privada
    PEM e as agulhas (valores de segredo conhecidos) no conteúdo. Lista vazia = limpo."""
    found: list[str] = []
    encoded = [needle.encode() for needle in needles]
    with tarfile.open(fileobj=io.BytesIO(archive_bytes)) as archive:
        for member in archive:
            if not member.isfile():
                continue
            base = member.name.rsplit("/", 1)[-1]
            if base.startswith(".env") or base.endswith((".sqlite", ".key", ".p12", ".pfx", ".cred")):
                found.append(f"nome:{member.name}")
                continue
            if member.size > 64 * 1024 * 1024:
                continue
            handle = archive.extractfile(member)
            data = handle.read() if handle else b""
            # Bibliotecas ELF (libgnutls) trazem chaves de exemplo embutidas: o bloco PEM só vale em arquivo que não é ELF.
            pem = data[:4] != b"\x7fELF" and PRIVATE_KEY_BLOCK.search(data)
            if pem or any(needle in data for needle in encoded):
                found.append(f"conteudo:{member.name}")
    return found
