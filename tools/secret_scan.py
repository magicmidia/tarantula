#!/usr/bin/env python3
"""Varredura de segredos do repositório versionado (07-T11). Somente biblioteca padrão.

    python -X utf8 tools/secret_scan.py scan [--extra CAMINHO ...]   # git ls-files (+ pastas/arquivos extras)
    python -X utf8 tools/secret_scan.py selftest                     # controle positivo: planta cada defeito

Regras: chave privada PEM, APP_KEY=base64:, URL com senha, token `tsa_` (SERVER), JWT, chave AWS, token
GitHub/Slack. Achado fora da allowlist => saída 1. A allowlist é EXATA: (caminho, regra, 16 primeiros hex do SHA-256 do
trecho casado) com motivo; um trecho diferente no mesmo arquivo continua sendo achado. Entrada da allowlist que não
casa mais com nada é reportada (obsoleta) e também falha, para a lista não apodrecer.

Também abre dentro de arquivos .zip/.tar/.tar.gz/.tgz/.deb(ar) de `--extra`/versionados (um nível) e lê binários
como bytes (PEM e padrões ASCII dentro de imagens/fontes). Nada é impresso do segredo além de 6 caracteres e do hash.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 8 * 1024 * 1024

# (nome, regex sobre bytes). `tsa_` + 64 hex é o formato real (service_accounts.rs); o piso de 32 pega prefixos
# truncados colados por engano.
RULES: list[tuple[str, re.Pattern[bytes]]] = [
    ("pem-private-key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:(?s:.{0,3200}?)-----END [A-Z ]+-----)?")),
    ("laravel-app-key", re.compile(rb"APP_KEY\s*=\s*['\"]?base64:[A-Za-z0-9+/=]{20,}")),
    ("url-with-password", re.compile(rb"\b[a-z][a-z0-9+.\-]{1,15}://[^\s/:@'\"<>$`{}]{1,64}:[^\s/@'\"<>$`{}]{1,128}@[A-Za-z0-9.\-\[\]]{1,255}")),
    ("tarantula-service-token", re.compile(rb"\btsa_[0-9a-fA-F]{32,}")),
    ("jwt", re.compile(rb"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("aws-access-key-id", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws-secret-key", re.compile(rb"(?i)aws_?secret_?access_?key['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}\b")),
    ("github-token", re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
]

# Senhas óbvias de exemplo numa URL não são segredo: o valor depois de `:` é um marcador, não uma credencial.
URL_PLACEHOLDER = re.compile(rb"://[^:/@]+:(?:password|senha|secret|changeme|change-me|example|xxxx*|\*+|\.\.\.|your[-_]?password|pass|user|nothing|nobody|x|\{\{.*\}\}|<.*>)@", re.I)

# (caminho, regra, sha256 do trecho casado) -> motivo. Só fixtures sanitizadas e valores públicos de teste.
R_PEM = "cabeçalho/corpo PEM sintético de teste de validação ou redação (corpo curto e inválido, nenhuma chave utilizável)"
R_KEY = "chave descartável gerada só para o teste (o comentário do arquivo declara: não protege nada)"
R_URL = "URL com credencial-marcador (placeholder/canário) em teste ou script de empacotamento; host de loopback ou .example"
R_AWS = "chave de exemplo da documentação pública da AWS (AKIAIOSFODNN7EXAMPLE)"
R_TSA = "token de fixture (0123456789abcdef repetido) do cliente de API; não existe no banco"
R_SLACK = "canário de teste de redação (xoxb-SEGREDO-DO-SLACK), não é token"
R_APP = "APP_KEY de fixture (alfabeto em base64) do teste do detector de vazamento do empacotamento"
R_SELF = "canário plantado pelo próprio autoteste do varredor (e o padrão da regra): não é segredo"
ALLOW: dict[tuple[str, str, str], str] = {
    ("tools/secret_scan.py", "pem-private-key", "28be152fbe344ae1"): R_SELF,
    ("tools/secret_scan.py", "url-with-password", "3ec0afa0d3b3a4b3"): R_SELF,
    ("tools/secret_scan.py", "jwt", "3202d96069c0d15a"): R_SELF,
    ("tools/secret_scan.py", "aws-access-key-id", "1a5d44a2dca19669"): R_SELF,
    ("tools/secret_scan.py", "aws-access-key-id", "457643f44d19aed8"): R_SELF,
    ("tools/secret_scan.py", "slack-token", "2926b5839453ba65"): R_SELF,
    ("Tarantula-AGENT/src/collector/ssh.rs", "pem-private-key", "3021d90eb9437b2d"): R_PEM,
    ("Tarantula-AGENT/src/config.rs", "url-with-password", "87deaf5b915321a2"): R_URL,
    ("Tarantula-AGENT/src/key_provider.rs", "pem-private-key", "cde1227c3ac7eb6f"): R_PEM,
    ("Tarantula-AGENT/src/runtime.rs", "pem-private-key", "4f38bdc03a2b0f77"): R_PEM,
    ("Tarantula-AGENT/tests/collector_ssh_lab.rs", "pem-private-key", "03d104c669e3c7b6"): R_PEM,
    ("Tarantula-AGENT/tests/identity.rs", "pem-private-key", "e0224ae6a5ea81b0"): R_PEM,
    ("Tarantula-AGENT/tests/ssh_support/mod.rs", "pem-private-key", "3f5ec5eafd3f1f0b"): R_KEY,
    ("Tarantula-AGENT/tests/terminal_support/mod.rs", "pem-private-key", "034995d4bfcb2e54"): R_KEY,
    ("Tarantula-AGENT/tests/terminal_support/mod.rs", "pem-private-key", "33ee60e17075b936"): R_KEY,
    ("Tarantula-SERVER/crates/api-client/tests/support/mod.rs", "tarantula-service-token", "fa51de1da5a4f82a"): R_TSA,
    ("Tarantula-SERVER/crates/cli/src/tui/tests.rs", "pem-private-key", "7da4170671b4009d"): R_PEM,
    ("Tarantula-SERVER/src/artifact_s3.rs", "aws-access-key-id", "1a5d44a2dca19669"): R_AWS,
    ("Tarantula-SERVER/src/artifact_s3.rs", "url-with-password", "238847451e170e1a"): R_URL,
    ("Tarantula-SERVER/src/backup.rs", "url-with-password", "be98ff95991a2ae5"): R_URL,
    ("Tarantula-SERVER/src/backup.rs", "url-with-password", "ea41b90b3b4642c8"): R_URL,
    ("Tarantula-SERVER/src/bus.rs", "url-with-password", "6181cd68a3911593"): R_URL,
    ("Tarantula-SERVER/src/credential_profiles.rs", "pem-private-key", "3021d90eb9437b2d"): R_PEM,
    ("Tarantula-SERVER/src/credential_profiles.rs", "pem-private-key", "4940ca53ee10e180"): R_PEM,
    ("Tarantula-SERVER/src/credential_profiles.rs", "pem-private-key", "ccae3496bda4c7e9"): R_PEM,
    ("Tarantula-SERVER/src/git_export.rs", "pem-private-key", "3ebefb44ac21d1de"): R_PEM,
    ("Tarantula-SERVER/src/git_export/remote.rs", "url-with-password", "cb5c0ea9e62a83f9"): R_URL,
    ("Tarantula-SERVER/src/git_export/scan.rs", "pem-private-key", "03d104c669e3c7b6"): R_PEM,
    ("Tarantula-SERVER/src/git_export/scan.rs", "pem-private-key", "8a1ddaa7dab83b9a"): R_PEM,
    ("Tarantula-SERVER/src/git_export/scan.rs", "pem-private-key", "8bcac7908eb95041"): R_PEM,
    ("Tarantula-SERVER/src/git_export/scan.rs", "url-with-password", "98a92dfc7da747cd"): R_URL,
    ("Tarantula-SERVER/src/policies.rs", "pem-private-key", "8bcac7908eb95041"): R_PEM,
    ("Tarantula-SERVER/src/problem_reports.rs", "pem-private-key", "8bcac7908eb95041"): R_PEM,
    ("Tarantula-SERVER/tests/credential_profiles.rs", "pem-private-key", "a1dd6487fdd1ae04"): R_PEM,
    ("Tarantula-SERVER/tests/doctor.rs", "url-with-password", "316b89067fb18e22"): R_URL,
    ("Tarantula-SERVER/tests/doctor.rs", "url-with-password", "cb2f965d958bfe01"): R_URL,
    ("Tarantula-SERVER/tests/doctor.rs", "url-with-password", "f2aec0281ff2a0fe"): R_URL,
    ("Tarantula-SERVER/tests/doctor.rs", "url-with-password", "ff9d8d61a19abfdc"): R_URL,
    ("Tarantula-SERVER/tests/git_export.rs", "url-with-password", "cb5c0ea9e62a83f9"): R_URL,
    ("Tarantula-SERVER/tests/git_export.rs", "url-with-password", "ec4ed53d345b1634"): R_URL,
    ("Tarantula-SERVER/tests/http_health.rs", "url-with-password", "1caad7adf22c23d7"): R_URL,
    ("Tarantula-SERVER/tests/maintenance_console.rs", "url-with-password", "f198726f209cec6d"): R_URL,
    ("Tarantula-SERVER/tests/maintenance_plan.rs", "url-with-password", "f198726f209cec6d"): R_URL,
    ("Tarantula-SERVER/tests/metrics.rs", "url-with-password", "1caad7adf22c23d7"): R_URL,
    ("Tarantula-SERVER/tests/problem_reports.rs", "pem-private-key", "8bcac7908eb95041"): R_PEM,
    ("Tarantula-SERVER/tests/terminal.rs", "pem-private-key", "3021d90eb9437b2d"): R_PEM,
    ("Tarantula-WEB/tests/Feature/ContentSecurityPolicyTest.php", "url-with-password", "ca5b5e450afce6da"): R_URL,
    ("Tarantula-WEB/tests/Feature/OpsScreensTest.php", "slack-token", "2926b5839453ba65"): R_SLACK,
    ("tools/package_deb.py", "url-with-password", "6971f8abcb2c3966"): R_URL,
    ("tools/package_deb.py", "url-with-password", "866e5d9ac4dfe4e6"): R_URL,
    ("tools/package_deb.py", "url-with-password", "cb2f965d958bfe01"): R_URL,
    ("tools/package_oci.py", "laravel-app-key", "8040da7186eb9d96"): R_APP,
    ("tools/package_oci.py", "pem-private-key", "12128683307c995d"): R_PEM,
    ("tools/package_oci.py", "url-with-password", "21c14ea6f04e6352"): R_URL,
    ("tools/package_oci.py", "url-with-password", "656b664b10bab488"): R_URL,
    ("tools/verificar.py", "url-with-password", "3f76fc8c1a8bf6a4"): R_URL,
}


def digest(match: bytes) -> str:
    return hashlib.sha256(match).hexdigest()[:16]


def tracked_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    return [ROOT / name.decode("utf-8", "surrogateescape") for name in out.split(b"\0") if name]


def members(path: Path, data: bytes):
    """(nome interno, bytes) de arquivo comprimido de um nível; vazio para o resto."""
    name = path.name.lower()
    try:
        if name.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if not info.is_dir() and info.file_size <= MAX_BYTES:
                        yield info.filename, z.read(info)
        elif name.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz")):
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                for info in t.getmembers():
                    if info.isfile() and info.size <= MAX_BYTES:
                        handle = t.extractfile(info)
                        if handle:
                            yield info.name, handle.read()
        elif name.endswith(".deb") and data[:8] == b"!<arch>\n":
            offset = 8
            while offset + 60 <= len(data):
                size = int(data[offset + 48 : offset + 58].strip() or b"0")
                body = data[offset + 60 : offset + 60 + size]
                yield data[offset : offset + 16].decode("ascii", "replace").strip(), body
                offset += 60 + size + (size & 1)
    except (zipfile.BadZipFile, tarfile.TarError, ValueError, EOFError):
        return


def scan_bytes(label: str, data: bytes) -> list[tuple[str, str, str, int]]:
    """(caminho, regra, sha256, linha) dos trechos suspeitos de um conteúdo."""
    found = []
    for rule, pattern in RULES:
        for hit in pattern.finditer(data):
            text = hit.group(0)
            if rule == "url-with-password" and URL_PLACEHOLDER.search(text):
                continue
            found.append((label, rule, digest(text), data.count(b"\n", 0, hit.start()) + 1))
    return found


def scan_file(path: Path, rel: str) -> list[tuple[str, str, str, int]]:
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size > MAX_BYTES:
        return [(rel, "too-large-to-scan", "-", 0)]
    data = path.read_bytes()
    found = scan_bytes(rel, data)
    for inner, body in members(path, data):
        found += scan_bytes(f"{rel}!{inner}", body)
    return found


def collect(extra: list[str]) -> list[tuple[str, str, str, int]]:
    findings = []
    for path in tracked_files():
        if path.is_file():
            findings += scan_file(path, path.relative_to(ROOT).as_posix())
    for name in extra:
        base = Path(name)
        for path in ([base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())):
            findings += scan_file(path, "extra:" + path.as_posix())
    return findings


def judge(findings, allow=None):
    allow = ALLOW if allow is None else allow
    bad, used = [], set()
    for rel, rule, sha, line in findings:
        key = (rel, rule, sha)
        if key in allow:
            used.add(key)
        else:
            bad.append((rel, rule, sha, line))
    stale = sorted(set(allow) - used)
    return bad, stale


def cmd_scan(extra: list[str]) -> int:
    findings = collect(extra)
    bad, stale = judge(findings)
    print(f"arquivos versionados lidos: {len(tracked_files())}; achados brutos: {len(findings)}; na allowlist: {len(findings) - len(bad)}")
    for rel, rule, sha, line in bad:
        print(f"ACHADO {rule}  {rel}:{line}  sha256={sha}")
    for rel, rule, sha in stale:
        print(f"OBSOLETA na allowlist: {rule}  {rel}  sha256={sha}")
    print("OK: nenhum achado fora da allowlist" if not bad and not stale else f"FALHA: {len(bad)} achado(s), {len(stale)} entrada(s) obsoleta(s)")
    return 1 if bad or stale else 0


def selftest() -> int:
    """Controle positivo: cada regra acusa o defeito plantado; o limpo passa; a allowlist é exata."""
    planted = {
        "pem-private-key": b"-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
        "laravel-app-key": b"APP_KEY=base64:" + b"A" * 44 + b"\n",
        "url-with-password": b"DATABASE_URL=postgres://tarantula:S3gr3d0Real@db.internal:5432/x\n",
        "tarantula-service-token": b"Authorization: Bearer tsa_" + b"ab" * 32 + b"\n",
        "jwt": b"token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk\n",
        "aws-access-key-id": b"key=AKIAABCDEFGHIJKLMNOP\n",
        "aws-secret-key": b"aws_secret_access_key = " + b"A" * 40 + b"\n",
        "github-token": b"gh" + b"p_" + b"a" * 36 + b"\n",
        "slack-token": b"xox" + b"b-1234567890-abcdefghij\n",
    }
    clean = [b"APP_KEY=\n", b"postgres://user:password@localhost/db\n", b"tsa_ is the prefix\n", b"-----BEGIN CERTIFICATE-----\n", b"https://example.com/path\n"]
    ok = True
    for rule, text in planted.items():
        hits = {r for _, r, _, _ in scan_bytes("x", text)}
        if rule not in hits:
            print(f"FALHOU: regra {rule} não acusou o defeito plantado"); ok = False
    for text in clean:
        if scan_bytes("x", text):
            print(f"FALHOU: falso positivo em {text!r}"); ok = False
    # allowlist exata: o mesmo trecho em outro arquivo, ou outro trecho no mesmo arquivo, continua achado.
    one = scan_bytes("a.txt", planted["jwt"])
    key = (one[0][0], one[0][1], one[0][2])
    bad, stale = judge(one, {key: "fixture"})
    if bad or stale: print("FALHOU: allowlist exata não absorveu o trecho"); ok = False
    bad, _ = judge(scan_bytes("b.txt", planted["jwt"]), {key: "fixture"})
    if not bad: print("FALHOU: allowlist vazou para outro arquivo"); ok = False
    bad, _ = judge(scan_bytes("a.txt", planted["jwt"].replace(b"dBjf", b"zzzz")), {key: "fixture"})
    if not bad: print("FALHOU: allowlist vazou para outro trecho"); ok = False
    _, stale = judge([], {key: "fixture"})
    if not stale: print("FALHOU: entrada obsoleta não foi acusada"); ok = False
    # varredura de arquivo comprimido (um nível) e de binário.
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "pacote.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("conf/server.env", planted["laravel-app-key"])
        binary = Path(tmp) / "imagem.bin"
        binary.write_bytes(b"\x89PNG\r\n\x00\x00" + planted["pem-private-key"] + b"\xff\xfe")
        if "laravel-app-key" not in {r for _, r, _, _ in scan_file(archive, "pacote.zip")}:
            print("FALHOU: segredo dentro de .zip não acusado"); ok = False
        if "pem-private-key" not in {r for _, r, _, _ in scan_file(binary, "imagem.bin")}:
            print("FALHOU: PEM dentro de binário não acusado"); ok = False
    print("selftest: OK (%d regras, controle positivo e negativo)" % len(planted) if ok else "selftest: FALHA")
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("--extra", nargs="*", default=[], help="pastas/arquivos fora do Git (por exemplo, um pacote construído)")
    sub.add_parser("selftest")
    args = parser.parse_args()
    return selftest() if args.cmd == "selftest" else cmd_scan(args.extra)


if __name__ == "__main__":
    sys.exit(main())
