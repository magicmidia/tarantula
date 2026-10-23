"""Generate disposable mTLS certificates only in an ignored laboratory runtime.

Usage: python -X utf8 tools/generate_test_certs.py --openssl PATH --output PATH
The output must be below this repository's ignored Windows runtime or the
current Linux user's private WSL runtime. This script never installs a CA.
"""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path
from typing import Iterable


def default_runtime_roots() -> tuple[Path, ...]:
    repository = Path(__file__).resolve().parents[4]
    windows_runtime = repository / ".local" / "homologacao" / "windows"
    if os.name == "posix":
        linux_runtime = Path.home() / ".local" / "share" / "tarantula-homologacao"
        return (windows_runtime, linux_runtime)
    return (windows_runtime,)


def validate_output_path(output: Path, roots: Iterable[Path] | None = None) -> Path:
    """Return a resolved child of an approved runtime, rejecting sibling prefixes/symlinks."""
    resolved = output.expanduser().resolve()
    for root in default_runtime_roots() if roots is None else roots:
        approved = Path(root).expanduser().resolve()
        if approved in resolved.parents:
            return resolved
    raise ValueError("output must be inside an approved private laboratory runtime")


def run(openssl: Path, output: Path, *args: str) -> None:
    subprocess.run([str(openssl), *args], cwd=output, check=True, capture_output=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        output = validate_output_path(args.output)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    output.mkdir(parents=True, exist_ok=True)

    def pair(name: str) -> None:
        run(args.openssl, output, "req", "-new", "-newkey", "rsa:2048", "-noenc",
            "-keyout", f"{name}-key.pem", "-out", f"{name}.csr",
            "-subj", f"/CN={name}")

    for ca in ("ca", "untrusted-ca"):
        run(args.openssl, output, "req", "-x509", "-newkey", "rsa:2048", "-noenc",
            "-keyout", f"{ca}-key.pem", "-out", f"{ca}.pem", "-days", "2",
            "-subj", f"/CN=Tarântula T4 {ca} lab")

    extensions = {
        "server": "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
        "client": "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    }
    for kind, source_ca, serial in (("server", "ca", "0x1001"),
                                    ("client", "ca", "0x1002"),
                                    ("untrusted-client", "untrusted-ca", "0x1003")):
        pair(kind)
        extension_file = output / f"{kind}.ext"
        extension_file.write_text(extensions["server" if kind == "server" else "client"], encoding="utf-8")
        run(args.openssl, output, "x509", "-req", "-in", f"{kind}.csr",
            "-CA", f"{source_ca}.pem", "-CAkey", f"{source_ca}-key.pem",
            "-set_serial", serial, "-days", "2", "-out", f"{kind}.pem",
            "-extfile", extension_file.name)

    pair("expired-client")
    ca_config = output / "expired-ca.cnf"
    ca_config.write_text(
        "[ca]\ndefault_ca = lab_ca\n[lab_ca]\n"
        "database = index.txt\nnew_certs_dir = .\nserial = serial.txt\n"
        "certificate = ca.pem\nprivate_key = ca-key.pem\n"
        "default_md = sha256\npolicy = lab_policy\nx509_extensions = client_ext\n"
        "[lab_policy]\ncommonName = supplied\n"
        "[client_ext]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature\n"
        "extendedKeyUsage = clientAuth\n", encoding="utf-8")
    (output / "index.txt").write_text("", encoding="ascii")
    (output / "serial.txt").write_text("1004\n", encoding="ascii")
    run(args.openssl, output, "ca", "-batch", "-config", ca_config.name,
        "-startdate", "200101000000Z", "-enddate", "200201000000Z",
        "-in", "expired-client.csr", "-out", "expired-client.pem")
    print(f"Generated disposable certificates in {output}")


if __name__ == "__main__":
    main()
