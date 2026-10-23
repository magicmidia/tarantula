"""Laboratório de simuladores do Tarântula (roadmap §4.2 L1/L2; DEC-099/113). Somente biblioteca padrão.

Uso (raiz do repositório, Windows):
  python -X utf8 docs\\desenvolvimento\\lab-sim\\lab_sim.py up | down [--purge] | status | pki [--regenerate|--verify] | smoke

- Recursos com prefixo `tarantula-sim-` e rótulo `tarantula.lab=sim`; rede interna (`--internal`).
- Portas somente em 127.0.0.1, faixa 16000-16999. Nunca toca em `tarantula-ond01-visual-*`,
  `tarantula-ond00-*` nem em outros contêineres, volumes ou redes.
- `down` remove só o que tem o prefixo e o rótulo; `--purge` remove também .local/lab-sim (PKI de teste).
- Imagens fixadas por tag exata e já presentes localmente; se faltarem, `up` tenta `podman pull`.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path(__file__).resolve().parents[3]
RUNTIME = REPO / ".local" / "lab-sim"
PKI = RUNTIME / "pki"

PREFIX = "tarantula-sim-"
LABEL_KEY, LABEL_VALUE = "tarantula.lab", "sim"
LABEL = f"{LABEL_KEY}={LABEL_VALUE}"
NET = PREFIX + "net"
VOLUME = PREFIX + "nats-data"
NATS = PREFIX + "nats"
TOXI = PREFIX + "toxiproxy"

IMAGES = {
    "nats": "docker.io/library/nats:2.15.1",
    "toxiproxy": "ghcr.io/shopify/toxiproxy:2.12.0",
    "openssl": "docker.io/library/rust:1.97.1-bookworm",  # imagem oficial com openssl 3.0.x (PKI)
}
# Portas de host (127.0.0.1) e internas dos contêineres.
PORTS = {"nats_client": 16422, "nats_monitor": 16822, "toxi_api": 16474, "toxi_nats": 16520}
# Portas de outros laboratórios/serviços conhecidos: nunca reutilizar.
RESERVED = {15432, 15433, 18080, 18100, 8989, 14222, 14460, 12123}

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def die(message: str):
    sys.exit(f"ERRO: {message}")


def podman(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(["podman", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and result.returncode != 0:
        die(f"podman {' '.join(args[:2])} falhou: {result.stderr.strip() or result.stdout.strip()}")
    return result


def require_podman() -> None:
    if podman("info", check=False).returncode != 0:
        die("Podman indisponível. Inicie a máquina Podman (`podman machine start`) e repita; este script não a inicia.")


def ensure_image(key: str) -> None:
    ref = IMAGES[key]
    if podman("image", "exists", ref, check=False).returncode != 0:
        print(f"Imagem {ref} ausente localmente; puxando com podman pull ...")
        podman("pull", ref)


def port_free(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False


def check_ports(names: list[str]) -> None:
    for name in names:
        port = PORTS[name]
        if not 16000 <= port <= 16999 or port in RESERVED:
            die(f"porta {port} ({name}) fora da faixa 16000-16999 ou reservada.")


def container_exists(name: str) -> bool:
    return podman("container", "exists", name, check=False).returncode == 0


def container_running(name: str) -> bool:
    if not container_exists(name):
        return False
    return podman("inspect", "--format", "{{.State.Running}}", name).stdout.strip() == "true"


def owned(name: str) -> bool:
    """Só mexe em recursos com o prefixo E o rótulo do laboratório de simuladores."""
    if not name.startswith(PREFIX):
        return False
    label = podman("inspect", "--format", f'{{{{index .Config.Labels "{LABEL_KEY}"}}}}', name, check=False).stdout.strip()
    return label == LABEL_VALUE


def wait_http(url: str, seconds: int) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with _opener.open(url, timeout=3) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(1)
    die(f"tempo esgotado aguardando {url}")


def up() -> None:
    require_podman()
    check_ports(["nats_client", "nats_monitor", "toxi_api", "toxi_nats"])
    ensure_image("nats")
    ensure_image("toxiproxy")

    if podman("network", "exists", NET, check=False).returncode != 0:
        podman("network", "create", "--internal", "--label", LABEL, NET)
        print(f"Rede interna {NET} criada (sem saída).")

    if container_exists(NATS):
        if not owned(NATS):
            die(f"o contêiner {NATS} existe mas não é do laboratório de simuladores; abortando.")
        if not container_running(NATS):
            podman("start", NATS)
            print(f"{NATS} iniciado.")
    else:
        for name in ("nats_client", "nats_monitor"):
            if not port_free(PORTS[name]):
                die(f"porta {PORTS[name]} ({name}) ocupada em 127.0.0.1.")
        print(f"Criando {NATS} (NATS 2.15.1, JetStream em arquivo) ...")
        podman("run", "-d", "--pull=never", "--name", NATS, "--label", LABEL, "--network", NET,
               "-p", f"127.0.0.1:{PORTS['nats_client']}:4222",
               "-p", f"127.0.0.1:{PORTS['nats_monitor']}:8222",
               "-v", f"{VOLUME}:/data", IMAGES["nats"], "-js", "-sd", "/data", "-m", "8222")

    if container_exists(TOXI):
        if not owned(TOXI):
            die(f"o contêiner {TOXI} existe mas não é do laboratório de simuladores; abortando.")
        if not container_running(TOXI):
            podman("start", TOXI)
            print(f"{TOXI} iniciado.")
    else:
        for name in ("toxi_api", "toxi_nats"):
            if not port_free(PORTS[name]):
                die(f"porta {PORTS[name]} ({name}) ocupada em 127.0.0.1.")
        print(f"Criando {TOXI} (toxiproxy 2.12.0) ...")
        podman("run", "-d", "--pull=never", "--name", TOXI, "--label", LABEL, "--network", NET,
               "-p", f"127.0.0.1:{PORTS['toxi_api']}:8474",
               "-p", f"127.0.0.1:{PORTS['toxi_nats']}:{PORTS['toxi_nats']}",
               IMAGES["toxiproxy"], "-host", "0.0.0.0")

    wait_http(f"http://127.0.0.1:{PORTS['nats_monitor']}/healthz", 60)
    wait_http(f"http://127.0.0.1:{PORTS['toxi_api']}/version", 60)
    status()


def down(purge: bool) -> None:
    require_podman()
    removed = []
    for name in (TOXI, NATS):
        if container_exists(name) and owned(name):
            podman("rm", "-f", name)
            removed.append(f"contêiner {name}")
    listed = podman("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}").stdout.split()
    for name in listed:  # ex.: sobras de PKI; só com prefixo e rótulo
        if name.startswith(PREFIX) and owned(name):
            podman("rm", "-f", name)
            removed.append(f"contêiner {name}")
    if podman("network", "exists", NET, check=False).returncode == 0:
        podman("network", "rm", "-f", NET)
        removed.append(f"rede {NET}")
    if podman("volume", "exists", VOLUME, check=False).returncode == 0:
        podman("volume", "rm", "-f", VOLUME)
        removed.append(f"volume {VOLUME}")
    for item in removed:
        print(f"removido: {item}")
    if not removed:
        print("nada a remover (laboratório de simuladores já estava desligado).")
    if purge and RUNTIME.exists():
        if RUNTIME.resolve().parent != (REPO / ".local").resolve():
            die("caminho de purga inesperado; abortando.")
        shutil.rmtree(RUNTIME)
        print(f"removido: {RUNTIME} (PKI de teste e saídas locais)")


def status() -> None:
    if podman("info", check=False).returncode != 0:
        print("Podman indisponível: estado dos contêineres desconhecido.")
        return
    for name, key in ((NATS, "nats_monitor"), (TOXI, "toxi_api")):
        if container_exists(name):
            state = podman("inspect", "--format", "{{.State.Status}}", name).stdout.strip()
        else:
            state = "ausente"
        print(f"{name}: {state} (127.0.0.1:{PORTS[key]})")
    net = "presente" if podman("network", "exists", NET, check=False).returncode == 0 else "ausente"
    print(f"rede {NET}: {net}")
    pki_state = "gerada" if (PKI / ".gerado").exists() else "não gerada"
    print(f"PKI de teste em {PKI}: {pki_state}")


def pki(regenerate: bool, verify_only: bool) -> None:
    require_podman()
    ensure_image("openssl")
    if regenerate and PKI.exists():
        shutil.rmtree(PKI)
    PKI.mkdir(parents=True, exist_ok=True)
    mode = "verify" if verify_only else "gen"
    name = f"{PREFIX}pki-{os.getpid()}"
    command = [
        "run", "--rm", "--pull=never", "--network", "none", "--name", name, "--label", LABEL,
        "-e", "TSIM_WORK=/work",
        "-v", f"{PKI.as_posix()}:/out",
        "-v", f"{HERE.as_posix()}:/in:ro",
        IMAGES["openssl"], "sh", "/in/pki-gen.sh", mode,
    ]
    result = subprocess.run(["podman", *command])
    if result.returncode != 0:
        die(f"PKI de teste falhou (código {result.returncode}).")


def smoke() -> None:
    require_podman()
    for name in (NATS, TOXI):
        if not container_running(name):
            die(f"{name} não está em execução; rode `lab_sim.py up` antes do teste de fumaça.")
    result = subprocess.run([sys.executable, "-X", "utf8", str(HERE / "smoke_test.py")])
    if result.returncode != 0:
        die(f"teste de fumaça reprovado (código {result.returncode}).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Laboratório de simuladores do Tarântula (stdlib).")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("up")
    p_down = sub.add_parser("down")
    p_down.add_argument("--purge", action="store_true", help="remove também .local/lab-sim (PKI de teste)")
    sub.add_parser("status")
    p_pki = sub.add_parser("pki")
    group = p_pki.add_mutually_exclusive_group()
    group.add_argument("--regenerate", action="store_true", help="apaga e gera a PKI de novo")
    group.add_argument("--verify", action="store_true", help="só verifica a PKI existente")
    sub.add_parser("smoke")
    args = parser.parse_args()

    if args.command == "up":
        up()
    elif args.command == "down":
        down(args.purge)
    elif args.command == "status":
        status()
    elif args.command == "pki":
        pki(args.regenerate, args.verify)
    elif args.command == "smoke":
        smoke()


if __name__ == "__main__":
    main()
