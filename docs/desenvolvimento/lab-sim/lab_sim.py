"""Laboratório de simuladores do Tarântula (roadmap §4.2 L1/L2/L3; DEC-099/113/126). Somente biblioteca padrão.

Uso (raiz do repositório, Windows):
  python -X utf8 docs\\desenvolvimento\\lab-sim\\lab_sim.py up [--telnet]
  python -X utf8 docs\\desenvolvimento\\lab-sim\\lab_sim.py down [--purge] [--images]
  python -X utf8 docs\\desenvolvimento\\lab-sim\\lab_sim.py status | pki [--regenerate|--verify] | smoke
  python -X utf8 docs\\desenvolvimento\\lab-sim\\lab_sim.py smoke-sim [--telnet]
  python -X utf8 docs\\desenvolvimento\\lab-sim\\lab_sim.py fault latency|cut|restore|status --proxy NOME [--ms N]
  python -X utf8 docs\\desenvolvimento\\lab-sim\\lab_sim.py evidence [--telnet]

- Recursos com prefixo `tarantula-sim-` e rótulo `tarantula.lab=sim`; portas somente em 127.0.0.1, faixa 16000-16999.
- Nunca toca em `tarantula-ond01-visual-*`, `tarantula-ond00-*` nem em outros contêineres, volumes ou redes.
- `down` remove só o que tem o prefixo e o rótulo; `--purge` remove também .local/lab-sim (PKI e segredos de teste).
- Imagens fixadas por tag e digest da base; a imagem das personas é construída localmente (images/debian/Containerfile)
  e reconstruída quando personas/ ou images/debian/ mudam (rótulo tarantula.sim.src).
- Segredos de teste são gerados aqui (secrets.token_urlsafe) em .local/lab-sim/sim/; nunca são versionados.
"""
import argparse
import hashlib
import json
import os
import secrets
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
SIM_SECRETS = RUNTIME / "sim"
FIXTURES = HERE / "fixtures"

PREFIX = "tarantula-sim-"
LABEL_KEY, LABEL_VALUE = "tarantula.lab", "sim"
LABEL = f"{LABEL_KEY}={LABEL_VALUE}"
SPEC_KEY = "tarantula.sim.spec"
SRC_KEY = "tarantula.sim.src"
NET = PREFIX + "net"
VOLUME = PREFIX + "nats-data"
NATS = PREFIX + "nats"
TOXI = PREFIX + "toxiproxy"
SIM_IMAGE = "localhost/tarantula-sim-debian:1"
SIM_SRC_DIRS = ["personas", "images/debian"]
# Base e pacotes fixados (espelham images/debian/Containerfile; conferidos em 23/10/2026).
SIM_BASE_DIGEST = "docker.io/library/debian@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587"
SIM_PACKAGES = {
    "openssh-server": "1:9.2p1-2+deb12u10", "openssh-client": "1:9.2p1-2+deb12u10",
    "snmpd": "5.9.3+dfsg-2+deb12u1", "snmp": "5.9.3+dfsg-2+deb12u1",
    "python3-minimal": "3.11.2-1+b1", "python3.11-minimal": "3.11.2-6+deb12u9",
    "libpython3.11-stdlib": "3.11.2-6+deb12u9",
}

IMAGES = {
    "nats": "docker.io/library/nats:2.15.1",
    "toxiproxy": "ghcr.io/shopify/toxiproxy:2.12.0",
    "openssl": "docker.io/library/rust:1.97.1-bookworm",  # imagem oficial com openssl 3.0.x (PKI)
}
# Portas de host (127.0.0.1) dos serviços base.
PORTS = {"nats_client": 16422, "nats_monitor": 16822, "toxi_api": 16474, "toxi_nats": 16520}
# Proxies toxiproxy para as personas (falhas: latência, corte). Porta de escuta = porta publicada.
PROXIES = {
    "tsim-ssh-cisco-ios": (16530, "tarantula-sim-ssh-cisco-ios:22"),
    "tsim-telnet-cisco-ios": (16531, "tarantula-sim-telnet-cisco-ios:23"),
    "tsim-rest-fortios": (16532, "tarantula-sim-rest-fortios:443"),
}
# Personas (DEC-113/DEC-126). Portas do host em 127.0.0.1 e portas internas do contêiner.
PERSONAS = [
    {"name": "tarantula-sim-ssh-cisco-ios", "short": "ssh-cisco-ios", "role": "ssh", "fixture": "cisco-ios",
     "proto": "tcp", "host_port": 16230, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern"},
     "secrets": ["password", "enable"], "optional": None},
    {"name": "tarantula-sim-ssh-cisco-legacy", "short": "ssh-cisco-legacy", "role": "ssh", "fixture": "cisco-ios",
     "proto": "tcp", "host_port": 16231, "port": 22, "env": {"TSIM_SSH_PROFILE": "legacy"},
     "secrets": ["password", "enable"], "optional": None},
    {"name": "tarantula-sim-ssh-fortios", "short": "ssh-fortios", "role": "ssh", "fixture": "fortios",
     "proto": "tcp", "host_port": 16232, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern"},
     "secrets": ["password"], "optional": None},
    {"name": "tarantula-sim-ssh-junos", "short": "ssh-junos", "role": "ssh", "fixture": "junos",
     "proto": "tcp", "host_port": 16233, "port": 22, "env": {"TSIM_SSH_PROFILE": "pubkey"},
     "secrets": ["password", "authorized_keys"], "optional": None},
    {"name": "tarantula-sim-ssh-mikrotik", "short": "ssh-mikrotik", "role": "ssh", "fixture": "mikrotik",
     "proto": "tcp", "host_port": 16234, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern"},
     "secrets": ["password"], "optional": None},
    {"name": "tarantula-sim-ssh-aruba-aoscx", "short": "ssh-aruba-aoscx", "role": "ssh", "fixture": "aruba-aoscx",
     "proto": "tcp", "host_port": 16235, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern"},
     "secrets": ["password"], "optional": None},
    {"name": "tarantula-sim-ssh-aruba-os-switch", "short": "ssh-aruba-os-switch", "role": "ssh",
     "fixture": "aruba-os-switch", "proto": "tcp", "host_port": 16236, "port": 22,
     "env": {"TSIM_SSH_PROFILE": "legacy"}, "secrets": ["password", "enable"], "optional": None},
    {"name": "tarantula-sim-ssh-huawei-vrp", "short": "ssh-huawei-vrp", "role": "ssh", "fixture": "huawei-vrp",
     "proto": "tcp", "host_port": 16237, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern"},
     "secrets": ["password"], "optional": None},
    # LAB2 (13/11/2026): PTY real para o terminal remoto (as demais personas SSH são `PermitTTY no`).
    {"name": "tarantula-sim-ssh-lab-pty", "short": "ssh-lab-pty", "role": "ssh", "fixture": "cisco-ios",
     "proto": "tcp", "host_port": 16238, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern", "TSIM_SSH_PTY": "1"},
     "secrets": ["password", "enable"], "optional": None},
    # LAB2: persona de ESCRITA de laboratório (rótulo lab; muta VLANs em memória; não é equipamento de fabricante).
    {"name": "tarantula-sim-ssh-lab-write", "short": "ssh-lab-write", "role": "ssh", "fixture": "lab-write-ios",
     "proto": "tcp", "host_port": 16240, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern"},
     "secrets": ["password"], "optional": None},
    # Persona de ESCRITA no estilo IOS (rótulo lab): prova a ação `set_vlan` declarada nos modelos `cisco.ios*` do catálogo.
    {"name": "tarantula-sim-ssh-cisco-write", "short": "ssh-cisco-write", "role": "ssh", "fixture": "cisco-ios-write",
     "proto": "tcp", "host_port": 16241, "port": 22, "env": {"TSIM_SSH_PROFILE": "modern"},
     "secrets": ["password", "enable"], "optional": None},
    {"name": "tarantula-sim-telnet-cisco-write", "short": "telnet-cisco-write", "role": "telnet",
     "fixture": "cisco-ios-write", "proto": "tcp", "host_port": 16327, "port": 23, "env": {},
     "secrets": ["password", "enable"], "optional": "telnet"},
    {"name": "tarantula-sim-telnet-cisco-ios", "short": "telnet-cisco-ios", "role": "telnet", "fixture": "cisco-ios",
     "proto": "tcp", "host_port": 16323, "port": 23, "env": {},
     "secrets": ["password", "enable"], "optional": "telnet"},
    {"name": "tarantula-sim-telnet-aruba-os-switch", "short": "telnet-aruba-os-switch", "role": "telnet",
     "fixture": "aruba-os-switch", "proto": "tcp", "host_port": 16324, "port": 23, "env": {},
     "secrets": ["password", "enable"], "optional": "telnet"},
    {"name": "tarantula-sim-telnet-huawei-vrp", "short": "telnet-huawei-vrp", "role": "telnet", "fixture": "huawei-vrp",
     "proto": "tcp", "host_port": 16325, "port": 23, "env": {}, "secrets": ["password"], "optional": "telnet"},
    {"name": "tarantula-sim-telnet-lab-write", "short": "telnet-lab-write", "role": "telnet",
     "fixture": "lab-write-ios", "proto": "tcp", "host_port": 16326, "port": 23, "env": {},
     "secrets": ["password"], "optional": "telnet"},
    {"name": "tarantula-sim-rest-fortios", "short": "rest-fortios", "role": "rest", "fixture": "fortios",
     "proto": "tcp", "host_port": 16443, "port": 443, "env": {}, "secrets": ["token"], "optional": None, "pki": True},
    {"name": "tarantula-sim-rest-aoscx", "short": "rest-aoscx", "role": "rest", "fixture": "aruba-aoscx",
     "proto": "tcp", "host_port": 16444, "port": 443, "env": {"TSIM_REST_API": "aoscx"},
     "secrets": ["password"], "optional": None, "pki": True},
    {"name": "tarantula-sim-snmp-v2c", "short": "snmp-v2c", "role": "snmp", "fixture": "snmp",
     "proto": "udp", "host_port": 16161, "port": 161, "env": {"TSIM_SNMP_MODE": "v2c"},
     "secrets": ["community"], "optional": None},
    {"name": "tarantula-sim-snmp-v3", "short": "snmp-v3", "role": "snmp", "fixture": "snmp",
     "proto": "udp", "host_port": 16162, "port": 161, "env": {"TSIM_SNMP_MODE": "v3"},
     "secrets": ["snmpv3"], "optional": None},
    {"name": "tarantula-sim-snmp-aruba-v2c", "short": "snmp-aruba-v2c", "role": "snmp", "fixture": "snmp-aruba",
     "proto": "udp", "host_port": 16163, "port": 161, "env": {"TSIM_SNMP_MODE": "v2c"},
     "secrets": ["community"], "optional": None},
    {"name": "tarantula-sim-snmp-aruba-v3", "short": "snmp-aruba-v3", "role": "snmp", "fixture": "snmp-aruba",
     "proto": "udp", "host_port": 16164, "port": 161, "env": {"TSIM_SNMP_MODE": "v3"},
     "secrets": ["snmpv3"], "optional": None},
    {"name": "tarantula-sim-snmp-huawei-v2c", "short": "snmp-huawei-v2c", "role": "snmp", "fixture": "snmp-huawei",
     "proto": "udp", "host_port": 16165, "port": 161, "env": {"TSIM_SNMP_MODE": "v2c"},
     "secrets": ["community"], "optional": None},
    # LAB2: par LLDP bilateral (A enxerga B e B enxerga A), com os subtipos 4 e 6 publicados.
    {"name": "tarantula-sim-snmp-lldp-a-v2c", "short": "snmp-lldp-a-v2c", "role": "snmp", "fixture": "snmp-lldp-a",
     "proto": "udp", "host_port": 16167, "port": 161, "env": {"TSIM_SNMP_MODE": "v2c"},
     "secrets": ["community"], "optional": None},
    {"name": "tarantula-sim-snmp-lldp-b-v2c", "short": "snmp-lldp-b-v2c", "role": "snmp", "fixture": "snmp-lldp-b",
     "proto": "udp", "host_port": 16168, "port": 161, "env": {"TSIM_SNMP_MODE": "v2c"},
     "secrets": ["community"], "optional": None},
    {"name": "tarantula-sim-snmp-huawei-v3", "short": "snmp-huawei-v3", "role": "snmp", "fixture": "snmp-huawei",
     "proto": "udp", "host_port": 16166, "port": 161, "env": {"TSIM_SNMP_MODE": "v3"},
     "secrets": ["snmpv3"], "optional": None},
]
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


def port_free(port: int, proto: str = "tcp") -> bool:
    kind = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    try:
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False


def check_ports(ports: list[tuple[str, int]]) -> None:
    for name, port in ports:
        if not 16000 <= port <= 16999 or port in RESERVED:
            die(f"porta {port} ({name}) fora da faixa 16000-16999 ou reservada.")


def wait_ports_released(ports: list[tuple[str, int, str]], seconds: int = 20) -> None:
    deadline = time.monotonic() + seconds
    pending = list(ports)
    while pending and time.monotonic() < deadline:
        pending = [(n, p, proto) for n, p, proto in pending if not port_free(p, proto)]
        if pending:
            time.sleep(1)


def container_exists(name: str) -> bool:
    return podman("container", "exists", name, check=False).returncode == 0


def container_running(name: str) -> bool:
    if not container_exists(name):
        return False
    return podman("inspect", "--format", "{{.State.Running}}", name).stdout.strip() == "true"


def label_of(name: str, key: str) -> str:
    return podman("inspect", "--format", f'{{{{index .Config.Labels "{key}"}}}}', name, check=False).stdout.strip()


def owned(name: str) -> bool:
    """Só mexe em recursos com o prefixo E o rótulo do laboratório de simuladores."""
    if not name.startswith(PREFIX):
        return False
    return label_of(name, LABEL_KEY) == LABEL_VALUE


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


def digest(*parts: str) -> str:
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:16]


def src_hash() -> str:
    """Hash do código das personas e do Containerfile: muda => imagem reconstruída e contêineres recriados."""
    files = []
    for rel in SIM_SRC_DIRS:
        files += sorted(p for p in (HERE / rel).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    parts = []
    for path in files:
        parts.append(path.relative_to(HERE).as_posix())
        parts.append(hashlib.sha256(path.read_bytes()).hexdigest())
    return digest(*parts)


def ensure_sim_image() -> None:
    want = src_hash()
    if podman("image", "exists", SIM_IMAGE, check=False).returncode == 0:
        if podman("image", "inspect", "--format", f'{{{{index .Config.Labels "{SRC_KEY}"}}}}', SIM_IMAGE,
                  check=False).stdout.strip() == want:
            return
        print("Código das personas mudou; reconstruindo a imagem tarantula-sim-debian.")
    else:
        print("Construindo a imagem tarantula-sim-debian (primeira vez; baixa pacotes Debian fixados).")
    result = subprocess.run(
        ["podman", "build", "--pull=never", "--label", LABEL, "--label", f"{SRC_KEY}={want}",
         "-t", SIM_IMAGE, "-f", "images/debian/Containerfile", "."], cwd=HERE)
    if result.returncode != 0:
        die(f"construção da imagem das personas falhou (código {result.returncode}).")
    # Remove só imagens penduradas do próprio laboratório (versões anteriores desta tag).
    podman("image", "prune", "-f", "--filter", f"label={LABEL}", check=False)


def ensure_container(name: str, tail: list[str], spec_check: bool, ports: list[tuple[str, int, str]],
                     extra: str = "") -> None:
    """Cria, inicia ou recria (se a especificação mudou) um contêiner do laboratório. Idempotente."""
    spec = digest(*tail, src_hash(), extra) if spec_check else ""
    if container_exists(name):
        if not owned(name):
            die(f"o contêiner {name} existe mas não é do laboratório de simuladores; abortando.")
        if spec_check and label_of(name, SPEC_KEY) != spec:
            print(f"{name}: especificação mudou; recriando.")
            podman("rm", "-f", name)
            wait_ports_released(ports)  # o encaminhamento de porta do Podman pode demorar a soltar
        else:
            if not container_running(name):
                podman("start", name)
                print(f"{name} iniciado.")
            return
    for pname, port, proto in ports:
        if not port_free(port, proto):
            die(f"porta {port}/{proto} ({pname}) ocupada em 127.0.0.1.")
    print(f"Criando {name} ...")
    args = ["run", "-d", "--pull=never", "--name", name, "--label", LABEL, "--network", NET]
    if spec_check:
        args += ["--label", f"{SPEC_KEY}={spec}"]
    podman(*args, *tail)


def toxi_api(method: str, path: str, body=None, ok_codes=(200, 201)):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{PORTS['toxi_api']}{path}", data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with _opener.open(request, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        if error.code in ok_codes:
            return error.code, error.read()
        raise


def ensure_secret_file(short: str, kinds: list[str]) -> Path:
    directory = SIM_SECRETS / short
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "secret.env"
    values = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                values[key] = value
    needed = {
        "password": {"TSIM_USER": "tsim", "TSIM_PASSWORD": None},
        "enable": {"TSIM_ENABLE_PASSWORD": None},
        "token": {"TSIM_API_TOKEN": None},
        "community": {"TSIM_SNMP_COMMUNITY": None},
        "snmpv3": {"TSIM_SNMPV3_USER": "tsimv3", "TSIM_SNMPV3_AUTH": None, "TSIM_SNMPV3_PRIV": None},
    }
    changed = False
    for kind in kinds:
        for key, fixed in needed.get(kind, {}).items():
            if key not in values:
                values[key] = fixed if fixed is not None else _secret_value(key)
                changed = True
    text = "".join(f"{k}={v}\n" for k, v in values.items())
    # LF explícito: no Windows o modo texto gravaria CRLF e o \r iria para a senha dentro do contêiner.
    if changed or not path.exists() or path.read_bytes() != text.encode("utf-8"):
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return directory


def secret_digest(short: str) -> str:
    """Impressão digital (não o segredo) do secret.env: muda a especificação e recria o contêiner."""
    path = SIM_SECRETS / short / "secret.env"
    key_file = SIM_SECRETS / short / "authorized_keys"
    data = path.read_bytes() + (key_file.read_bytes() if key_file.exists() else b"")
    return hashlib.sha256(data).hexdigest()[:16]


def _secret_value(key: str) -> str:
    return secrets.token_urlsafe(18)  # valor de teste gerado localmente; nunca versionado


def ensure_client_key() -> Path:
    clients = SIM_SECRETS / "clients"
    clients.mkdir(parents=True, exist_ok=True)
    if not (clients / "id_ed25519").exists():
        ensure_sim_image()
        podman("run", "--rm", "--pull=never", "--network", "none", "--label", LABEL,
               "-v", f"{clients.as_posix()}:/out", "--entrypoint", "/usr/bin/ssh-keygen", SIM_IMAGE,
               "-q", "-t", "ed25519", "-N", "", "-C", "tarantula-sim-cliente-teste", "-f", "/out/id_ed25519")
        print("Chave de cliente de teste criada em .local/lab-sim/sim/clients (ignorada pelo Git).")
    return clients


def ensure_secrets(personas: list[dict]) -> None:
    clients = ensure_client_key()
    for persona in personas:
        directory = ensure_secret_file(persona["short"], persona["secrets"])
        if "authorized_keys" in persona["secrets"]:
            shutil.copyfile(clients / "id_ed25519.pub", directory / "authorized_keys")


def selected_personas(telnet: bool) -> list[dict]:
    return [p for p in PERSONAS if p["optional"] is None or (p["optional"] == "telnet" and telnet)]


def persona_tail(persona: dict) -> list[str]:
    """Argumentos de `podman run` (sem nome/rótulo): portas, ambiente, montagens e imagem."""
    publish = f"127.0.0.1:{persona['host_port']}:{persona['port']}"
    if persona["proto"] == "udp":
        publish += "/udp"
    args = ["-p", publish, "-e", f"TSIM_ROLE={persona['role']}", "-e", f"TSIM_FIXTURE={persona['fixture']}",
            "-v", f"{(SIM_SECRETS / persona['short']).as_posix()}:/run/tsim:ro",
            "-v", f"{FIXTURES.as_posix()}:/opt/tsim/fixtures:ro"]
    for key, value in persona["env"].items():
        args += ["-e", f"{key}={value}"]
    if persona.get("pki"):
        args += ["-v", f"{PKI.as_posix()}:/run/pki:ro"]
    return args + [SIM_IMAGE]


def up(telnet: bool) -> None:
    require_podman()
    personas = selected_personas(telnet)
    check_ports([("nats_client", PORTS["nats_client"]), ("nats_monitor", PORTS["nats_monitor"]),
                 ("toxi_api", PORTS["toxi_api"]), ("toxi_nats", PORTS["toxi_nats"])]
                + [(p["name"], p["host_port"]) for p in personas]
                + [(f"proxy {n}", port) for n, (port, _) in PROXIES.items()])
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

    toxi_listen = [("toxi_nats", PORTS["toxi_nats"])] + [(f"proxy {n}", p) for n, (p, _) in PROXIES.items()]
    publish = [arg for _, port in toxi_listen for arg in ("-p", f"127.0.0.1:{port}:{port}")]
    ensure_container(TOXI, ["-p", f"127.0.0.1:{PORTS['toxi_api']}:8474", *publish,
                            IMAGES["toxiproxy"], "-host", "0.0.0.0"], spec_check=True,
                     ports=[("toxi_api", PORTS["toxi_api"], "tcp")] + [(n, p, "tcp") for n, p in toxi_listen])

    wait_http(f"http://127.0.0.1:{PORTS['nats_monitor']}/healthz", 60)
    wait_http(f"http://127.0.0.1:{PORTS['toxi_api']}/version", 60)

    if any(p.get("pki") for p in personas) and not (PKI / ".gerado").exists():
        pki(regenerate=False, verify_only=False)
    ensure_sim_image()
    ensure_secrets(personas)
    for persona in personas:
        ensure_container(persona["name"], persona_tail(persona), spec_check=True,
                         ports=[(persona["name"], persona["host_port"], persona["proto"])],
                         extra=secret_digest(persona["short"]))
    for persona in personas:
        wait_persona(persona)
    for name, (listen, upstream) in PROXIES.items():
        if name.startswith("tsim-telnet") and not telnet:
            continue
        body = {"name": name, "listen": f"0.0.0.0:{listen}", "upstream": upstream, "enabled": True}
        toxi_api("POST", "/proxies", body, ok_codes=(409,))
        toxi_api("POST", f"/proxies/{name}", body)
    status()


def wait_persona(persona: dict) -> None:
    """Espera o serviço responder no host (TCP: porta aberta; UDP: não verificado aqui, ver smoke-sim)."""
    if persona["proto"] != "tcp":
        return
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", persona["host_port"]), timeout=3):
                return
        except OSError:
            time.sleep(1)
    die(f"{persona['name']} não aceitou conexão em 127.0.0.1:{persona['host_port']} em 60 s.")


def down(purge: bool, images: bool) -> None:
    require_podman()
    removed = []
    for name in (TOXI, NATS):
        if container_exists(name) and owned(name):
            podman("rm", "-f", name)
            removed.append(f"contêiner {name}")
    listed = podman("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}").stdout.split()
    for name in listed:  # personas, sobras de PKI; só com prefixo e rótulo
        if name.startswith(PREFIX) and owned(name):
            podman("rm", "-f", name)
            removed.append(f"contêiner {name}")
    if podman("network", "exists", NET, check=False).returncode == 0:
        podman("network", "rm", "-f", NET)
        removed.append(f"rede {NET}")
    if podman("volume", "exists", VOLUME, check=False).returncode == 0:
        podman("volume", "rm", "-f", VOLUME)
        removed.append(f"volume {VOLUME}")
    if images:
        ids = podman("images", "--filter", "reference=localhost/tarantula-sim-*", "--format", "{{.ID}}",
                     check=False).stdout.split()
        for image_id in sorted(set(ids)):
            podman("rmi", "-f", image_id, check=False)
            removed.append(f"imagem {image_id}")
    for item in removed:
        print(f"removido: {item}")
    if not removed:
        print("nada a remover (laboratório de simuladores já estava desligado).")
    if purge and RUNTIME.exists():
        if RUNTIME.resolve().parent != (REPO / ".local").resolve():
            die("caminho de purga inesperado; abortando.")
        shutil.rmtree(RUNTIME)
        print(f"removido: {RUNTIME} (PKI de teste, segredos de teste e saídas locais)")


def status() -> None:
    if podman("info", check=False).returncode != 0:
        print("Podman indisponível: estado dos contêineres desconhecido.")
        return
    for name, key in ((NATS, "nats_monitor"), (TOXI, "toxi_api")):
        state = podman("inspect", "--format", "{{.State.Status}}", name).stdout.strip() if container_exists(name) else "ausente"
        print(f"{name}: {state} (127.0.0.1:{PORTS[key]})")
    for persona in PERSONAS:
        state = podman("inspect", "--format", "{{.State.Status}}", persona["name"]).stdout.strip() \
            if container_exists(persona["name"]) else "ausente"
        print(f"{persona['name']}: {state} (127.0.0.1:{persona['host_port']}/{persona['proto']})")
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


def telnet_running() -> bool:
    return container_running("tarantula-sim-telnet-cisco-ios")


def smoke_sim() -> None:
    require_podman()
    args = [sys.executable, "-X", "utf8", str(HERE / "smoke_sim.py")]
    if telnet_running():
        args.append("--telnet")
    result = subprocess.run(args)
    if result.returncode != 0:
        die(f"teste de fumaça dos simuladores reprovado (código {result.returncode}).")


def fault(action: str, proxy: str, ms: int) -> None:
    if proxy not in PROXIES:
        die(f"proxy desconhecido: {proxy}. Válidos: {', '.join(PROXIES)}")
    listen, upstream = PROXIES[proxy]
    body = {"name": proxy, "listen": f"0.0.0.0:{listen}", "upstream": upstream, "enabled": True}
    if action == "latency":
        toxi_api("POST", f"/proxies/{proxy}/toxics", {
            "name": f"lat-{ms}", "type": "latency", "stream": "downstream", "toxicity": 1.0,
            "attributes": {"latency": ms, "jitter": 0}})
        print(f"{proxy}: latência de {ms} ms no sentido servidor -> cliente.")
    elif action == "cut":
        toxi_api("POST", f"/proxies/{proxy}", {**body, "enabled": False})
        print(f"{proxy}: proxy desabilitado (conexões abertas são encerradas; novas são recusadas ou fechadas).")
    elif action == "restore":
        _, raw = toxi_api("GET", f"/proxies/{proxy}")
        for toxic in json.loads(raw).get("toxics", []):
            toxi_api("DELETE", f"/proxies/{proxy}/toxics/{toxic['name']}")
        toxi_api("POST", f"/proxies/{proxy}", body)
        print(f"{proxy}: toxics removidos e proxy habilitado.")
    elif action == "status":
        _, raw = toxi_api("GET", f"/proxies/{proxy}")
        print(raw.decode("utf-8", "replace"))


def evidence(telnet: bool) -> None:
    require_podman()
    args = [sys.executable, "-X", "utf8", str(HERE / "run_evidence.py")]
    if telnet:
        args.append("--telnet")
    result = subprocess.run(args)
    if result.returncode != 0:
        die(f"geração de evidência reprovada (código {result.returncode}).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Laboratório de simuladores do Tarântula (stdlib).")
    sub = parser.add_subparsers(dest="command", required=True)
    p_up = sub.add_parser("up")
    p_up.add_argument("--telnet", action="store_true", help="sobe também a persona Telnet (desligada por padrão)")
    p_down = sub.add_parser("down")
    p_down.add_argument("--purge", action="store_true", help="remove também .local/lab-sim (PKI e segredos de teste)")
    p_down.add_argument("--images", action="store_true", help="remove as imagens localhost/tarantula-sim-*")
    sub.add_parser("status")
    p_pki = sub.add_parser("pki")
    group = p_pki.add_mutually_exclusive_group()
    group.add_argument("--regenerate", action="store_true", help="apaga e gera a PKI de novo")
    group.add_argument("--verify", action="store_true", help="só verifica a PKI existente")
    sub.add_parser("smoke")
    p_sim = sub.add_parser("smoke-sim")
    p_sim.add_argument("--telnet", action="store_true", help=argparse.SUPPRESS)
    p_fault = sub.add_parser("fault")
    p_fault.add_argument("action", choices=["latency", "cut", "restore", "status"])
    p_fault.add_argument("--proxy", required=True)
    p_fault.add_argument("--ms", type=int, default=800)
    p_ev = sub.add_parser("evidence")
    p_ev.add_argument("--telnet", action="store_true")
    args = parser.parse_args()

    if args.command == "up":
        up(args.telnet)
    elif args.command == "down":
        down(args.purge, args.images)
    elif args.command == "status":
        status()
    elif args.command == "pki":
        pki(args.regenerate, args.verify)
    elif args.command == "smoke":
        smoke()
    elif args.command == "smoke-sim":
        smoke_sim()
    elif args.command == "fault":
        fault(args.action, args.proxy, args.ms)
    elif args.command == "evidence":
        evidence(args.telnet)


if __name__ == "__main__":
    main()
