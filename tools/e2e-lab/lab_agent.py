"""AGENT real (Linux) no laboratorio E2E: configuracao, `init`, `enroll` por stdin (grant de uso unico emitido pelo SERVER) e `run`.
O AGENT fica FORA do pod (so assim ele tem duas redes: a interna do SERVER e a das personas) e alcanca o SERVER pelo IP do pod."""
from __future__ import annotations

import json

from lab_core import (AGENT, IMG, LOCAL, NET, NTP_PORT, NTS_NAME, SERVER_NAME, SIM_NET, VOLS, esperar, ed25519_publica, existe, msg, pm,
                      put_volume, salvar, so_nosso)
from lab_infra import api
from lab_seed import entrar, ok

ESTADO = "/agent/state"
CONFIG = "/agent/etc/agent.toml"


def agent_toml(st: dict, instance_id: str | None = None, extra: str = "") -> str:
    """`instance_id` e `extra` (blocos TOML no fim, ex.: `[storage]`) servem ao segundo AGENT do aceite (ACE34)."""
    pub = ed25519_publica(bytes.fromhex(st["keys"]["package_signing"])).hex()
    return f"""[agent]
instance_id = "{instance_id or st['agent_instance_id']}"
state_dir = "{ESTADO}"

[server]
uri = "https://{SERVER_NAME}:7443"
name = "{SERVER_NAME}"
root_certificate = "/agent/etc/ca.pem"
enroll_url = "https://{SERVER_NAME}:7444"
package_signing_key = "{pub}"

[sync]
interval_seconds = 3

[scheduler]
interval_seconds = 2

[time]
nts_ke_server = "{NTS_NAME}"
nts_ke_port = 4460
source_uncertainty_ms = 100

[[organizations]]
id = "{st['seed']['org']}"
binding_revision = 1
""" + extra


def args_agente(st: dict, *, cmd: list[str], interativo=False, detach=False, nome: str | None = None) -> list[str]:
    ip = st["pod_ip"]
    base = ["run", "--pull=never", "--network", NET, "--network", SIM_NET, "--add-host", f"{SERVER_NAME}:{ip}",
            "--add-host", f"{NTS_NAME}:{ip}", "-v", f"{so_nosso(VOLS['agent'])}:/agent", "-e", "CREDENTIALS_DIRECTORY=/agent/creds",
            "-e", "SSL_CERT_FILE=/agent/etc/ca.pem"]
    if detach:
        base += ["-d", "--name", so_nosso(nome or AGENT)]
    else:
        base += ["--rm"] + (["-i"] if interativo else [])
    return base + [IMG, "tarantula-agent", *cmd]


def preparar_e_inscrever(st: dict) -> None:
    """Escreve a configuracao e o segredo mestre (0600), roda `init` e `enroll` com o grant emitido pelo SERVER."""
    ca = (LOCAL / "ca.pem").read_bytes()
    put_volume(VOLS["agent"], {
        "state": (None, 0o700), "etc": (None, 0o755), "creds": (None, 0o700),
        "etc/agent.toml": (agent_toml(st).encode(), 0o640), "etc/ca.pem": (ca, 0o644),
        "creds/tarantula-agent-master-key": (bytes.fromhex(st["agent_master_key"]), 0o600)})
    pm(*args_agente(st, cmd=["check", "--config", CONFIG]))
    pm(*args_agente(st, cmd=["init", "--config", CONFIG]))
    admin = entrar(st["admin"])
    g = ok(api("POST", f"/organizations/{st['seed']['org']}/agent-enrollment-grants", {"expires_in_seconds": 1800}, token=admin), 201)
    token = g.get("token") or g.get("secret") or g.get("enrollment_token")
    if not token or not str(token).startswith("TARENR_"):
        raise RuntimeError(f"grant sem token reconhecivel (campos: {sorted(g)})")
    r = pm(*args_agente(st, cmd=["enroll", "--config", CONFIG, "--token-stdin"], interativo=True), entrada=str(token) + "\n", check=False)
    msg(f"enroll => {r.returncode}")
    if r.returncode != 0:
        raise RuntimeError(f"enroll falhou ({r.returncode}): {r.stderr.strip()[-400:]}")
    st["seed"]["enroll_log"] = [l for l in r.stderr.strip().splitlines() if "token" not in l.lower()][-3:]
    salvar(st)


def iniciar(st: dict) -> None:
    if existe("container", AGENT):
        pm("start", AGENT, check=False)
    else:
        pm(*args_agente(st, cmd=["run", "--config", CONFIG], detach=True))


def agente(st: dict, token: str) -> dict | None:
    """O AGENT inscrito desta organizacao, como o SERVER o ve (`presence.state`)."""
    r = api("GET", f"/organizations/{st['seed']['org']}/agents", token=token)
    dados = (r.get("json") or {}).get("data", [])
    return dados[0] if dados else None


def aguardar_online(st: dict, quanto: int = 120) -> dict:
    token = entrar(st["admin"])
    a = esperar(lambda: (lambda x: x if x and x["presence"]["state"] == "online" else None)(agente(st, token)), quanto, "AGENT online")
    msg(f"AGENT online (identidade {a['identity_status']}, vinculo {a['binding_status']})")
    return a
