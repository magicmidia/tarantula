"""Gera a evidência E3 dos simuladores (roadmap §0.2; DEC-113/DEC-126). Só biblioteca padrão.

Roda: test_engine.py (unitário, sem contêiner) e smoke_sim.py --json (contra os contêineres de `lab_sim.py up`).
Grava lab-sim/evidence/<UTC>-sim.json com: persona, imagem (ID, tamanho, rótulo de fonte), versão do daemon
(banner SSH), hash de cada fixture usada, algoritmos efetivos do perfil legado (`sshd -T`) e o resultado de cada
verificação. Não grava segredos: antes de gravar, procura cada valor de secret.env no texto e recusa se achar.

Uso: python -X utf8 -B docs/desenvolvimento/lab-sim/run_evidence.py [--telnet]
Saída 0 somente se os testes unitários passarem e o smoke não tiver FAIL.
"""
import argparse
import datetime
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lab_sim  # noqa: E402

EVIDENCE = HERE / "evidence"
LEGACY_KEYS = ("kexalgorithms", "ciphers", "macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
               "passwordauthentication", "pubkeyauthentication")


def podman_out(*args: str) -> str:
    return subprocess.run(["podman", *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace").stdout.strip()


def image_info() -> dict:
    fmt = "{{.Id}}|{{.Size}}|{{index .Config.Labels \"tarantula.sim.src\"}}"
    parts = podman_out("image", "inspect", "--format", fmt, lab_sim.SIM_IMAGE).split("|")
    return {"referencia": lab_sim.SIM_IMAGE, "id": parts[0][:19], "tamanho_bytes": int(parts[1] or 0),
            "fonte_sha256_16": parts[2] if len(parts) > 2 else "",
            "base": lab_sim.SIM_BASE_DIGEST, "pacotes": lab_sim.SIM_PACKAGES}


LEGACY_CONTAINERS = ["tarantula-sim-ssh-cisco-legacy", "tarantula-sim-ssh-aruba-os-switch"]


def legacy_algorithms(container: str) -> dict:
    """Algoritmos efetivos do perfil legado, pelo próprio sshd (sshd -T), sem chaves ou segredos."""
    raw = podman_out("exec", container, "/usr/sbin/sshd", "-T", "-f", "/etc/ssh/sshd_config")
    values = {}
    for line in raw.splitlines():
        key, _, value = line.partition(" ")
        if key in LEGACY_KEYS:
            values[key] = value
    return values


SECRET_KEY_PARTS = ("PASSWORD", "TOKEN", "COMMUNITY", "AUTH", "PRIV")


def secret_values() -> list[str]:
    """Valores dos segredos de teste (para a varredura antes de gravar)."""
    values = []
    for path in lab_sim.SIM_SECRETS.glob("*/secret.env"):
        for line in path.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if any(part in key for part in SECRET_KEY_PARTS) and len(value) >= 8:
                values.append(value)
    return values


def run_json(args: list[str]) -> dict:
    result = subprocess.run([sys.executable, "-X", "utf8", "-B", *args], capture_output=True, text=True,
                            encoding="utf-8")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        raise SystemExit(f"saída não JSON de {args[-1]}: {result.stdout[-300:]} {result.stderr[-300:]}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--telnet", action="store_true")
    args = ap.parse_args(argv)
    unit = subprocess.run([sys.executable, "-X", "utf8", "-B", str(HERE / "test_engine.py")],
                          capture_output=True, text=True, encoding="utf-8")
    unit_ok = unit.returncode == 0
    smoke_args = [str(HERE / "smoke_sim.py"), "--json"] + (["--telnet"] if args.telnet else [])
    smoke = run_json(smoke_args)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report = {
        "gerado_em_utc": stamp,
        "nivel": "E3 (simulador de laboratório; não é E4/E5; DEC-113)",
        "testes_unitarios": {"executados": True, "codigo": unit.returncode,
                             "resumo": unit.stderr.strip().splitlines()[-1] if unit.stderr.strip() else ""},
        "podman": podman_out("version", "--format", "{{.Client.Version}}"),
        "imagem": image_info(),
        "personas": [{"nome": p["name"], "papel": p["role"], "fixture": p["fixture"], "porta_host": p["host_port"],
                      "protocolo": p["proto"]} for p in lab_sim.selected_personas(args.telnet)],
        "perfil_legado_sshd_T": {c: legacy_algorithms(c) for c in LEGACY_CONTAINERS if lab_sim.container_running(c)},
        "verificacoes": smoke["verificacoes"],
        "aprovadas": smoke["aprovadas"],
        "falhas": smoke["falhas"],
        "nao_executadas": smoke["nao_executadas"],
        "fixtures_sha256": smoke["fixtures_sha256"],
        "meta_smoke": smoke["meta"],
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    leaked = [v for v in secret_values() if v and v in text]
    if leaked:
        print("RECUSADO: o relatório contém segredo de teste; nada foi gravado.")
        return 1
    EVIDENCE.mkdir(exist_ok=True)
    path = EVIDENCE / f"{stamp}-sim.json"
    path.write_text(text + "\n", encoding="utf-8")
    print(f"evidência gravada: {path}")
    print(f"testes unitários: {'PASS' if unit_ok else 'FAIL'}; smoke: {smoke['aprovadas']} aprovadas, "
          f"{smoke['falhas']} falhas, {smoke['nao_executadas']} não executadas")
    return 0 if unit_ok and smoke["falhas"] == 0 and smoke["aprovadas"] > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
