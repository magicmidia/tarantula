"""Evidência E3 do catálogo de modelos (roadmap 03-T19; DEC-016/017/113/126). Só biblioteca padrão.

Ferramenta de LABORATÓRIO (DEC-012: não é coletor de produto). Com as personas no ar (`lab_sim.py up --telnet`):

1. valida o catálogo (`cargo test -p tarantula-device-model --test catalog`: hashes golden, fixtures, fatos, redação,
   somente leitura, modelos hostis recusados);
2. executa o MOTOR DO AGENT (`Tarantula-AGENT/tests/catalog_lab.rs`, REQUIRE_LAB) contra as personas SSH, Telnet e REST;
3. sonda o SNMP v2c e v3 com o cliente Net-SNMP do laboratório, dentro da rede interna, executando os passos
   `snmp_get`/`snmp_walk` do modelo (o motor do AGENT ainda não executa SNMP: este executor NÃO é o motor e o
   relatório o diz);
4. grava `evidence/<UTC>-catalogo.json`: por família × protocolo, a persona, o ID (SHA-256) da imagem do contêiner, o
   hash do modelo, os hashes das saídas e o resultado. O que não tem persona ou não foi executado fica
   `nao_homologado`. Nunca grava segredo (varredura dos valores de secret.env antes de gravar) nem texto coletado.

Nível E3 = simulador de laboratório. NÃO é compatibilidade com equipamento real (E4/E5) e não altera a maturidade de
ninguém: a maturidade `validated_simulator` só nasce no registro (`models attach-evidence` + `set-maturity`); este
relatório lista os comandos (sem executá-los) para as entradas elegíveis.

Uso (raiz do repositório): TARANTULA_LAB_SIM_RUNTIME=<.local/lab-sim do lab no ar> \\
    python -X utf8 -B docs/desenvolvimento/lab-sim/run_model_evidence.py [--no-telnet] [--skip-cargo-validation]
Saída 0 somente se a validação e todas as execuções realizadas passarem (o não executado não reprova, mas é listado).
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
MODELS = REPO / "Tarantula-SERVER" / "models"
EVIDENCE = HERE / "evidence"
sys.path.insert(0, str(HERE))
import lab_sim  # noqa: E402  (constantes de rede e imagem; sem efeitos colaterais na importação)

# Mesmo vocabulário do registro (docs/arquitetura/ond03/03-T3-modelos.md §1.7): a chave de maturidade é `<transporte>/<capacidade>`.
EXECUTOR_ENGINE = "motor do AGENT (Tarantula-AGENT, transporte do produto)"
EXECUTOR_NETSNMP = ("cliente Net-SNMP do laboratório (snmpget/snmpwalk) executando os passos do modelo; "
                    "NÃO é o motor do AGENT (o motor ainda não executa SNMP)")
ADAPTATION_PAGER = ("casca de teste do harness: a persona pagina por linha (marcador + quebra de linha, espera Enter); "
                    "a casca o apresenta como um pager de terminal (marcador em andamento, tecla = Enter)")
SECRET_KEY_PARTS = ("PASSWORD", "TOKEN", "COMMUNITY", "AUTH", "PRIV")


def runtime_dir() -> Path:
    value = os.environ.get("TARANTULA_LAB_SIM_RUNTIME")
    path = Path(value) if value else lab_sim.RUNTIME
    if not (path / "sim").is_dir():
        raise SystemExit("laboratório sem segredos: defina TARANTULA_LAB_SIM_RUNTIME (o .local/lab-sim do lab no ar)")
    return path


def run(args, env=None, timeout=1800):
    return subprocess.run(args, cwd=REPO, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env={**os.environ, **(env or {})}, timeout=timeout)


def podman(*args, timeout=60) -> str:
    return subprocess.run(["podman", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout).stdout.strip()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def container_running(name: str) -> bool:
    return podman("inspect", "--format", "{{.State.Running}}", name) == "true"


# ----------------------------------------------------------------------------------------------- catálogo
def load_catalog() -> dict:
    """Modelos de autoria por id, com `flows`/`facts` resolvidos (uma geração de `extends`, como o catálogo usa)."""
    raw = {}
    for path in sorted((MODELS / "catalog").glob("*.json")):
        model = json.loads(path.read_text(encoding="utf-8"))
        raw[model["id"]] = model
    resolved = {}
    for model_id, model in raw.items():
        flows, facts, detection = {}, {}, {}
        for parent in model.get("extends", []):
            flows.update(raw[parent].get("flows", {}))
            facts.update(raw[parent].get("facts", {}))
            detection.update(raw[parent].get("detection", {}))
        flows.update(model.get("flows", {}))
        facts.update(model.get("facts", {}))
        detection.update(model.get("detection", {}))
        resolved[model_id] = {**model, "flows": flows, "facts": facts, "detection": detection}
    return resolved


def validate_catalog() -> dict:
    result = run(["cargo", "test", "-p", "tarantula-device-model", "--offline", "--test", "catalog"])
    summary = next((line for line in result.stdout.splitlines() if line.startswith("test result:")), "")
    return {"comando": "cargo test -p tarantula-device-model --offline --test catalog", "codigo": result.returncode,
            "resumo": summary, "aprovado": result.returncode == 0}


# ------------------------------------------------------------------------------------------ motor do AGENT
def run_engine(runtime: Path, telnet: bool) -> tuple[dict, list]:
    out = Path(tempfile.mkdtemp(prefix="tsim-catalog-")) / "engine.jsonl"
    env = {"TARANTULA_LAB_SIM_RUNTIME": str(runtime), "TARANTULA_TEST_REQUIRE_LAB": "1",
           "TARANTULA_CATALOG_EVIDENCE_OUT": str(out)}
    if telnet:
        env["TARANTULA_TEST_LAB_TELNET"] = "1"
    result = run(["cargo", "test", "-p", "tarantula-agent", "--offline", "--test", "catalog_lab", "--", "--nocapture"],
                 env)
    records = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] if out.exists() else []
    summary = next((line for line in result.stdout.splitlines() if line.startswith("test result:")), "")
    info = {"comando": "cargo test -p tarantula-agent --offline --test catalog_lab (REQUIRE_LAB=1)",
            "codigo": result.returncode, "resumo": summary, "telnet_habilitado": telnet,
            "falha_de_execucao": result.returncode != 0 and not records}
    return info, records


# ------------------------------------------------------------------------------------------- SNMP (Net-SNMP)
def run_client(runtime: Path, script: str, timeout=120) -> tuple[int, str]:
    args = ["podman", "run", "--rm", "-i", "--pull=never", "--network", lab_sim.NET,
            "-v", f"{(runtime / 'sim').as_posix()}:/run/tsim:ro", "--entrypoint", "/bin/sh",
            lab_sim.SIM_IMAGE, "-c", script]
    result = subprocess.run(args, capture_output=True, timeout=timeout)
    return result.returncode, result.stdout.decode("utf-8", "replace")


VARBIND = re.compile(r"^\.?([0-9.]+) = ([A-Za-z0-9-]+): ?(.*)$")


def snmp_value(kind: str, value: str) -> str:
    """Mesma forma que `collector::snmp::value_text` do AGENT: texto como está, OID pontuado, MAC em hex `aa:bb`."""
    value = value.strip()
    if kind == "STRING":
        return value[1:-1] if len(value) >= 2 and value.startswith('"') and value.endswith('"') else value
    if kind == "OID":
        return value.lstrip(".")
    if kind == "Hex-STRING":
        return ":".join(part.lower() for part in value.split())
    return value


def parse_varbinds(text: str) -> list[tuple[str, str]]:
    return [(m.group(1), snmp_value(m.group(2), m.group(3))) for m in map(VARBIND.match, text.splitlines()) if m]


def snmp_script(persona: str, version: str, steps: list[dict]) -> str:
    host = f"udp:tarantula-sim-{persona}:161"
    if version == "v2c":
        base = f'snmp{{cmd}} -v2c -c "$TSIM_SNMP_COMMUNITY" -t 2 -r 1 -On -m "" {host}'
    else:
        base = (f'snmp{{cmd}} -v3 -l authPriv -u "$TSIM_SNMPV3_USER" -a SHA -A "$TSIM_SNMPV3_AUTH" '
                f'-x AES -X "$TSIM_SNMPV3_PRIV" -t 2 -r 1 -On -m "" {host}')
    lines = [f". /run/tsim/{persona}/secret.env"]
    for index, step in enumerate(steps):
        cmd = "get" if step["op"] == "snmp_get" else "walk"
        lines.append(f'echo "##STEP {index}"')
        lines.append(base.format(cmd=cmd) + f' {step["oid"]} 2>&1')
    return "\n".join(lines)


def split_steps(output: str) -> dict:
    sections, current = {}, None
    for line in output.splitlines():
        marker = re.match(r"##STEP (\d+)$", line)
        if marker:
            current = int(marker.group(1))
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def fixture_json(expectations: dict, fixture_id: str) -> dict:
    path = REPO / "docs" / "desenvolvimento" / "lab-sim" / "fixtures" / expectations["fixtures"][fixture_id]
    return json.loads(path.read_text(encoding="utf-8"))


def judge_snmp(flow: str, expected: dict, model: dict, expectations: dict, lines: list[str]) -> str | None:
    """None = aprovado; texto = motivo da reprovação. `lines` = linhas `<oid> = <valor>` de todos os passos do fluxo."""
    pairs = [tuple(line.split(" = ", 1)) for line in lines]
    fixture = fixture_json(expectations, expected["fixture"])
    if flow == "snmp_system":
        for name, want in expected["facts"].items():
            oid = model["facts"][name]["extract"]["oid"]
            got = next((value for key, value in pairs if key == oid), None)
            if got != want:
                return f"fato {name}: valor diferente do esperado"
        sys_object_id = expected["facts"]["sysobjectid"]
        prefixes = model["detection"].get("sys_object_id", [])
        if not any(sys_object_id == p or sys_object_id.startswith(p + ".") for p in prefixes):
            return "sysObjectID da persona não casa os prefixos de detecção do modelo"
        return None
    values = [value for _, value in pairs]
    if flow == "snmp_interfaces":
        want = [row["ifDescr"] for row in fixture["interfaces"]]
        return None if values == want else "ifDescr diferente da fixture"
    if flow == "snmp_neighbors":
        want = {n["sysName"] for n in fixture["neighbors"]} | {n["portId"] for n in fixture["neighbors"]}
        return None if want <= set(values) else "vizinhos LLDP ausentes"
    return f"fluxo sem juiz: {flow}"


def run_snmp(runtime: Path, catalog: dict, expectations: dict) -> list[dict]:
    records = []
    for model_id, personas in expectations["personas"].items():
        spec = personas.get("snmp")
        if not spec or model_id not in expectations["flows"]:
            continue
        model = catalog[model_id]
        flows = {name: exp for name, exp in expectations["flows"][model_id].items()
                 if model["flows"].get(name, {}).get("transport") == "snmp"}
        for version, persona in (("v2c", spec["persona"]), ("v3", spec["v3_persona"])):
            running = container_running(f"tarantula-sim-{persona}")
            for flow, expected in flows.items():
                base = {"kind": "run", "model_id": model_id, "transport": "snmp", "snmp_version": version,
                        "persona": persona, "flow": flow, "executor": EXECUTOR_NETSNMP}
                if not running:
                    records.append({**base, "status": "not_executed", "reason": "persona parada"})
                    continue
                steps = model["flows"][flow]["steps"]
                code, output = run_client(runtime, snmp_script(persona, version, steps))
                sections = split_steps(output)
                lines, reason = [], None
                for index in range(len(steps)):
                    text = sections.get(index, "")
                    found = parse_varbinds(text)
                    if code != 0 or not found:
                        reason = "sem resposta da persona"
                    lines.extend(f"{oid} = {value}" for oid, value in found)
                reason = reason or judge_snmp(flow, expected, model, expectations, lines)
                if reason:
                    records.append({**base, "status": "failed", "reason": reason})
                else:
                    records.append({**base, "status": "passed",
                                    "detail": {"flow": flow, "varbinds": len(lines),
                                               "result_sha256": sha("\n".join(sorted(lines)))}})
    return records


# ----------------------------------------------------------------------------------------------- relatório
def image_info(runtime_containers: dict) -> dict:
    fmt = '{{.Id}}|{{.Size}}|{{index .Config.Labels "tarantula.sim.src"}}'
    parts = podman("image", "inspect", "--format", fmt, lab_sim.SIM_IMAGE).split("|")
    return {"referencia": lab_sim.SIM_IMAGE, "image_id_sha256": parts[0].removeprefix("sha256:"),
            "tamanho_bytes": int(parts[1] or 0), "fonte_sha256_16": parts[2] if len(parts) > 2 else "",
            "base": lab_sim.SIM_BASE_DIGEST, "pacotes": lab_sim.SIM_PACKAGES,
            "imagem_dos_conteineres": runtime_containers}


def container_images(personas: set) -> dict:
    out = {}
    for persona in sorted(personas):
        name = f"tarantula-sim-{persona}"
        image = podman("inspect", "--format", "{{.Image}}", name)
        out[name] = image.removeprefix("sha256:") if image else None
    return out


def protocol_rows(catalog: dict, expectations: dict, runs: list[dict], image_digest: str) -> list[dict]:
    rows = []
    for model_id, model in catalog.items():
        flows_by_transport = {}
        for name, flow in model["flows"].items():
            flows_by_transport.setdefault(flow["transport"], []).append(name)
        for transport in model["transports"]:
            kind = transport["kind"]
            versions = transport.get("snmp_versions", [None]) if kind == "snmp" else [None]
            for version in versions:
                spec = expectations["personas"].get(model_id, {}).get(kind)
                persona = None
                if spec:
                    persona = spec.get("v3_persona") if version == "v3" else spec["persona"]
                mine = [r for r in runs if r["model_id"] == model_id and r["transport"] == kind
                        and r.get("snmp_version") == version]
                executed = [r for r in mine if r["status"] in ("passed", "failed")]
                declared = sorted(flows_by_transport.get(kind, []))
                row = {"familia": model["identity"]["family"], "modelo": model_id, "protocolo": kind,
                       "versao_snmp": version, "persona": persona, "fluxos_declarados": declared,
                       "fluxos_executados": sorted(r["flow"] for r in executed),
                       "fluxos_nao_executados": sorted(set(declared) - {r["flow"] for r in executed}),
                       "executor": None, "adaptacoes": [], "imagem_sha256": image_digest if persona else None}
                if not persona:
                    row.update(estado="nao_homologado", motivo="sem persona no laboratório para este protocolo/família")
                elif not executed:
                    row.update(estado="nao_homologado",
                               motivo=next((r.get("reason") for r in mine), "persona não exercitada nesta execução"))
                elif any(r["status"] == "failed" for r in executed):
                    row.update(estado="falhou", motivo="; ".join(f"{r['flow']}: {r.get('reason')}"
                                                                    for r in executed if r["status"] == "failed"))
                else:
                    row.update(estado="executado_em_simulador_E3", motivo="simulador de laboratório; não é equipamento real")
                row["executor"] = EXECUTOR_NETSNMP if kind == "snmp" else EXECUTOR_ENGINE
                if any(r.get("detail", {}).get("pages", 0) for r in executed):
                    row["adaptacoes"] = [ADAPTATION_PAGER]
                if row["estado"] == "executado_em_simulador_E3" and row["fluxos_nao_executados"]:
                    row["motivo"] += (f"; fluxos declarados sem exercício na persona (comando ou OID que a persona "
                                      f"não serve): {', '.join(row['fluxos_nao_executados'])}")
                rows.append(row)
    return rows


def attach_evidence(catalog: dict, model_hashes: dict, runs: list[dict], image_digest: str) -> list[dict]:
    """Entradas `<transporte>/<capacidade>` elegíveis a `validated_simulator` (SÓ comandos para o operador; nada é executado)."""
    entries = []
    for model_id, model in catalog.items():
        by_entry = {}
        for name, flow in model["flows"].items():
            if flow["transport"] == "snmp":
                continue  # SNMP não é executado pelo motor do AGENT: nunca elegível
            by_entry.setdefault(f"{flow['transport']}/{flow['capability']}", []).append(name)
        for entry, names in sorted(by_entry.items()):
            transport = entry.split("/")[0]
            mine = {r["flow"]: r for r in runs if r["model_id"] == model_id and r["transport"] == transport
                    and r["status"] in ("passed", "failed")}
            if not all(n in mine and mine[n]["status"] == "passed" for n in names):
                continue
            if any(mine[n]["detail"]["pages"] for n in names):
                continue  # usou a casca de paginação do harness: não é o comportamento do transporte do produto
            persona = mine[names[0]]["persona"]
            result = sha(json.dumps([mine[n]["detail"] for n in sorted(names)], sort_keys=True, separators=(",", ":")))
            entries.append({
                "modelo": model_id, "entrada": entry, "persona": persona, "result_sha256": result,
                "comando_sugerido": (f"tarantula-server models attach-evidence {model_hashes[model_id]} --entry {entry} "
                                     f"--kind simulator --persona {persona} --image-digest {image_digest} "
                                     f"--result {result} --outcome passed")})
    return entries


def secret_values(runtime: Path) -> list[str]:
    values = []
    for path in (runtime / "sim").glob("*/secret.env"):
        for line in path.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if any(part in key for part in SECRET_KEY_PARTS) and len(value) >= 8:
                values.append(value)
    return values


def table(rows: list[dict]) -> str:
    head = "| Família | Modelo | Protocolo | Persona | Estado | Fluxos exercitados / declarados |\n|---|---|---|---|---|---|\n"
    body = []
    for r in rows:
        proto = r["protocolo"] + (f" {r['versao_snmp']}" if r["versao_snmp"] else "")
        body.append(f"| {r['familia']} | {r['modelo']} | {proto} | {r['persona'] or '-'} | {r['estado']}"
                    f"{' (adaptação)' if r['adaptacoes'] else ''} | "
                    f"{len(r['fluxos_executados'])}/{len(r['fluxos_declarados'])} |")
    return head + "\n".join(body)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-telnet", action="store_true", help="não exercita as personas Telnet")
    ap.add_argument("--skip-cargo-validation", action="store_true", help="pula a validação offline do catálogo")
    args = ap.parse_args(argv)
    runtime = runtime_dir()
    catalog = load_catalog()
    expectations = json.loads((MODELS / "expectations.json").read_text(encoding="utf-8"))
    telnet = not args.no_telnet and container_running("tarantula-sim-telnet-cisco-ios")
    validation = ({"aprovado": True, "resumo": "pulada (--skip-cargo-validation)"} if args.skip_cargo_validation
                  else validate_catalog())
    engine_info, engine_records = run_engine(runtime, telnet)
    model_hashes = {r["model_id"]: r["model_sha256"] for r in engine_records if r["kind"] == "model"}
    runs = [r for r in engine_records if r["kind"] == "run"]
    for r in runs:
        r["executor"] = EXECUTOR_ENGINE
    runs += run_snmp(runtime, catalog, expectations)
    personas = {r["persona"] for r in runs if r["status"] != "not_executed"}
    images = container_images(personas)
    image = image_info(images)
    rows = protocol_rows(catalog, expectations, runs, image["image_id_sha256"])
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    failed_runs = [r for r in runs if r["status"] == "failed"]
    report = {
        "gerado_em_utc": stamp,
        "nivel": "E3 (simulador de laboratório; NÃO é E4/E5; não declara compatibilidade com equipamento real; DEC-016/113)",
        "aviso": ("Fixtures e personas são sintéticas e não foram conferidas contra a documentação oficial dos fabricantes. "
                  "'executado_em_simulador_E3' significa que o fluxo do modelo rodou contra a persona e a saída coube nas "
                  "expectativas; 'nao_homologado' significa que não há persona ou que não houve execução."),
        "podman": podman("version", "--format", "{{.Client.Version}}"),
        "imagem": image,
        "validacao_do_catalogo": validation,
        "motor_do_agent": engine_info,
        "catalogo": [{"modelo": m, "sha256": model_hashes.get(m), "familia": c["identity"]["family"],
                      "extends": c.get("extends", [])} for m, c in catalog.items()],
        "execucoes": runs,
        "matriz": rows,
        "entradas_elegiveis_a_validated_simulator": attach_evidence(catalog, model_hashes, runs, image["image_id_sha256"]),
        "nao_executado_nem_homologado": [f"{r['modelo']} {r['protocolo']}{' ' + r['versao_snmp'] if r['versao_snmp'] else ''}"
                                         for r in rows if r["estado"] == "nao_homologado"],
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    leaked = [v for v in secret_values(runtime) if v in text]
    if leaked:
        print("RECUSADO: o relatório contém segredo de teste; nada foi gravado.")
        return 1
    EVIDENCE.mkdir(exist_ok=True)
    path = EVIDENCE / f"{stamp}-catalogo.json"
    path.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(f"evidência gravada: {path}")
    print(table(rows))
    print(f"validação do catálogo: {validation['resumo']}; motor: {engine_info['resumo']}; "
          f"execuções: {sum(r['status'] == 'passed' for r in runs)} aprovadas, {len(failed_runs)} falhas, "
          f"{sum(r['status'] == 'not_executed' for r in runs)} não executadas")
    ok = validation["aprovado"] and not failed_runs and not engine_info["falha_de_execucao"]
    return 0 if ok and engine_info["codigo"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
