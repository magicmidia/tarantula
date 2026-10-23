"""Verifica preservação das referências e consistência dos artefatos de preparação.

Não é teste de produto nem validação das propostas arquiteturais.
"""
import ast
import hashlib
import json
import re
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
manifest = json.loads((ROOT / "docs/referencias/manifesto.json").read_text(encoding="utf-8"))
for entry in manifest:
    if "!" in entry["origem"]:
        archive, member = entry["origem"].split("!", 1)
        with zipfile.ZipFile(ROOT / archive) as package:
            source = package.read(member)
    else:
        source = (ROOT / entry["origem"]).read_bytes()
    target = (ROOT / entry["copia"]).read_bytes()
    assert source == target, entry["copia"]
    assert len(target) == entry["bytes"]
    assert hashlib.sha256(target).hexdigest() == entry["sha256"]

config = tomllib.loads((ROOT / ".codex/config.toml").read_text(encoding="utf-8"))
assert config["model"] == "gpt-6-astra" and config["model_reasoning_effort"] == "high"
assert "profiles" not in config
expected = {"gerente": "gpt-6-astra", "senior": "gpt-6-sol", "pleno": "gpt-5.6-terra", "junior": "gpt-6-luna"}
for role, model in expected.items():
    agent = config["agents"]["tarantula-" + role]
    data = tomllib.loads((ROOT / ".codex" / agent["config_file"]).read_text(encoding="utf-8"))
    assert data["model"] == model and data["model_reasoning_effort"] == "high"
for skill in config["skills"]["config"]:
    assert (Path(skill["path"]) / "SKILL.md").is_file()

documents = list(ROOT.glob("*.md")) + list(ROOT.glob("Tarantula-*/README.md"))
documents += [p for p in (ROOT / "docs").rglob("*.md") if "referencias" not in p.parts]
links = 0
for document in documents:
    for match in re.finditer(r'\[[^\]]+\]\((<[^>]+>|[^)]+)\)', document.read_text(encoding="utf-8")):
        target = match[1].strip("<>").split("#")[0]
        if not target or target.startswith(("http:", "https:", "mailto:")):
            continue
        assert (document.parent / unquote(target)).exists(), (str(document), target)
        links += 1

for source in (ROOT / "docs/desenvolvimento").glob("*.py"):
    ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
for svg in (ROOT / "docs/design/assets").glob("*.svg"):
    ET.parse(svg)
health = json.loads((ROOT / "graphify-out/health.json").read_text(encoding="utf-8"))
for field in ("missing_endpoint_edges", "dangling_endpoint_edges", "self_loop_edges", "exact_duplicate_edges"):
    assert health[field] == 0, field
mcp = json.loads((ROOT / "graphify-out/mcp-validation.json").read_text(encoding="utf-8"))
assert not mcp["statistics"]["isError"] and not mcp["query"]["isError"]
capture = json.loads((ROOT / "docs/referencias/capturas/inspecao.json").read_text(encoding="utf-8"))
assert capture["errors"] == []
result = {
    "scope": "Preparação documental e ferramentas; sem aplicação implementada",
    "references_preserved": len(manifest), "local_document_links": links,
    "toml_files": 5, "roles_high": 4, "svg_files": 3,
    "graph_nodes": health["node_count"], "graph_edges": health["raw_edge_count"],
    "mcp_local_calls": ["initialize", "list_tools", "graph_stats", "query_graph"],
    "codex_chat_activation": "não confirmada", "product_tests": "não aplicável nesta etapa",
}
(ROOT / "docs/analise/validacao-preparacao.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(result, ensure_ascii=False))
