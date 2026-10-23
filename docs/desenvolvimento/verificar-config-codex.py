"""Consulta configuração com confiança apenas no processo, sem gravar configuração global."""
import json
import shutil
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[2]
override = 'projects.' + json.dumps(str(root), ensure_ascii=False) + '.trust_level="trusted"'
result = subprocess.run(
    [shutil.which("codex"), "-c", override, "-c", 'project_root_markers=["AGENTS.md"]', "mcp", "get", "tarantula_graphify", "--json"],
    cwd=root, capture_output=True, text=True, encoding="utf-8", timeout=30,
)
print(result.stdout)
print(result.stderr)
print("EXIT", result.returncode)
