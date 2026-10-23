"""Extrai marca e tokens do mockup escolhido sem editar os originais."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "docs/referencias/mockups/Tarantula App.dc.html"
OUT = ROOT / "docs/design/assets"
text = SOURCE.read_text(encoding="utf-8")
OUT.mkdir(parents=True, exist_ok=True)


def tokens(css):
    return dict(re.findall(r"(--[\w]+):([^;]+)(?:;|$)", css))


light_css = re.search(r'style="(--bg:[^"]+)"', text)[1]
dark_css = re.search(r'\[data-theme="dark"\]>div\{([^}]+)\}', text)[1]
data = {
    "source": str(SOURCE.relative_to(ROOT)),
    "sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
    "fonts": {"interface": "Manrope", "technical": "JetBrains Mono"},
    "light": tokens(light_css),
    "dark_overrides": tokens(dark_css),
    "compact_overrides": tokens(re.search(r'\[data-density="compact"\]>div\{([^}]+)\}', text)[1]),
    "mobile_overrides": tokens(re.search(r'\[data-mobile="1"\]>div\{([^}]+)\}', text)[1]),
}
(OUT / "tokens.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
logos = re.findall(r'<svg[^>]*viewBox="0 0 100 100".*?</svg>', text, re.S)
assert len(logos) == 3
for name, svg in zip(("marca-login.svg", "marca-app.svg", "marca-mobile.svg"), logos):
    # Somente metadados XML e variáveis do tema original para abrir como arquivo independente.
    svg = svg.replace('<svg ', '<svg xmlns="http://www.w3.org/2000/svg" ', 1)
    if 'var(--' in svg:
        svg = svg.replace('><', '><style>:root{' + light_css + '}</style><', 1)
    (OUT / name).write_text(svg + "\n", encoding="utf-8")
print(json.dumps({"assets": [p.name for p in OUT.iterdir()], "light_tokens": len(data["light"])}))
