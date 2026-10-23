"""Reproduz os exports a partir da extração semântica revisada dos SDDs.

Requer graphifyy 0.9.17. Não executa nova inferência nem altera documentos-fonte.
"""
import json
from pathlib import Path

import networkx as nx
from graphify import analyze, cache, cluster, detect, diagnostics, export, report
from graphify.build import build_from_json

PROJECT = Path(__file__).resolve().parents[2]
OUT = PROJECT / "graphify-out"
ROOT = PROJECT / "docs/referencias/sdd"


def main():
    extraction = json.loads((OUT / ".graphify_semantic_new.json").read_text(encoding="utf-8"))
    detection = json.loads((OUT / ".graphify_detect.json").read_text(encoding="utf-8"))
    graph = build_from_json(extraction, root=ROOT)
    communities = cluster.cluster(graph)
    # Rótulos revistos sobre a composição real de cada comunidade.
    titles = [
        "Dados, jobs e isolamento por organização", "Produto, execução e apresentação",
        "Dependências, segredos e controle de políticas", "Sessões, eventos e contratos",
        "Avaliação de conformidade e evidências", "Persistência e coleta offline",
        "Validação da DSL e confiança", "Credenciais e leases de execução",
        "Modelos e workflows", "Enrollment e autoridade certificadora",
        "Upload e compressão", "Canal de controle", "Certeza de execução de escrita",
        "Aceitação e idempotência de jobs",
    ]
    # A composição foi salva antes da rotulação; recusar rótulos incorretos se o algoritmo mudar.
    reviewed = json.loads((OUT / ".graphify_communities.json").read_text(encoding="utf-8"))
    assert {str(k): sorted(v) for k, v in communities.items()} == {k: sorted(v) for k, v in reviewed.items()}
    labels = dict(enumerate(titles))
    assert len(labels) == len(communities)
    ids = [node["id"] for node in extraction["nodes"]]
    assert len(ids) == len(set(ids)), "IDs duplicados"
    assert not list(nx.selfloop_edges(graph)), "Autorrelações inesperadas"
    health = diagnostics.diagnose_extraction(extraction, directed=False, root=ROOT)
    (OUT / "health.json").write_text(json.dumps(health, ensure_ascii=False, indent=2), encoding="utf-8")
    cache.save_semantic_cache(extraction["nodes"], extraction["edges"], extraction.get("hyperedges"), root=ROOT)
    detect.save_manifest(detection["files"], str(OUT / "manifest.json"), root=ROOT)
    export.to_json(graph, communities, str(OUT / "graph.json"), force=True, community_labels=labels)
    export.to_html(graph, communities, str(OUT / "graph.html"), community_labels=labels)
    body = report.generate(
        graph, communities, cluster.score_all(graph, communities), labels,
        analyze.god_nodes(graph), analyze.surprising_connections(graph, communities),
        detection, {"input": 0, "output": 0}, str(ROOT),
        suggested_questions=analyze.suggest_questions(graph, communities, labels),
    )
    notice = (
        "> Este grafo representa propostas dos SDDs v0.1, não software implementado. "
        "DEC-006 exige coleta offline desde a primeira versão e supera a postergação no SDD-002. "
        "Consultar docs/DECISOES.md antes de interpretar recomendações como aprovadas. "
        "Tokens/custo não instrumentados: zeros abaixo não significam gratuidade.\n\n"
    )
    (OUT / "GRAPH_REPORT.md").write_text(notice + body, encoding="utf-8")
    print(json.dumps({"nodes": len(graph), "edges": graph.number_of_edges(), "communities": len(communities), "exports": ["graph.json", "graph.html", "GRAPH_REPORT.md", "health.json"]}))


if __name__ == "__main__":
    main()
