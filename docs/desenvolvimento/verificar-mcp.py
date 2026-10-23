"""Smoke test local do protocolo MCP usando exatamente command/args do projeto."""
import asyncio
import json
import tomllib
from datetime import timedelta
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PROJECT = Path(__file__).resolve().parents[2]


async def main():
    config = tomllib.loads((PROJECT / ".codex/config.toml").read_text(encoding="utf-8"))
    server = config["mcp_servers"]["tarantula_graphify"]
    params = StdioServerParameters(command=server["command"], args=server["args"], cwd=server["cwd"])
    print("MCP: iniciando subprocesso", flush=True)
    async with stdio_client(params) as (read, write):
        print("MCP: transporte aberto", flush=True)
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=20)) as session:
            init = await session.initialize()
            print("MCP: inicializado", flush=True)
            offered = (await session.list_tools()).tools
            names = {tool.name for tool in offered}
            assert set(server["enabled_tools"]) <= names
            stats = await session.call_tool("graph_stats", {})
            assert not stats.isError, stats
            query = await session.call_tool("query_graph", {"question": "Offline Collection"})
            assert not query.isError, query
            evidence = {
                "scope": "Servidor MCP em subprocesso local; não comprova descoberta automática no chat Codex",
                "server": init.serverInfo.model_dump(),
                "allowed_tools": server["enabled_tools"],
                "statistics": stats.model_dump(mode="json"),
                "query": query.model_dump(mode="json"),
            }
            (PROJECT / "graphify-out/mcp-validation.json").write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
            print(json.dumps(evidence, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
