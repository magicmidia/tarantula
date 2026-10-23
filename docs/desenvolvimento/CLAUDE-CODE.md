# Claude Code — equipe e configuração

Configuração criada em 21/10/2026 a pedido do usuário, em paralelo à do Codex (`.codex/`, preservada). Descreve o que está **gravado**; carregamento no app e execução dos papéis são verificados à parte (ver “Estado da verificação”).

## Papéis

| Papel | Modelo | Arquivo | Ferramentas |
|---|---|---|---|
| Gerente (decisões finais técnicas e arquitetura) | Fable | sessão principal; `.claude/agents/tarantula-gerente.md` | todas |
| Analista Sênior (revisão, aprovações comuns, otimização/segurança) | Opus | `.claude/agents/tarantula-senior.md` | somente leitura |
| Desenvolvedor Pleno (codificação, revisão de testes) | Sonnet | `.claude/agents/tarantula-pleno.md` | todas |
| Analista Júnior (testes, docs, verificações) | Haiku | `.claude/agents/tarantula-junior.md` | leitura, Bash, Edit/Write |

Regras de roteamento, fluxo e delegação ficam em `CLAUDE.md` (carregado automaticamente, importa `AGENTS.md`). Decisões de produto/arquitetura novas continuam do usuário; o Gerente decide só dentro do escopo já aprovado em `DECISOES.md`. Para rodar a sessão inteira como orquestrador: `claude --agent tarantula-gerente`.

## Arquivos

| Arquivo | Função |
|---|---|
| `CLAUDE.md` | Instruções do projeto, equipe, fluxo, comandos |
| `.claude/settings.json` | Modelo padrão Fable, permissões (comandos de verificação liberados; push, reset, limpeza, `.env`, chaves e `docs/referencias/**` bloqueados), plugins |
| `.claude/settings.local.json` | Preferência pessoal (`fable[1m]`), ignorado no Git |
| `.mcp.json` | MCP `graphify` (stdio local, 7 ferramentas liberadas) |
| `.claude/skills/verificar` | `/verificar [server\|agent\|web\|all]`, executa o Júnior em contexto isolado |
| `.claude/skills/fidelidade-visual` | Procedimento de implementação/conferência pixel perfect contra o mockup |

## Skills, MCPs e plugins

Reutilizados, não reinstalados. Pessoais do usuário (em `~/.claude/skills`): Superpowers, Impeccable, design-taste-frontend, Graphify e as de apoio listadas em `CLAUDE.md`. Cada membro novo precisa tê-las (`impeccable`: `npx impeccable update`; `graphify`: `pip install graphifyy`). Por projeto (`enabledPlugins`): `ponytail`, `context7` (HTTP remoto, só documentação de bibliotecas) e `rust-analyzer-lsp` (exige `rustup component add rust-analyzer`). O Claude Code pede confirmação ao abrir a pasta.

Graphify: o grafo vigente (`graphify-out/`, ignorado no Git) cobre apenas os quatro SDDs (95 nós, 07/10/2026) e não o código. Reconstrução e extensão dependem de decisão do usuário.

Não adicionados, por escolha: MCP de navegador (o navegador embutido já existe e IA.md veda duplicar), MCP de banco/Docker/filesystem, e Laravel Boost (requer `composer require laravel/boost --dev` no WEB; ver IA.md).

## Estado da verificação

- Sintaxe de `settings.json`, `settings.local.json` e `.mcp.json` validada; handshake MCP do `graphify` respondeu (`initialize`) com `python -X utf8 -m graphify.serve graphify-out/graph.json`.
- Os aliases `opus` e `haiku` resolveram para `claude-opus-5-5` e `claude-haiku-5-5` (subagentes de teste genéricos). `fable` e `sonnet` não foram testados por subagente; a sessão principal roda em Fable.
- Não verificado: os quatro agentes `tarantula-*` (só são descobertos ao iniciar uma nova sessão; nesta sessão a chamada retornou “não encontrado”); carregamento dos plugins `context7`/`rust-analyzer-lsp` (dependem de aprovação do usuário ao abrir a pasta) e das skills do projeto em nova sessão.
- O repositório ainda não possui commit; nada da configuração foi versionado.
