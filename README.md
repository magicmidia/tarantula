# Tarântula

Sistema de administração técnica de ativos de rede. O repositório único reúne documentação e três aplicações: `Tarantula-WEB`, `Tarantula-SERVER` e `Tarantula-AGENT`.

## Estado da entrega

O projeto está em implementação por ondas. A primeira fatia funcional cobre autenticação local com TOTP, sessões opacas revogáveis, consulta de identidade e listagem/criação idempotente de organizações pela API REST do SERVER. A WEB Laravel adapta essa API e apresenta login e organizações seguindo a identidade visual aprovada. Essa fatia não significa que o produto esteja completo.

Estado, limitações, comandos verificados e próximas entregas estão em [docs/STATUS-IMPLEMENTACAO.md](docs/STATUS-IMPLEMENTACAO.md). Decisões aprovadas e requisitos de produto estão em [docs/DECISOES.md](docs/DECISOES.md); arquitetura em [docs/arquitetura/ARQUITETURA.md](docs/arquitetura/ARQUITETURA.md).

## Componentes

- `docs/` — requisitos, decisões, arquitetura, planos, evidências e referências.
- `Tarantula-WEB/` — Laravel, Inertia, Vue, FlyonUI e Tailwind.
- `Tarantula-SERVER/` — serviço Rust, API administrativa, persistência central e futura CLI/TUI.
- `Tarantula-AGENT/` — agente Rust, coleta local e sincronização; a implementação funcional ainda está pendente.

## Execução local

Consulte [AMBIENTE-HOMOLOGACAO](docs/desenvolvimento/AMBIENTE-HOMOLOGACAO.md) antes de preparar Laragon, WSL ou Podman. O SERVER requer PostgreSQL, migrações e a chave `TARANTULA_TOTP_KEY`; segredos locais devem permanecer em arquivos ignorados e nunca ser versionados. Os comandos e pré-requisitos verificados para a fatia atual estão no registro de implementação.

O mockup oficial é [Tarantula App.dc.html](<docs/referencias/mockups/Tarantula App.dc.html>). Ele serve de referência visual; seu runtime demonstrativo não integra o produto.
