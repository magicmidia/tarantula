# Fontes e verificação técnica

Consulta em 06/10/2026. Documentos em `referencias/sdd` são propostas do projeto; páginas externas abaixo servem para validar características atuais de ferramentas. Versões serão fixadas na implementação após aprovação.

| Tema | Fonte primária consultada | Conclusão limitada |
|---|---|---|
| Laravel 13 | [Release notes](https://laravel.com/framework/docs/13.x/releases) | PHP mínimo 8.3; não comprova instalação de app local |
| Vue/Inertia | [Starter kits Laravel](https://laravel.com/framework/docs/13.x/starter-kits) | Kit Vue atual usa Inertia 3 e shadcn-vue; FlyonUI exige adaptação |
| FlyonUI/Vue | [Integração oficial](https://flyonui.com/docs/framework-integrations/vuejs/) | Lifecycle de plugins precisa de reinitialização controlada |
| Diff | [Componente FlyonUI](https://flyonui.com/docs/components/diff/) | Comparação visual de itens; não oferece por si só motor de diff de configuração |
| Laravel Boost | [Documentação](https://laravel.com/framework/docs/13.x/boost) | MCP/guidelines dependem de aplicação Laravel e pacote Composer |
| RANCID | [Projeto oficial](https://shrubbery.net/rancid/) | Referência para coleta e acompanhamento de configurações |
| Oxidized | [Repositório oficial](https://github.com/ytti/oxidized) | Referência para modelos, fontes, saídas e backup |
| rConfig | [Documentação oficial](https://docs.rconfig.com/) | Produto de gestão de configuração; comparar capacidades por edição |
| Codex | [Configuração](https://learn.chatgpt.com/docs/config-file/config-reference) | Configuração local de modelo, roles e MCPs; validar com CLI instalada |
| Codex agentes | [Subagentes](https://learn.chatgpt.com/docs/agent-configuration/subagents) | Arquivos de agentes aceitam modelo e esforço; descoberta depende de sessão/runtime |
| Context7 | [Repositório oficial](https://github.com/upstash/context7) | Consulta de documentação atualizada; já configurado globalmente neste ambiente |

Verificações locais: RTK 0.42.4; Python 3.13.0; PHP 8.4.20; Node 24.15.0; rustc/cargo 1.97.1; Codex CLI 0.160.1; graphifyy 0.9.17. Composer foi localizado. Nenhum conjunto de dependências da aplicação foi resolvido ou instalado.

O cache local de modelos contém gpt-6-astra, gpt-6-sol, gpt-6-luna e gpt-5.6-terra. Isso permite preparar os papéis solicitados, mas não comprova execução de cada modelo. O catálogo de subagentes exposto nesta sessão não oferece TERRA; não substituí-lo silenciosamente ao codificar.

O Graphify instalado não aceita o argumento `prompt_file` mostrado na skill; assinaturas foram inspecionadas e a integração utiliza os argumentos suportados. Não houve atualização silenciosa do pacote global.

## Complemento de infraestrutura — 07/10/2026

| Tema | Fonte primária consultada | Conclusão limitada |
|---|---|---|
| NATS JetStream | [Conceitos oficiais](https://docs.nats.io/concepts/jetstream) | Persistência, consumidores e reentrega; a aplicação ainda precisa controlar efeitos duplicados |
| PostgreSQL como fila | [SELECT e locking](https://www.postgresql.org/docs/current/sql-select.html) | `SKIP LOCKED` pode atender consumidores concorrentes de tabelas usadas como fila; não constitui sozinho um broker completo |
| SQLite local | [Write-Ahead Logging](https://sqlite.org/wal.html) | WAL permite leitores concorrentes com um escritor por vez; requer mesmo host e não funciona sobre sistema de arquivos de rede |

As fontes fundamentam a comparação de DEC-023 em [ARQUITETURA](../arquitetura/ARQUITETURA.md). Não foram instalados serviços nem executados benchmarks nesta revisão.

## Conferência da stack WEB — 09/10/2026

A documentação do [kit Vue do Laravel 13](https://laravel.com/framework/docs/13.x/starter-kits) confirma Inertia 3, Vue 3 Composition API e TypeScript. O [guia do FlyonUI](https://flyonui.com/docs/getting-started/quick-start/) apresenta integração CSS com `@plugin`/`@source` e configuração de ícones com `@iconify/tailwind4`. Essas referências fundamentaram a proposta de Inertia 3, TypeScript e Tailwind CSS 4, posteriormente aprovada pelo usuário em DEC-031. A consulta não comprova teste local da combinação; versões exatas e integração permanecem em PEN-015. FlyonUI e a referência visual escolhida permanecem requisitos do projeto; o shadcn-vue incluído no kit oficial não está aprovado para substituí-los.

## Transporte legado — 13/10/2026

[RFC 4248, seção 3](https://www.rfc-editor.org/rfc/rfc4248.html#section-3): Telnet tradicional normalmente expõe identificação, senha e conteúdo da sessão; extensões de segurança precisam ser habilitadas e ter a negociação verificada. A fonte informou a proposta posteriormente aprovada em DEC-038; a consulta não comprova segurança de um cliente ou suporte a equipamento. Contratos detalhados permanecem em PEN-012.

## Matriz de plataformas — 13/10/2026

| Fonte primária consultada | Evidência e limite |
|---|---|
| [Ciclo Ubuntu](https://ubuntu.com/about/release-cycle) | 24.04 e 26.04 LTS incluem amd64/arm64, com manutenção de segurança padrão até maio de 2029 e maio de 2031, respectivamente. Cobertura depende dos pacotes e modalidade de suporte; não garante manutenção de todas as dependências futuras do produto |
| [Ciclo Windows Server 2025](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025) | Standard/Datacenter entre as edições listadas; suporte principal até novembro de 2029 e estendido até novembro de 2034 |
| [Requisitos Windows Server](https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements) | Requisitos x64, aplicáveis a Standard/Datacenter com Server Core ou Desktop Experience. Mínimos do sistema não dimensionam o Tarântula |
| [Ciclo Windows 11 Home/Pro](https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro) | 25H2 até outubro de 2027 e 26H2 até outubro de 2028. As edições compartilham a página; a proposta do projeto seleciona Pro, sem inferir suporte a todas |
| [Plataformas Rust](https://doc.rust-lang.org/stable/rustc/platform-support.html) | GNU Linux e MSVC Windows, x86_64 e aarch64, listados como Tier 1 com ferramentas de host. Garantia do Rust não certifica dependências, empacotamento ou operação do Tarântula |

Essas fontes fundamentaram a matriz x86_64 aprovada em DEC-040, disponível em [ARQUITETURA](../arquitetura/ARQUITETURA.md), pergunta 30/PEN-010. Ubuntu LTS, Windows Server 2025 e Windows 11 Pro estão aprovados nas combinações especificadas; ARM64 não foi incluído. Nenhuma plataforma do produto foi compilada, instalada ou validada nesta análise.

## Desenho consolidado — 13/10/2026

| Fonte primária consultada | Evidência e limite |
|---|---|
| [OpenAPI](https://spec.openapis.org/oas/latest.html) | Descreve interfaces HTTP; schema/documentação não executam autorização nem validam compatibilidade dos clientes escolhidos |
| [Conceitos gRPC](https://grpc.io/docs/what-is-grpc/core-concepts/) | RPCs unários/streaming, ordenação dentro do stream e deadlines; cancelamento não reverte efeitos já produzidos |
| [RLS PostgreSQL](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) | Políticas por linha; proprietários, superusuários e `BYPASSRLS` exigem cuidado; RLS não substitui autorização, proteção do serviço ou tratamento das conexões |
| [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) | Orienta uso de hash de senha maduro, incluindo Argon2id; algoritmo não comprova parâmetros, login ou recuperação implementados |
| [RFC 8915 — NTS](https://www.rfc-editor.org/rfc/rfc8915.html), [seção 8.5](https://www.rfc-editor.org/rfc/rfc8915.html#section-8.5) | Autenticação da sincronização temporal e problema de bootstrap de certificados; não certifica continuidade offline após reboot, disponibilidade de fonte ou biblioteca Rust |
| [RFC 6241 — NETCONF](https://www.rfc-editor.org/rfc/rfc6241.html) | Operações e capacidades anunciadas; candidate/rollback/commit confirmado não podem ser presumidos em todo equipamento |
| [RFC 8040 — RESTCONF](https://www.rfc-editor.org/rfc/rfc8040.html) | Interface de dados via HTTP; cada implementação/modelo ainda exige autenticação, schema e evidência de suporte |
| [RFC 3414 — SNMPv3 USM](https://www.rfc-editor.org/rfc/rfc3414.html) | Modelo de segurança de autenticação/privacidade; uso seguro depende do perfil e algoritmos negociados, não apenas do nome SNMPv3 |

As recomendações de API, isolamento, autenticação, confiança temporal e protocolos em ARQUITETURA foram aprovadas em DEC-041. Fontes fundamentam propriedades dos mecanismos; não são evidência de execução de código, suporte a equipamento, desempenho ou 30 dias de continuidade. Bibliotecas/versões, runtime/base OCI, ferramentas de pacote e infraestrutura de teste terão provas de compatibilidade no plano, antes da implementação correspondente.

## Laragon e WSL — 13/10/2026

[Comandos WSL](https://learn.microsoft.com/en-us/windows/wsl/basic-commands) distinguem distribuição instalada, versão WSL e estado; uma listagem não comprova inicialização. [Filesystem WSL](https://learn.microsoft.com/en-us/windows/wsl/filesystems) orienta armazenamento conforme o ambiente das ferramentas, relevante para separar caches/dados Linux da fonte canônica Windows. [Pretty URLs Laragon](https://laragon.org/docs/pretty-urls) descreve virtual hosts; não autoriza mudar configuração global nem servir a raiz do repositório. Inventário e falha HCS locais constam em AMBIENTE-HOMOLOGACAO; nenhuma causa foi confirmada apenas pelo erro.

Context7 retornou um trecho Laravel 13 mencionando Inertia 2. A [página oficial atual](https://laravel.com/framework/docs/13.x/starter-kits) foi conferida e confirma Inertia 3 no kit Vue; mantém-se DEC-031. A [integração FlyonUI/Vue](https://flyonui.com/docs/framework-integrations/vuejs/) exige cuidado com inicialização após montagem/navegação; dependências extras dos exemplos são opcionais, sem instalação em bloco. A consulta não comprova lifecycle nem build local.
