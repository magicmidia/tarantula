# Desenvolvimento assistido por IA

## Instalações reutilizadas

Todas as skills solicitadas já existem nesta máquina. Não foram reinstaladas nem copiadas para criar uma segunda fonte de manutenção.

| Solicitada | Nome real / origem local | Papel neste projeto |
|---|---|---|
| Superpowers | Plugin `superpowers`, cache 6.4.2, habilitado globalmente | Processo, desenho/planos, debugging e verificação |
| Ponytail | `C:/Users/strik/.codex/skills/ponytail` | Simplicidade e reutilização |
| Impeccable | `C:/Users/strik/.codex/skills/impeccable`, 4.5.2 | UI operacional fiel, a11y, revisão visual |
| Taste | `C:/Users/strik/.codex/skills/design-taste-frontend` | Referências estéticas pertinentes, sem impor React/landing ao produto |
| Graphify | `C:/Users/strik/.codex/skills/graphify`; graphifyy 0.9.17 | Mapa consultável de arquitetura/documentos e depois do código |

As skills foram lidas. A aplicação deve manter as mesmas fontes e a marca aprovada mesmo quando alguma recomendação estética genérica sugira outra direção. Após DEC-041, o desenho consolidado foi aprovado. DEC-045 aprovou OND-01 e OND-02 para execução condicionada: podem avançar tarefas independentes dos gates abertos; scaffold, dependências e tarefas dependentes continuam aguardando G2/G3 e as decisões/provas aplicáveis. A skill `superpowers:writing-plans` orientou os planos executáveis.

Em 14/10/2026, após autorização do usuário, `npx impeccable update` atualizou a instalação do provedor Claude Code para 4.5.2; a skill foi então sincronizada para `C:/Users/strik/.codex/skills/impeccable` e a versão 4.5.2 foi confirmada. Esta atualização é para próximas sessões; a cópia de skill carregada no início desta sessão permanece 4.0.2.

## Papéis e configuração

Configuração do projeto em `.codex/config.toml`, com papéis específicos em `.codex/agents/`. Modelo padrão conforme pedido: `gpt-6-astra`, esforço `high`. Agentes possuem nome, descrição e instruções próprias. Não usar `[profiles.*]` neste arquivo: Codex ignora perfis em configuração de projeto, conforme a [referência oficial](https://learn.chatgpt.com/docs/config-file/config-reference).

| Papel | Slug | Esforço | Uso |
|---|---|---|---|
| Gerente | gpt-6-astra | high | Planejamento e revisão arquitetural |
| Sênior | gpt-6-sol | high | Análise e verificações complexas |
| Pleno | gpt-5.6-terra | high | Codificação geral |
| Júnior | gpt-6-luna | high | Testes e alterações simples |

O cache local lista os quatro. TERRA não está no catálogo de `spawn_agent` desta sessão; sua configuração não prova execução disponível por esse mecanismo. A descoberta no app depende da configuração de projeto ser carregada. `codex mcp get tarantula_graphify --json` não encontrou o servidor nesta CLI, inclusive com overrides transitórios de confiança/raiz; isso não permite afirmar que os papéis e o MCP já foram carregados pelo chat. A configuração global de confiança não foi alterada.

O arquivo do projeto não modifica a configuração global, sandbox, política de aprovação, credenciais ou plugins de outros projetos. Para máquina diferente, ajustar caminhos locais; eles não são segredos.

### Claude Code

Em 21/10/2026 foi acrescentada configuração equivalente para o Claude Code (Fable, Opus, Sonnet, Haiku), sem alterar `.codex/`. Detalhes em [CLAUDE-CODE](CLAUDE-CODE.md). As regras de delegação e de modelo indisponível acima valem igualmente.

### Execuções delegadas conferidas em 09/10/2026

Após DEC-032, três tarefas somente de leitura foram despachadas explicitamente com modelo e esforço, usando contextos delimitados e sem escritores concorrentes:

| Modelo / esforço | Tarefa | Resultado retornado |
|---|---|---|
| gpt-6-astra / high | Priorizar decisões arquiteturais restantes | Quatro blocos de revisão; próxima escolha sobre continuidade da CLI/TUI diante de indisponibilidade do backend de gestão da WEB; nenhum conflito material entre decisões |
| gpt-6-sol / high | Conferir documentos ativos contra DEC-023 a DEC-032 | Nenhum conflito substantivo; escopo inicial e separação entre proposta/evidência/implementação preservados |
| gpt-6-luna / high | Conferir links, referências de decisões e integridade do manifesto | 103 links locais válidos em 20 Markdown ativos; 32 IDs únicos e 184 referências DEC válidas; 10 entradas do manifesto íntegras |

Esses despachos e resultados comprovam as execuções descritas, não o carregamento automático dos papéis da configuração local. Não houve codificação de produto ou execução de TERRA nesta rodada. A conferência do Júnior foi documental, sem testes de aplicação ou compatibilidade.

### Revisão de continuidade administrativa — 13/10/2026

Após DEC-033, `gpt-6-astra` / `high` comparou núcleo administrativo Rust integrado ao SERVER e processo de gestão separado, recomendando a primeira alternativa. `gpt-6-sol` / `high` conferiu a proposta, decisão, requisitos, qualidade e READMEs sem conflito substantivo. DEC-034 aprovou o núcleo integrado; a revisão SOL das alterações encontrou duas referências explicativas desatualizadas, que foram corrigidas. Contratos e executor de migrações continuam pendentes.

Astra formulou a proposta agrupada de confiança offline: teto por organização/tipo aprovado em DEC-035 e suspensão por tempo não confiável em DEC-036. Mecanismos de referência temporal permanecem em PEN-018. Também examinou os trechos Git/Telnet do mockup, aprovados como Git opcional com histórico central independente (DEC-037) e Telnet opcional para legados, desligado por padrão e sujeito às autorizações existentes (DEC-038). As modalidades nativas/contêiner foram aprovadas em DEC-039 e a matriz x86_64 da pergunta 30 em DEC-040. Perfis de carga, laboratório, pacotes/runtime e procedimentos permanecem sujeitos à aprovação. Após DEC-040, Astra recomendou encerrar perguntas isoladas e consolidar os quatro blocos técnicos para revisão conjunta; desenho e plano continuam anteriores à implementação. Os agentes atuaram somente em leitura, com documentos integrados pelo coordenador e sem implementação de produto.

### Consolidação do desenho após DEC-040 — 13/10/2026

Astra Alto recomendou encerrar a entrevista e consolidar propostas em ARQUITETURA como fonte única: autoridade/contratos, confiança offline, capacidades/dados e implantação/aceite. Elaborou recomendações concretas de API/isolamento/migrações e de agenda/PKI/cofres/tempo. Na revisão do conjunto, recomendou distinguir falha do cofre de expiração e explicitar limites de cancelamento de efeitos em equipamentos; o coordenador corrigiu ambos. SOL Alto retornou relatório somente de leitura sem bloqueador material; sua finalização de turno foi interrompida pelo limite de uso após esse relatório. Não foi substituído por outro modelo nem realizada segunda revisão não disponível. LUNA Alto conferiu DEC-040 em dez Markdown e seus links locais sem contradições/links quebrados. Naquele momento, anterior à resposta da pergunta 31, desenho/plano aguardavam aprovação; posteriormente DEC-041 aprovou o desenho. Essas atividades foram documentais, sem código ou testes de produto.

### Aprovação do desenho e planejamento Laragon/WSL — 13/10/2026

DEC-041 aprovou o desenho e a preparação do plano; DEC-042 determinou uso de Laragon e WSL como auxiliares de testes/homologação. Astra Alto recebeu propriedade exclusiva dos dois planos em `docs/superpowers/plans/`: plano-mestre e plano 00 de fundações/provas. O coordenador mantém decisões, estado do desenho, inventário de ambiente e índices. DEC-043 aprovou ambos os planos e autorizou, somente para OND-00, LUNA/high na codificação caso Terra esteja indisponível, com revisão independente SOL/high. Substituições de outros papéis continuam não autorizadas.

T1 foi executada por SOL/high e aprovada em revisão independente por LUNA/high. Após leitura atual de recursos, uma tentativa WSL confirmou Ubuntu 26.04 LTS x86_64, fonte em `/mnt/c` legível e runtime privado ext4 com permissão 700 e leitura/escrita temporária. O erro `0x800705aa` é histórico; OCI Linux e serviços seguem pendentes, e produto não foi testado. Não houve mudança global. Detalhes em [AMBIENTE-HOMOLOGACAO](AMBIENTE-HOMOLOGACAO.md) e [relatório T1](homologacao/00-ambiente.md). Context7 foi consultado para Laravel/FlyonUI; trecho indexado de Inertia 2 divergiu da página oficial Laravel 13, que confirma Inertia 3. Isso não substitui resolução de dependências/build.

LUNA/high concluiu T2: validador stdlib, oito testes aprovados após revisão SOL/high; o CLI retorna 2 para relatório inválido e distingue Ubuntu em `vm-target`. SOL/high concluiu T3 com 29 entradas; LUNA/high aprovou os links fixados e a matriz. A resolução Cargo isolada gerou lock descartável de homologação com 108 dependências do registry e um pacote local de prova; nenhum pacote foi selecionado ou travado para uso no produto. A primeira tentativa sandbox falhou por DNS; uma invocação escalonada com quoting PowerShell defeituoso atualizou o índice do Cargo no cache padrão do usuário e gravou lock apenas no diretório ignorado. Corrigido o quoting, a resolução com `CARGO_HOME` privado foi confirmada. SOL/high concluiu T4 sob autorização temporária explícita do usuário; ASTRA/medium aprovou independentemente. A prova Rust passou 9/9 em Windows e Ubuntu WSL, com testes Python, fmt, Clippy e validador T2 aprovados. A ressalva do RED focal do gerador sem log arquivado está em `02-transporte.md`; isso não homologa servidores-alvo nem produto. O usuário autorizou reutilizar Podman; a máquina WSL existente iniciou e respondeu em modo rootless. DEC-044 define armazenamento local persistente no SERVER como padrão e S3/compatível como opcional. Para T5, o usuário aprovou PostgreSQL 18.6 e NATS Server 2.15.1 somente no laboratório descartável; os containers usam volumes próprios, credenciais sintéticas e loopback, e passaram verificações básicas de conectividade/versão e JetStream. Isso não valida adaptadores Rust ou durabilidade após reinício. T5 foi concluída por SOL/high e aprovada por ASTRA/medium após correções; os testes finais passaram em Windows e WSL, com limites registrados no relatório. NTS e empacotamento seguem pendentes.

Os dois planos foram escritos/autorrevisados por Astra, com ajustes pontuais de comandos, assinatura dos testes e ownership sequencial. DEC-043 aprovou os planos e autorizou execução. T1–T4 do plano 00 foram executadas; DEC-044 define armazenamento local persistente como padrão e S3 opcional. T5 foi implementada como prova isolada com PostgreSQL 18.6 e NATS 2.15.1, testada em Windows/WSL e aprovada por ASTRA/medium; os serviços continuam em loopback. Na atualização de 15/10, T6 executou três testes Playwright em duas execuções consecutivas, além dos 4 testes/27 assertions PHP, typecheck/build e comparação de capturas da microtela. O problema anterior era a política de loopback do sandbox e foi resolvido para a prova; T6 permanece PARTIAL porque fontes locais não existem, cleanup do observer FlyonUI não foi comprovado e a microtela não implementa o dashboard do produto. T7 demonstrou interoperabilidade NTS sintética em Linux com `rkik-nts` e compilação Windows, mas DEC-036 permanece BLOCKED por bootstrap, âncora persistente/replay entre reinícios e runtime Windows não exercitado. A revisão independente ASTRA/medium confirmou os hashes da prova. O método delegado já autorizado em DEC-032 é preservado.

## MCPs

| MCP/capacidade | Estado e escopo |
|---|---|
| Graphify | Configuração local por stdio; inicialização, listagem de ferramentas, estatísticas e consulta offline validadas pelo SDK MCP com command/args reais. Descoberta automática no chat ainda não confirmada |
| Context7 | Configuração global reutilizada; resolução de Laravel 13 e consulta à documentação oficial de Boost realizadas com sucesso nesta sessão |
| Navegador do Codex | Disponível, mas runtime falhou nesta sessão. Referência visual inspecionada com Playwright e Edge existentes, sem instalar navegador/MCP adicional |
| Laravel Boost | Recomendado assim que existir aplicação Laravel. Não executável agora sem `artisan`/Composer do WEB |

Graphify usa `query_graph`, `get_node`, `get_neighbors`, `get_community`, `god_nodes`, `graph_stats`, `shortest_path`. Ferramentas de PR do servidor não são expostas pela allowlist local. Não habilitar servidores genéricos com acesso amplo a banco, Docker, filesystem ou credenciais sem necessidade aprovada.

“Consultas” não significa isolamento de sistema operacional: o pacote pode registrar log local de consulta e aceita parâmetro de caminho. Restringir uso ao projeto; o sandbox continua sendo a fronteira de acesso. Os MCPs de desenvolvimento não fazem parte da comunicação de produção WEB/SERVER/AGENT.

### Graphify

Corpus inicial: quatro SDDs, 36.157 palavras, sem código de produto. Extração por SOL Alto conforme a skill; relações inferidas são diferenciadas das explícitas. Grafo não concede status aprovado ao conteúdo. Consulte também `docs/DECISOES.md` para overrides atuais.

A API 0.9.17 difere da skill no parâmetro `prompt_file`; a assinatura instalada foi inspecionada. Não atualizar globalmente nem passar parâmetros inexistentes. Custos do subagente não foram instrumentados por Graphify; zeros no formato significam não medido, não execução gratuita.

Resultado: 95 nós, 147 relações, 14 comunidades, sem endpoints ausentes, autorrelações ou relações duplicadas. Exports locais: `graphify-out/graph.json`, `graph.html`, `GRAPH_REPORT.md`, `health.json`. Evidência MCP: `graphify-out/mcp-validation.json`. O teste exigiu execução fora do sandbox do shell Windows para abrir o subprocesso; não mudou permissões persistentes. A versão anunciada no handshake é a do SDK MCP, não a versão do pacote graphifyy.

O benchmark automático sem corpus explícito contou apenas 4.750 palavras, por isso essa medição foi descartada. Recalculado sobre 36.157 palavras e três consultas, estimou 48.209 tokens para o corpus contra 1.993 tokens por consulta em média (24,2×). É uma estimativa de tamanho de contexto, não medida de custo real, qualidade de resposta ou economia total. Resultado em `graphify-out/benchmark.json`.

Scripts de reprodução estão neste diretório: `construir-grafo.py`, `verificar-mcp.py`, `verificar-config-codex.py`. A extração semântica e os exports ficam em `graphify-out`, ignorado no Git; se forem removidos, uma nova extração será necessária. A fonte de decisão continua sendo `docs`, não o cache do grafo.

### Laravel Boost, após scaffold aprovado

No diretório WEB, quando houver aplicação e dependências compatíveis:

```powershell
rtk composer require laravel/boost --dev
rtk php artisan boost:install
```

Revisar os arquivos gerados para preservar AGENTS e FlyonUI. Restringir ferramentas ao desenvolvimento; não disponibilizar tinker, banco ou segredos de produção. Os comandos acima são procedimento futuro, não instalação executada. [Fonte oficial](https://laravel.com/framework/docs/13.x/boost).

## Complementos sugeridos

Já disponíveis no catálogo local; ativar conforme a fase, sem carregar todos em cada tarefa.

| Prioridade | Skill | Aplicação concreta |
|---|---|---|
| Alta | `laravel-specialist` + `vue-expert` | Domínios WEB, policies, Inertia, lifecycle Vue e tipagem |
| Alta | `rust-engineer` | Tokio, Tonic, concorrência, erros e persistência SERVER/AGENT |
| Alta | `security-reviewer` ou `codex-security:security-scan` | Revisão de PKI, multitenancy, segredos, execução e parsers |
| Alta | `playwright-expert` | Jornada fim a fim e evidência visual desktop/mobile |
| Conforme etapa | `python-pro` | Ferramentas, testes e integrações auxiliares Python, conforme DEC-012 |
| Por etapa | `api-designer` + `postgres-pro` | Contratos, migrations, integridade, outbox e consultas |
| Por etapa | `devops-engineer` + `monitoring-expert` | Empacotamento, observabilidade e recuperação |

Não adotar um segundo orquestrador completo de projeto nesta preparação: Superpowers já fornece o fluxo pedido. Complementos são sugestões, não novas dependências de produção ou novas obrigações de produto.

## Fluxo de trabalho

DEC-032 autoriza delegar análises, planejamento, implementação e verificações dentro do escopo aprovado, seguindo os modelos/esforço definidos. Delimitar a tarefa e a propriedade de arquivos; preferir contextos específicos e evitar escritores concorrentes. A autorização de delegação não aprova decisões de produto/arquitetura nem planos de implementação que ainda estejam pendentes; OND-01/02 foram aprovadas por DEC-045 com escopo condicionado aos gates. Modelo indisponível exige consulta ao usuário; não substituir silenciosamente. Configuração, despacho e execução comprovada são estados distintos.

1. Gerente registra problema, evidências, alternativas e perguntas; usuário aprova escolhas relevantes.
2. Sênior verifica contratos, reutilização, compatibilidade e critérios de aceite.
3. Pleno implementa somente o escopo aprovado, com propriedade de arquivos definida.
4. Júnior executa testes pertinentes e conferências; falhas retornam ao proprietário.
5. Sênior revisa resultado e riscos; Gerente confere decisões de arquitetura quando necessário.
6. Atualizar documentação e apresentar evidências. Aprovação de publicação é específica da ação.
