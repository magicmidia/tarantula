# Tarântula — Plano mestre Implementation Plan

> **Histórico (23/10/2026, 01R-T1):** os gates G0–G5 e a ordem de ondas deste plano são anteriores ao DEC-113. O plano vigente é [`2026-10-22-roadmap-produto-completo.md`](2026-10-22-roadmap-produto-completo.md) (§0.4). Conteúdo original mantido sem alterações.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Organizar a execução do desenho aprovado em ondas verificáveis, preservando todas as capacidades da primeira versão e submetendo os planos detalhados à aprovação antes da execução.

**Architecture:** WEB Laravel apresenta e adapta a API administrativa; o SERVER Rust concentra autoridade de domínio, autorização e coordenação; o AGENT Rust acessa ativos e mantém operação offline. Contratos e crates compartilhadas ficam no SERVER, com um workspace Cargo e um repositório na raiz. Provas de fundação precedem decisões de dependências e planos de produto.

**Tech Stack:** Laravel 13, Inertia 3, Vue 3, FlyonUI, TypeScript, Tailwind CSS 4; Rust; Python auxiliar; PostgreSQL, NATS JetStream, armazenamento persistente local do SERVER (S3 compatível opcional por DEC-044) e SQLite; Laragon e WSL como auxiliares de desenvolvimento/homologação.

**Spec:** [ARQUITETURA.md](../../arquitetura/ARQUITETURA.md), aprovada na pergunta 31; [DECISOES.md](../../DECISOES.md), [REQUISITOS.md](../../analise/REQUISITOS.md), [QUALIDADE.md](../../desenvolvimento/QUALIDADE.md) e [ambiente observado](../../desenvolvimento/AMBIENTE-HOMOLOGACAO.md). DEC-041 registra a aprovação do desenho; DEC-042 registra Laragon/WSL. A aprovação deste plano é uma etapa distinta.

## Global Constraints

- Três aplicações e docs; um repositório Git na raiz. Não criar quarto produto, repositórios internos ou segunda fonte editável.
- WEB Laravel 13 / Inertia 3 / Vue 3 / FlyonUI, TypeScript e Tailwind CSS 4. Preservar o mockup `docs/referencias/mockups/Tarantula App.dc.html`; não importar seu runtime React/Babel/support.js.
- Rust executa serviços e coletas; Python auxilia ferramentas, testes e integrações. Nenhum coletor Python.
- CLI/TUI oferece administração completa pela autoridade SERVER, inclusive com backend WEB indisponível; não acessa diretamente o banco.
- AGENT continua novas coletas/status por até 30 dias sem SERVER, incluindo recuperação após reinício; buffer de trabalhos recebidos não basta.
- Não usar credenciais/autorização vencidas; validade temporal não comprovada suspende operações afetadas, preserva resultados e não renova prazo.
- Escrita offline desligada por padrão, com habilitação organizacional, autorização de ação/ativo e teto obrigatório por organização/tipo.
- Agentes exclusivos e compartilhados mantêm organizações isoladas; falta de espaço preserva pendências não sincronizadas.
- Milhares de ativos e todos os fabricantes atuais permanecem requisitos. Acima de 10.000 é referência de avaliação; vetores de teste não fixam volume inicial, SLA ou teto do produto.
- Matriz inicial x86_64: Ubuntu Server 24.04/26.04 LTS, SERVER/AGENT nativos e SERVER em contêiner Linux; Windows Server 2025 Standard/Datacenter Core/Desktop Experience, ambos nativos; Windows 11 Pro 25H2/26H2, AGENT nativo. ARM64 não incluído, macOS futuro.
- Shell sempre `rtk`; ferramentas sem filtro usam `rtk proxy`; Python Windows usa `-X utf8`.
- Laragon/WSL auxiliam testes. WSL não certifica Ubuntu Server real; Windows desktop não certifica Windows Server; contêiner Linux em Windows não certifica binário Windows.
- Não instalar/executar provas, gerar scaffold ou modificar serviços neste planejamento. Execução requer aprovação do plano correspondente.

## Review Focus

1. Ambiente parcialmente disponível apresentado como homologado: OND-00 registra estados distintos e testa o validador de evidências; OND-07 exige plataformas reais da matriz.
2. Revogação e autorização divergentes entre WEB/CLI/AGENT: OND-01/02/04/06 exercitam requisições concorrentes, isolamento, revogação e atraso offline.
3. Reinício com tempo regressivo ou restauração antiga prolongando autorização: OND-00 prova o mecanismo candidato; OND-04 verifica a máquina de estados; OND-07 exige ensaio real de 30 dias.
4. ACK perdido ou ação remota incerta produzindo perda/duplicação: OND-03/04/05A exercitam cortes de processo/rede em cada fronteira e reconciliação.
5. Expansão de protocolos/UI reduzindo cobertura ou alterando o mockup: OND-01/05/05B mantêm evidências por capacidade/modelo e comparação renderizada; OND-07 rejeita sucesso presumido.

---

## Estado e autorização

Plano elaborado em 13/10/2026 por Gerente Astra/high e aprovado em DEC-043. OND-00 foi parcialmente executada e permanece PARTIAL. DEC-045 aprova OND-01/02 para execução condicionada e libera tarefas independentes de gates abertos. Nenhuma aprovação autoriza publicação, conexão a ativos reais ou instalação em produção.

Este plano mestre fixa a sequência, as fronteiras e os critérios de passagem. O [plano OND-00](2026-10-13-00-fundacoes-homologacao.md) contém tarefas de fundação. Os planos detalhados OND-01/02 estão aprovados condicionalmente e seus gates impedem escolher APIs de bibliotecas, versões e caminhos de código ainda não verificados.

## Fontes, saídas e propriedade

| Área | Fonte única e proprietário durante execução |
|---|---|
| Decisões, arquitetura, rastreabilidade e índices | Coordenador; outros agentes propõem mudanças, sem edição concorrente |
| Planos | Gerente Astra/high; este plano e os detalhados não duplicam o registro de decisões |
| Contratos/crates/migrações centrais | Proprietário SERVER; `Tarantula-SERVER/protocol/`, `Tarantula-SERVER/crates/`, migrações definidas no plano aprovado da onda |
| WEB | Proprietário WEB; `Tarantula-WEB/`, sem regra canônica duplicada |
| AGENT | Proprietário AGENT; `Tarantula-AGENT/`, sem importar implementação administrativa SERVER |
| Provas e evidência OND-00 | Propriedade por tarefa do plano 00; relatórios sanitizados em `docs/desenvolvimento/homologacao/`; runtime ignorado em `.local/homologacao/` |
| Referências visuais e SDDs | Preservadas; são entradas, não arquivos a reescrever em provas |

Nenhum plano de onda poderá atribuir dois escritores ao mesmo arquivo. Alterações transversais de contrato são integradas por um proprietário e revisadas pelos consumidores. Antes de stage/commit, conferir o diff e stage somente os arquivos da tarefa; preservar edições alheias.

## Papéis e execução

| Papel | Modelo e esforço | Atuação |
|---|---|---|
| Gerente | `gpt-6-astra`, `high` | Planos, escolhas materiais, gates e revisão arquitetural |
| Analista Sênior | `gpt-6-sol`, `high` | Compatibilidade, análise, revisão de contratos e segurança |
| Analista Pleno | `gpt-5.6-terra`, `high` | Codificação geral conforme plano aprovado |
| Analista Júnior | `gpt-6-luna`, `high` | Testes, conferências e mudanças pequenas delimitadas |

DEC-032 já autoriza execução delegada por tarefas no escopo aprovado, seguindo os papéis definidos, com implementação e revisão independentes. Não é necessária nova confirmação do método de execução; permanecem os gates de aprovação dos planos, disponibilidade dos modelos e propriedade dos arquivos.

**Disponibilidade:** TERRA não está exposto no catálogo `spawn_agent` observado nesta sessão. Não trocar silenciosamente por outro modelo. Análise/leitura e verificações compatíveis com outros papéis podem avançar quando autorizadas; tarefas de codificação geral aguardam disponibilidade de TERRA ou substituição explicitamente aprovada pelo usuário. Uma configuração gravada não prova disponibilidade nem execução do modelo.

## Sequência, entregáveis e dependências

| Onda | Dependências | Entregável e fronteira de propriedade | Evidência necessária para passagem |
|---|---|---|---|
| OND-00 — Fundações e homologação | Desenho e plano 00 aprovados | Inventário real, laboratório isolado, provas de WEB/transporte/persistência/tempo e relatório de escolhas; nenhum domínio funcional | Versões resolvidas, evidências Windows/Linux separadas, falhas explícitas, decisões materiais aprovadas; [tarefas detalhadas](2026-10-13-00-fundacoes-homologacao.md) |
| OND-01 — Identidade, WEB e cadastro | OND-00 | SERVER: identidade, organizações, autorização e cadastros essenciais; WEB: sessão, adaptação API e shell fiel; contrato compartilhado pelo proprietário SERVER | Mesmo registro pelas interfaces, acesso cruzado recusado, sessão/revogação, concorrência; comparação visual e teclado. Desde aqui a API permite cliente administrativo independente da WEB |
| OND-02 — Sessão e persistência AGENT | OND-00; integração de enrollment/sessão no SERVER depende de OND-01 | SERVER: enrollment e sessão usando a autoridade central; AGENT: identidade, vínculos, spool e persistência por organização. O plano detalhado separa tarefas que podem avançar após seus próprios gates | Certificado inválido/replay recusados, duas organizações isoladas, reconexão e reinício com pendências intactas |
| OND-03 — Backup/status fim a fim | OND-01/02 | SERVER: agenda, jobs, ingestão, referências/objetos e retenção central; AGENT: execução de leitura; WEB: histórico e estados | Coleta manual e agendada, mesma configuração com duas coleções, upload interrompido, ACK perdido, eventos atrasados; proteção/idade/quantidade na retenção |
| OND-04 — Autonomia offline | OND-02/03 | AGENT: novas ocorrências, validade/tempo/cofres, catch-up e limites; SERVER: atribuição, pacotes, reconciliação | SERVER ausente antes de novos slots, reinícios, expiração/tempo incerto, disco cheio, transferência e replay. Iniciar ensaio real de 30 dias depois de estabilizar a versão sob teste |
| OND-05 — Diff e conformidade | OND-03/04 | SERVER: política versionada e avaliação; modelos compartilhados: normalização/sanitização; WEB: diff/explicação | Resultados canônicos distintos, dados insuficientes, regex limitada, raw restaurável preservado e proveniência |
| OND-05A — Restauração/correções | OND-03/05, autorização offline OND-04 | SERVER: decisão/autorização; AGENT: ações tipadas e reconciliação; WEB/CLI: confirmação manual | Manual confirmado, automático autorizado sem confirmação por execução, offline permitido/negado, validade e escrita incerta sem repetição cega; Telnet legado sob opt-in e permissões |
| OND-05B — Terminal/descoberta/topologia | OND-01/02/03 | SERVER: sessões/escopo; AGENT: transporte/observações; WEB: terminal e relações | Sessão revogada/desconectada, entrada não confiável, CIDR indevido bloqueado, endereços sobrepostos isolados e topologia com evidência |
| OND-05C — Exportação Git | OND-01/03 | SERVER: exportação sanitizada/autorizada, fila e destino; WEB/CLI: configuração/status | Destino sintético isolado por organização, falha/reenvio sem invalidar backup, conflito sem force-push, conteúdo e retenção independentes |
| OND-06 — CLI/TUI e operação | OND-01 a OND-05C | SERVER: CLI/TUI completas e migrações/doctor; responsáveis de componentes: pacotes, upgrade e recuperação | Cada operação administrativa nas duas interfaces; WEB parada com login/alterações reais; restauração coordenada sem repetir trabalhos; instaladores e contêiner nas plataformas aprovadas |
| OND-07 — Aceite inicial | Todas as anteriores | Pacote de evidências e lacunas por requisito, plataforma, fabricante/modelo/firmware e capacidade | Falhas, segurança, fidelidade, escala e ensaio real offline completos; aprovação do aceite. Nenhuma lacuna vira funcionalidade validada |

OND-01 e OND-02 podem ter planejamento coordenado após estabilizar os contratos OND-00, com escritores separados. A implementação de enrollment/sessão SERVER em OND-02 consome a autoridade OND-01; tarefas independentes no AGENT só avançam após aprovação e seus gates próprios. OND-05A/B/C podem ter frentes independentes quando seus contratos e dependências estiverem concluídos; não remover os gates cruzados de autorização/identidade. OND-06 completa as interfaces, mas as APIs e testes de independência da WEB nascem em OND-01, sem adiar DEC-033 para o fim.

Telnet, Git, terminal, descoberta, topologia, correções manuais/automáticas e os 30 dias offline integram a primeira versão. A sequência não autoriza um lançamento que os omita. Catálogo de fabricantes/modelos é aberto; simuladores representam comportamentos, não certificam suporte físico universal.

## Gates e roteiro de aprovação

- [x] **G0 — Plano:** aprovados pelo usuário em DEC-043; delegação conforme DEC-032 e fallback Terra→LUNA/high com revisão SOL/high conforme DEC-043.
- [x] **G1 — Ambiente:** T1 confirmou caminhos, privilégios e gate básico WSL em `docs/desenvolvimento/homologacao/00-ambiente.md`. O erro `0x800705aa` foi histórico; Ubuntu 26.04 WSL2 iniciou após evidência atual de recursos. Rust/OCI/serviços Linux permanecem pendentes; nenhuma configuração global foi alterada.
- [ ] **G2 — Fundações:** relatório OND-00 separa PASS/FAIL/BLOCKED/NOT_RUN, comprova as provas executadas e registra escolhas materiais que exigem aprovação. WSL indisponível ou mecanismo temporal não demonstrado impedem declarar OND-00 integralmente concluída.
- [x] **G3 — Planos de produto:** OND-01 e OND-02 detalhadas e aprovadas em DEC-045 para execução condicionada; arquivos registram ownership, testes e gates abertos. A aprovação libera somente tarefas independentes dos gates; G2/decisões materiais continuam aplicáveis. Planos posteriores permanecem por fase.
- [ ] **G4 — Ondas:** revisão do diff, testes pertinentes, rastreabilidade e commit atômico por tarefa; review do conjunto antes de avançar a dependências.
- [ ] **G5 — Aceite:** consolidar evidências de OND-07, registrar pendências reais e obter aprovação. Publicação, redes reais e segredos de produção têm escopo/autorização próprios.

## Laragon, WSL e limites do laboratório

A fonte editável permanece em `C:\Repositórios\Tarantula`; WSL acessa o mesmo diretório montado, inicialmente candidato `/mnt/c/Repositórios/Tarantula`, cuja existência será verificada. Não clonar/copiar um segundo checkout para WSL. Separar `target`, caches e dados Windows/Linux. A prova WEB usa dependências Laragon no lado Windows; não executar npm/Composer Linux sobre seu `node_modules`/`vendor`.

O [inventário canônico](../../desenvolvimento/AMBIENTE-HOMOLOGACAO.md) registra ferramentas e distribuições observadas. O lançamento de `Ubuntu` falhou com `0x800705aa`; a versão Ubuntu não foi confirmada. Não iniciar a máquina Podman para diagnóstico genérico, reiniciar todas as distribuições, executar `unregister` ou alterar `.wslconfig`/Laragon/serviços globais como etapa implícita.

Serviços e dados do laboratório terão nomes e credenciais sintéticos exclusivos, portas de loopback e runtime separado. Nenhuma prova conecta a equipamento, banco ou repositório real. Ferramentas de coleta ou simuladores não podem descobrir redes automaticamente.

## Conclusão e próximos planos

OND-00 entrega o inventário, relatórios reproduzíveis, contratos de fronteira exercitados e lista de versões/decisões resultantes. Não entrega login de produto, cadastro real, coletor operacional ou promessa de durabilidade de 30 dias. Os planos posteriores devem reutilizar seus contratos/evidências, promovendo código de prova somente após revisão e evitando manter duas implementações.

Plano detalhado de fundações: [OND-00](2026-10-13-00-fundacoes-homologacao.md). Planos [OND-01](2026-10-15-01-identidade-web-cadastro.md) e [OND-02](2026-10-15-02-sessao-persistencia-agent.md) estão aprovados para execução condicionada por DEC-045; gates abertos e decisões pendentes seguem obrigatórios. Planos posteriores ainda não existem. Endereço remoto, licença, releases e atualização de Impeccable permanecem nos registros próprios.

## Autorrevisão do plano

- Cobertura: todas as ondas OND-00–07 de REQUISITOS, incluindo 05A/B/C, têm entregável/dependência/evidência; nenhum escopo obrigatório foi removido.
- Granularidade: OND-00 segue PARTIAL; OND-01/02 podem avançar somente em tarefas independentes de gates abertos. Scaffold, dependências e tarefas dependentes exigem passar pelos gates pertinentes.
- Consistência: SERVER permanece autoridade; WEB não recebe domínio próprio; AGENT permanece Rust e multi-organização.
- Review Focus: os cinco riscos têm ondas e tarefas de verificação atribuídas; nenhuma evidência de laboratório foi fabricada.
- Proporção: este arquivo é mapa de execução e gates, não cópia do desenho ou catálogo antecipado de classes.
