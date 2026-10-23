# OND-01/02 — Proposta consolidada de decisões e liberação dos gates

**Estado: PROPOSTA para revisão humana, 20/10/2026. Não é contrato aprovado nem autorização de scaffold.**

Esta consolidação organiza uma revisão agrupada das decisões materiais e das provas necessárias para iniciar as tarefas dependentes das duas ondas. Não escolhe dependências, não preenche parâmetros sem aprovação e não altera os planos ou as decisões existentes. A execução documental independente já está autorizada por DEC-045; não é necessário reaprová-la.

**Resultado pretendido da revisão:** registrar uma única resposta estruturada por blocos, com escolhas, ressalvas e escopo de liberação explícitos. A aprovação de um bloco não transforma uma prova ausente em PASS. Quando faltarem medições para decidir, apresentar primeiro o resultado e as alternativas comparáveis; não exigir que o responsável escolha números sem evidência.

## 1. Fontes, autoridade e estado observado

| Referência | Trechos utilizados |
|---|---|
| [DECISOES](../DECISOES.md) | DEC-012–042/044–075; seção “A resolver antes de implementar os componentes afetados”, especialmente PEN-003/004/007/010/013/014/015/018; seção “Substituição de modelo para execução aprovada por DEC-043” |
| [ARQUITETURA](ARQUITETURA.md) | “Organização do código compartilhado”; “API comum, identidade e isolamento”; “Contratos necessários antes do scaffold”; confiança offline, persistência e consistência |
| [Contrato OND-01](CONTRATO-OND-01.md) | §§2–10: gates, autoridade, identidade, entidades/papéis, operação OP-08, API e decisões pendentes |
| [Proposta OND-02](../desenvolvimento/ond02-contratos.md) | §§2–11: gates, grants, sessão, recibos, chaves, tempo, perguntas materiais e testes |
| [Plano OND-01](../superpowers/plans/2026-10-15-01-identidade-web-cadastro.md) | Gates G0–G4; T1 documental; dependências T2–T8; ownership e verificação |
| [Plano OND-02](../superpowers/plans/2026-10-15-02-sessao-persistencia-agent.md) | Gates G0–G4; T1 documental versus contrato executável; dependências T2–T6; integrador comum |
| [REQUISITOS](../analise/REQUISITOS.md) e [QUALIDADE](../desenvolvimento/QUALIDADE.md) | REQ-002/006–013/016/017/019–023/025/027/032; invariantes, matriz mínima e condição de entrega |
| [Conclusão OND-00](../desenvolvimento/homologacao/06-conclusao.md) | Matriz T1–T8, limites das provas, escolhas pendentes e condição de liberação |
| [AMBIENTE-HOMOLOGACAO](../desenvolvimento/AMBIENTE-HOMOLOGACAO.md) | Papel dos ambientes, fonte única, segregação de recursos e preservação de outros projetos |

O grafo documental foi consultado para localizar conceitos de enrollment, outbox e isolamento organizacional. Seus nós vêm dos SDDs propostos; não aprovam schemas nem substituem as fontes acima. Esta entrega faz conferência documental, sem reexecutar as provas históricas. Estados abaixo são os reportados nos documentos consultados.

Os identificadores de gate são sempre qualificados pela onda: **OND01-G2** não é **OND02-G2**, nem um gate do plano mestre. A numeração B/P abaixo serve somente à organização desta proposta.

## 2. Aprovações existentes — preservar sem nova pergunta

| Bloco já aprovado | Consequência para a revisão |
|---|---|
| DEC-041/045: arquitetura e planos OND-01/02 com execução condicionada | O plano não precisa ser reaprovado integralmente; escolhas materiais e provas ainda abertas continuam bloqueando suas tarefas. |
| DEC-012/023/028/031/034/041/044: Rust, stack WEB, infraestrutura e autoridade | SERVER é autoridade única; WEB e CLI/TUI usam a API comum. PostgreSQL/RLS, NATS JetStream, SQLite e armazenamento local padrão são preservados. S3 é opcional; Git não substitui a cópia canônica. Contratos ficam no SERVER e workspace Cargo na raiz. |
| DEC-059/065/068: primeiro recorte administrativo | Organizações, usuários, vínculos e papéis; login estável e único por instalação, e-mail opcional. Inventário continua na v1, com contrato posterior antes de sua implementação. |
| DEC-060/066/069/072–075: papéis e limites | Quatro papéis fixos, sem criação customizada; acesso global auditado; administrador local gerencia membros/papéis locais sem alterar identidade global nem criar/suspender organização. Operador exige autorização explícita para ações; não configura políticas/automações; correção manual exige confirmação. Inventário segue DEC-075, inclusive permissão separada de exclusão. Leitor não muta. |
| DEC-067/070/071: suspensão e aceite | Suspender organização afeta somente seu escopo; usuário suspenso perde todas as sessões; vínculo revogado afeta a organização correspondente. Trabalho aceito no commit durável do SERVER com recibo/ID continua sob autorização e validade originais, mesmo com entrega ao broker/AGENT pendente. |
| DEC-046–051/055–057: bootstrap e política de senha | Console único, senha mascarada, TOTP antes do commit, segredo mostrado uma vez, reinício descarta credenciais transitórias. Contador persistente: cinco códigos inválidos bloqueiam por 15 minutos; ao expirar, nova janela com contador zerado. Senha mínima de 15 caracteres, suporte a pelo menos 64, frases-senha e bloqueio de senhas comuns/comprometidas; sem composição/troca periódica arbitrárias. |
| DEC-052/054/058/061: perfis aprovados **para prova** | Argon2id parte do piso de 19 MiB, duas iterações e paralelismo um; parâmetros finais dependem de medição e aprovação. TOTP: HMAC-SHA1, seis dígitos, 30 s, janela máxima ±1, antirreplay e tempo confiável; dois autenticadores independentes na homologação. Sessões simultâneas revogáveis individualmente, 15 minutos de inatividade e oito horas absolutas. Não equiparar perfil de prova a mecanismo integrado validado. |
| DEC-053/062/063: lista e recuperação | Lista local assinada em releases; consulta remota opcional por organização, desligada por padrão; quando habilitada e indisponível, cadastro/troca bloqueados até retorno ou desativação administrativa explícita. Recuperação assistida por administrador/console revoga sessões e exige novo TOTP. |
| DEC-064: base administrativa | Cursor, ETag/If-Match, Idempotency-Key, RFC 9457 Problem Details e versão principal explícita. Representações e semântica detalhada ainda precisam ser congeladas. |
| DEC-014/020/021/025/026/030/035/036/041: autonomia, chaves e conservação | Até 30 dias de novas coletas/status; instâncias exclusivas ou compartilhadas com separação por organização; cofres conforme autorização; pendências preservadas sob disco cheio. Tempo desconhecido suspende somente operações dependentes, inclusive leituras; não renova prazo. Durações de credenciais/grants/escrita não derivam dos 30 dias. |
| DEC-018/039/040/042: plataformas e laboratório | Preservar a matriz x86_64 completa. Laragon/WSL e contêiner Linux em Windows são auxiliares, sem homologar Windows Server ou Ubuntu Server nativos. |

As capacidades das demais ondas permanecem obrigatórias na primeira versão: coleta/offline, restauração/correção, terminal, descoberta/topologia, integração Git opcional, Telnet opcional e CLI/TUI completa. Agrupar a revisão não reduz o produto a identidade e spool.

## 3. Mapa dos gates e critérios de liberação

| Gate | Estado documental | Saída necessária | Tarefas afetadas |
|---|---|---|---|
| OND01-G0 | Satisfeito por DEC-045 | Preservar escopo condicionado | Todas |
| OND01-G1 | OND-00 PARTIAL | Identificar prova pertinente a cada tarefa e sua limitação; resolver dependência temporal quando aplicável | T2–T8 conforme mecanismo |
| OND01-G2 | Aberto/bloqueante | Contrato administrativo completo no recorte autorizado, decisões registradas e condições de prova definidas; B1–B4 e fronteira B5 | T2–T8; OP-08 depende também de OND-02 |
| OND01-G3 | Aberto/bloqueante | Versões, features, executor de migração e integração comprovados/aprovados, com manifests exatos | Scaffold SERVER/WEB, tipos e implementação dependente |
| OND01-G4 | Aberto/bloqueante para WEB dependente | Distribuição/licenças das fontes e lifecycle FlyonUI resolvidos; evidência renderizada correspondente | T7 e aceite visual/integrado |
| OND02-G0 | Satisfeito por DEC-045; alinhamento continua obrigatório | Consumidores e integrador comum alinhados com OND-01 | Integração |
| OND02-G1 | Aberto/bloqueante | Contratos, limites e dependências aprovados após prova; B5–B8 | Parte executável T1 e T2–T6 |
| OND02-G2 | Aberto/bloqueante | PKI, prova de posse, emissão/rotação/recuperação e backend real de chaves com contrato e prova | T1–T6 conforme operação |
| OND02-G3 | BLOCKED para operações temporais | Bootstrap confiável, âncora protegida, resistência a replay/estado antigo, rotação e prova entre reinícios/plataformas | Enrollment, sessão, acesso ao conteúdo e reconexão dependentes de validade |
| OND02-G4 | PARTIAL | Evidência por ambiente e autorização de laboratório dedicado quando houver reboot; não substituir matriz por auxiliares | Provas e aceite da onda |

**PROPOSTA de critério de passagem:** registrar separadamente (a) decisão humana tomada, (b) mecanismo comprovado no escopo necessário para iniciar código, (c) implementação/testes de produto e (d) aceite final. Testes que só existem após implementar T2–T8/T6 não devem ser exigidos como se já pudessem passar antes do código; seus cenários precisam estar definidos e continuam gates de conclusão. Isso não dispensa as provas prévias expressamente exigidas por DEC-052/054 e pelos gates de tempo, chaves e dependências.

Fontes: planos OND-01 “Gates anteriores à execução dependente”/T2–T8; OND-02 “Evidência disponível e gates”/T1–T6; contrato OND-01 §§2/9/11.

## 4. Pacote único de decisões humanas pendentes

**Todas as direções abaixo são PROPOSTAS.** Não selecionam valores, bibliotecas ou alternativas. A saída de cada bloco deve permitir atualizar o contrato canônico, sem pedir novamente escolhas já registradas em DECISOES.

| Bloco / fonte | Decisão material ainda necessária | Proposta de apresentação agrupada, alternativas e risco |
|---|---|---|
| **B1 — Identidade, entidades e autorização.** DEC-059/060/065–075; contrato OND-01 §§6/10 | Campos/tipos/estados, unicidade organizacional, normalização do login, cardinalidade e ciclo de vínculos, convite/aceite se adotado; matriz por recurso/operação/escopo; concessão/revogação de papel global; auditoria, retenção e concorrência | **PROPOSTA:** apresentar uma matriz completa do primeiro recorte, acompanhada do dicionário de dados e negativos. Comparar login sensível a caixa versus forma normalizada; vínculo direto versus fluxo de convite somente se necessário; papel único versus composição de papéis quando aplicável. Cada opção deve explicar colisões, recuperação e efeitos nas autorizações. Não ampliar poderes locais, criar papel customizado ou inferir grant por botão da UI. Tratar integração/agentes explicitamente: essa família ainda está TBD na matriz. |
| **B2 — Bootstrap, autenticação e recuperação.** DEC-046–063; contrato OND-01 §§4/10 | Autorização do reset, caminho sem outro administrador, proteção transitória/rotação de segredos, reconfiguração TOTP; lista local (origem, formato, assinatura, atualização/rotação); parâmetros finais Argon2id e limites de verificação; rate limits ainda não definidos | **PROPOSTA:** revisar um procedimento completo de criação, falha, bloqueio, recuperação e troca de fator. Para ausência de administrador, comparar procedimento de emergência verificável no console com recuperação apoiada em material de recuperação previamente custodiado, sem aprovar nenhum mecanismo neste arquivo. Ambos precisam evitar apropriação de conta por mero acesso à WEB; console por si não define autorização. Comparar perfis Argon2id medidos e limites PHC antes de selecionar; custo excessivo permite negação de serviço, custo insuficiente fragiliza proteção. Não reabrir cinco tentativas/15 minutos nem reduzir a política de senha. |
| **B3 — Sessões de usuário e fronteira WEB.** DEC-034/061/062/067; arquitetura “API comum”; contrato OND-01 §§4/10 | Representação/token opaco, persistência, renovação/rotação, revogação concorrente e dependência temporal; cookie (nome/atributos/escopo/duração), CSRF, armazenamento WEB restrito, TLS/identidade de serviço | **PROPOSTA:** apresentar o fluxo navegador → WEB → SERVER e cliente independente → SERVER, com uma tabela de segredos, custódia, expiração e falha. Comparar opções compatíveis de persistência/rotação e autenticação de serviço após prova. Riscos: fixação de sessão, replay, segredo em props/logs, revogação atrasada e serviço inventando operador. Nenhuma alternativa pode duplicar autoridade PHP ou alterar 15 min/8 h/sessões simultâneas aprovados para prova. |
| **B4 — API, persistência e confirmação.** DEC-034/041/064/070/071; contrato OND-01 §§5/6/8 | Métodos/caminhos, requests/responses, tipos comuns, erros/status/retry; versão concreta; cursor/filtros/ordenação/limites; ETag; operações idempotentes, hash, retenção e concorrência em andamento; esquema central/auditoria/outbox e executor | **PROPOSTA:** revisar em conjunto o catálogo OP-01–OP-08 aplicável, dicionário e tabela de conflitos. Avaliar as propostas existentes de `/api/v1`, cursor opaco por chave sem snapshot e ETag forte; continuam não aprovadas. Comparar paginação de dados atuais com snapshot se houver necessidade demonstrada, explicitando custo e consistência. Revisar retenção idempotente e resposta perdida para impedir efeito duplicado ou falso fracasso depois de commit. Executor só é selecionado por B8/P3. |
| **B5 — Grant, PKI e vínculo AGENT.** PEN-004/013; contrato OND-01 §7/OP-08; proposta OND-02 §§5/10 | Permissão administrativa, destinatário/escopo, validade e entrega/proteção do grant; prova de posse, emissor/CA e confiança inicial; consumo/emissão, falhas intermediárias, recuperação de resposta perdida; revogação antes/durante/depois do consumo; certificado perdido/vencido, rotação e recuperação | **PROPOSTA:** revisar uma única máquina de estados semântica com matriz de falhas e responsabilidades. Comparar entrega controlada versus mediação autenticada; mecanismo do emissor versus desafio autenticado compatível; reconciliação automática demonstrável versus intervenção administrativa quando a equivalência não puder ser provada. Riscos: grant roubado, segunda identidade, perda de resposta e confusão entre revogar grant, certificado, vínculo e sessão. Não presumir transação atômica com emissor externo. Durações continuam sem valor; CA separada segue PEN-013. |
| **B6 — Sessão AGENT e contrato compartilhado.** Proposta OND-02 §§4/6/10; plano OND-02 T1–T3 | Política para a mesma identidade conectada simultaneamente; epoch/revisão, IDs de boot/evento, negociação de versão/capacidade, mensagens/campos/erros; heartbeat, timeout, backoff, payload e concorrência | **PROPOSTA:** comparar rejeitar a conexão concorrente com substituir a anterior por controle central auditado; detalhar corridas e recuperação em cada alternativa. Esta política não é a de sessões humanas de DEC-061. Congelar representações e testes de compatibilidade em conjunto com B4. Medir limites antes de atribuir valores. Duplicidade detectada não prova proteção contra clonagem integral; reconexão não gera novo evento nem renova prazo. |
| **B7 — Chaves, armazenamento e tempo.** DEC-021/025/026/030/035/036/041; PEN-003/004/013/018; proposta OND-02 §§7–10 | Backend/algoritmos/custódia por SO, recuperação/backup/rotação e falha externa; referência temporal/bootstrap/âncora e condições de hardware; fronteiras duráveis de arquivo/banco/recibo; cotas/reserva/retomada, retenção de dados locais já confirmados e reconciliação de histórico revogado | **PROPOSTA:** apresentar conjuntamente ameaça, dependências temporais e matriz de capacidades por plataforma. Comparar mecanismos dos SOs/provedores autorizados; referência autenticada independente versus mecanismo local protegido conforme arquitetura, após prova. Para dados já confirmados, comparar prazo/quantidade/combinação com custo de espaço e recuperação; enquanto não decidido, não apagar. Riscos: perda de chave, restauração de estado antigo, chave junto do backup e falso ACK. Preservar spool não concede decifração/leitura operacional com validade desconhecida. Cofre externo exclusivo não admite cópia/fallback local implícitos. |
| **B8 — Dependências, WEB e ambiente de execução.** OND01-G3/G4, OND02-G1/G4; PEN-010/015; DEC-031/039/040/042 | Versões/features e transitivas, origem/licença/notices/API; executor SQL, drivers e bibliotecas de transporte/criptografia; manifests exatos; fontes/distribuição; lifecycle FlyonUI; plataformas disponíveis para provas; modelo de codificação disponível | **PROPOSTA:** apresentar uma matriz de candidatos já existentes e lacunas, com evidências e razões de eventual alternativa; aprovar promoção individual ao produto somente após prova. Comparar mecanismos de hospedagem local licenciada das fontes preservando a referência e estratégias de lifecycle comprováveis; não redesenhar ou trocar stack. Se Terra não estiver disponível, incluir na mesma revisão uma substituição explicitamente autorizada para OND-01/02 e seu revisor: DEC-043 só cobre OND-00. Não presumir fallback nem instalar produto para produzir uma escolha aparente. |

**Limite do pacote:** B1 inclui os direitos básicos já aprovados de inventário apenas como invariante. Campos/ciclo de vida, exclusão e operações reais de inventário requerem contrato posterior antes de implementação (DEC-059/075). Não bloquear o primeiro recorte por esse contrato se ele não for consumido. O mesmo vale para OP-08: contrato OND-01 §9 permite aceitar outras operações independentes enquanto enrollment permanece condicionado.

## 5. Provas técnicas pendentes — não confundir com votação humana

Os relatórios auxiliares registram avanços, mas nenhum deles seleciona produção. **PROPOSTA:** anexar à revisão de B1–B8 uma ficha por prova com ambiente, versão/features, comando, resultado, assertions, evidência sanitizada, limites, revisão independente e gate/tarefa que poderá liberar.

| Prova | Evidência documental existente | Lacuna e resultado necessário | Liberação limitada |
|---|---|---|---|
| **P1 — Argon2id e política de senha** | Caracterização parcial Windows 11 e Debian em contêiner; vetores/PHC e medições auxiliares | Medir na matriz SERVER conforme DEC-052; revisar notices, `zeroize`, limites antes de verificar PHC e custo concorrente; aprovar versão/perfil finais. Lista assinada e consulta remota precisam de formato/rotação e negativos de indisponibilidade | B2/OND01-G3 para autenticação; não homologa sessão/TOTP |
| **P2 — TOTP, bootstrap e recuperação** | Vetores/fixture e guarda SQLite descartável passaram prova focal; interoperabilidade real não executada | Dois autenticadores independentes conforme DEC-058, segredo descartável e tempo confiável; replay durável e concorrência, reinício, falha antes do commit, bloqueio persistente e nova janela, recuperação e novo fator. Distinguir prova prévia do candidato dos futuros testes integrados de produto | B2/OND01-G2/G3; não fechar gate temporal por relógio local |
| **P3 — Banco, isolamento e migração** | T5 auxilia PostgreSQL/RLS/outbox/SQLite; credencial de laboratório ainda não prova runtime real sem bypass | Executor com checksum/bloqueio/recuperação; runtime não proprietário/superusuário/BYPASSRLS, contexto ausente/pool/rollback/FK cruzada e auditoria append-only; domínio/auditoria/outbox e falha de broker preservando commit. Contratos e candidato precisam de prova prévia; testes reais do domínio continuam T3/T5 | B4/B8; OND01-T3 e dependência central OND02-T2 |
| **P4 — PKI/enrollment e revogação** | T4 é prova auxiliar de transporte; não implementa PKI/enrollment de produto | Provar confiança inicial, posse, emissão/falha/resposta perdida, consumo concorrente único, revogação/certificado inválido ou expirado, rotação/recuperação; operações administrativas reutilizam autoridade OND-01 | B5/OND02-G1/G2; integração só após módulos centrais |
| **P5 — Tempo confiável** | T7 PARTIAL; DEC-036 BLOCKED. Prova NTS auxiliar e check Windows não equivalem a runtime Windows/âncora entre boots | Bootstrap com tempo não confiável; runtime dos candidatos Windows/Linux; âncora protegida contra replay/estado antigo, rotação e retomada após reinício/reboot. Expiração/tempo desconhecido distintos; nenhum prazo renovado, nenhuma leitura dependente concedida | B3/B5/B7 e gates temporais pertinentes; só escopo efetivamente provado |
| **P6 — Chaves, isolamento local e spool** | Fake de cofre e persistência auxiliar não validam backend sensível | Backend real aprovado por SO: recuperação autorizada, cópia sem chave recusada, separação A/B, symlink/junction/troca de caminho; falhas de arquivo/fsync/rename/banco e disco cheio; recibo errado/repetido e resposta perdida. Provas de mecanismo precedem uso sensível; T4–T6 verificam implementação real | OND02-G2/G4 e T4–T6; receptor sintético não libera ingestão OND-03 |
| **P7 — WEB, fontes e lifecycle** | T6 tem microprova cross-page e revisão; segue PARTIAL | Distribuição/licenças de fontes no produto, lifecycle/teardown/retenção do observer e navegação/foco/teclado; posteriormente comparação do shell real com desktop/mobile, temas e densidades da referência. Sessão/CSRF/canal real conforme B3 | OND01-G3/G4; microtela não é aceite visual do dashboard |
| **P8 — Carga, plataformas e ambiente** | Laragon, WSL, contêineres e pacotes sintéticos possuem escopos limitados | Perfil acordado de carga/recursos para parametrizar limites; disponibilidade das combinações DEC-040 necessárias a cada prova; reboot apenas em VM/máquina dedicada autorizada. Separar processo, reboot e perda de energia; pacotes reais e ensaio de 30 dias ficam nas ondas correspondentes | Somente tarefas comprovadas; não declara capacidade, plataforma ou v1 homologadas |

Fontes por prova: [conclusão OND-00](../desenvolvimento/homologacao/06-conclusao.md), [T4 transporte](../desenvolvimento/homologacao/02-transporte.md), [T5 persistência](../desenvolvimento/homologacao/03-persistencia.md), [T6 WEB](../desenvolvimento/homologacao/04-web.md), [T7 confiança](../desenvolvimento/homologacao/05-confianca.md); matrizes futuras em contrato OND-01 §9 e proposta OND-02 §11.

Não exigir S3, repositório Git remoto, hardware real de todos os fabricantes ou execução completa de 30 dias para iniciar identidade administrativa independente. Esses itens conservam seus gates próprios. Do mesmo modo, não marcar a onda concluída apenas porque seu primeiro módulo passou testes.

## 6. Dependências bloqueantes e sequência proposta

| Entrega futura | Dependência que deve estar satisfeita | O que não pode ser usado como atalho |
|---|---|---|
| OND01-T2: OpenAPI, tipos e entrada SERVER | T1/contrato correspondente aprovado, OND01-G2/G3 e prova aplicável G1 | Scaffold genérico, defaults de framework ou `ProbeEnvelope` como contrato |
| OND01-T3: persistência central | T2 e schema/executor/credenciais aprovados | `SET ROLE` a partir de superusuário como única prova de isolamento |
| OND01-T4/T5: identidade e primeiro cadastro | T3, B1–B4, dependências aprovadas e gate temporal necessário | Autenticação fictícia, permissões permissivas temporárias ou relógio simulado como prova final |
| OND01-T6/T7/T8: adaptador WEB, shell e continuidade | T4/T5, B3/B8; G4 para shell/aceite; contratos sem WEB exercitados | PHP como autoridade, sucesso apenas enfileirado ou build como fidelidade |
| OND02-T1 executável | B4–B8, OND02-G1/G2 e tipos comuns aprovados/alinhados | `.proto` ou crate criada enquanto a parte documental ainda tem escolhas materiais abertas |
| OND02-T2/T3: enrollment e sessão | T1, autoridade/migrações OND-01, G1/G2 e G3 aplicável | Cadastro, autorização ou executor central alternativo no AGENT/OND-02 |
| OND02-T4/T5: armazenamento e spool | T1, chaves/backend reais e política aplicável; T4 antes de T5 | Fake como cofre de produto; descartar pendências; leitura operacional sob validade desconhecida |
| OND02-T6: recuperação integrada | T3 + T5; G2/G3/G4 pertinentes | Receptor sintético como ingestão real; restart de processo como reboot; spool como autonomia completa |

**PROPOSTA de execução após liberação:** avançar uma onda por entregas testáveis, mantendo ownership dos planos. O integrador SERVER é o único escritor dos manifests e módulos comuns; OND-01 conserva a OpenAPI e OND-02 propõe a semântica de grants. Conferir sequência real antes de integrar migrações; não renumerar migração aplicada. T2/T4 da OND-02 só podem ser paralelas depois dos próprios gates e sem escritores concorrentes.

A revisão agrupada pode liberar tarefas independentes e conservar bloqueios específicos, mas não deve rebatizar o conjunto como “onda completa” antes de cumprir seus critérios de aceite. Se for necessário alterar sequência/escopo do plano para uma entrega parcial, apresentar o ajuste explicitamente; não fazê-lo por inferência.

## 7. Trabalho independente que pode avançar

| Atividade | Limite de autorização e saída útil |
|---|---|
| Completar matrizes documentais B1–B8, fluxos, alternativas e critérios negativos | Autorização documental DEC-045; tudo ainda não escolhido marcado PROPOSTA, sem valores/defaults silenciosos |
| Inventariar/revisar evidências existentes, licenças/notices e lacunas por plataforma | Leitura e análise; não promover locks, instalar dependência de produto ou declarar execução histórica a partir de hash |
| Preparar planos de prova e fixtures sanitizadas descritas em documento | Não criar protocolo/scaffold do produto; uma prova executável futura exige conferir escopo/autorização do plano e ambiente correspondente |
| Conferir consistência entre contratos, requisitos, ownership e pontos de integração | Uma só OpenAPI, um `.proto` futuro, tipos comuns e integrador serial; não editar código dependente |
| Preparar pacote de laboratório/reboot e perfil de carga para revisão | Identificar recursos, impactos e reversão antes de pedir ação consequente; não reiniciar host/WSL, alterar relógio global ou conectar rede real |
| Preparar a revisão conjunta e o registro por decisão | Reutilizar DEC-046–075; registrar quais provas faltam e quem pode executá-las, evitando novas perguntas sobre itens já respondidos |

Provas auxiliares já autorizadas pelo plano OND-00 podem continuar dentro de seus limites e ownership, após verificar o estado atual do ambiente. Isso não é autorização genérica para executar qualquer prova nova ou instalar dependências de produto. Nesta entrega, somente este documento foi criado.

## 8. Roteiro de uma única revisão agrupada

**PROPOSTA de processo, não decisão aprovada:**

1. O Gerente consolida B1–B8 em um pacote concreto com alternativas, riscos, parâmetros sustentados por medições e anexos P1–P8. Enquanto faltar informação material, o bloco é identificado como incompleto; “aprovar tudo” não preenche TBD.
2. O Analista Sênior revisa coerência com DECISOES, isolamento, durabilidade, negativos e dependências. Achados documentais são corrigidos antes de interromper o responsável. Revisão de IA não aprova arquitetura/produto.
3. O responsável revisa uma única tabela agrupada: **bloco; alternativa/detalhe escolhido; valor quando aplicável; evidência aceita e seu limite; tarefas liberadas; pendências; ressalvas**. É possível aprovar alguns blocos e conservar outros bloqueados na mesma resposta.
4. O coordenador registra as respostas em DECISOES com pergunta/resposta/data, incorpora apenas escolhas aprovadas aos contratos/planos e verifica o fechamento por tarefa. Esta proposta, sozinha, não altera nenhum desses registros.
5. Com contratos completos, dependências aprovadas e provas prévias satisfeitas, executar as tarefas liberadas conforme os papéis. Interromper novamente apenas por escolha material nova, contradição, falha de prova que exija mudar a solução ou ação fora do escopo autorizado; continuar atividades independentes.
6. Ao concluir cada onda, apresentar evidências, diferenças frente ao plano e limitações para revisão independente e humana já previstas. A preferência por poucas interrupções não elimina esses aceites.

### Checklist de liberação a preencher pelo coordenador

- [ ] B1–B8 têm decisões aplicáveis explícitas, ou bloqueio delimitado que não é dependência da tarefa liberada.
- [ ] Não há valores materiais inventados: perfil Argon2id final, TTLs, rate limits, cotas, timeouts, limites de API e retenções têm origem aprovada.
- [ ] P1–P8 distinguem prova prévia de mecanismo, teste futuro de produto e homologação final; cada PASS tem ambiente/evidência correspondente.
- [ ] Dependências/features/manifests, executor, licenças e contratos únicos foram aprovados para o escopo liberado.
- [ ] Tempo, PKI, segredos, revogação, isolamento e confirmação durável têm negativos definidos e provas prévias pertinentes.
- [ ] Gates de cada onda estão identificados sem confusão de numeração; OND-00 não foi promovida implicitamente de PARTIAL.
- [ ] Ownership, integrador serial, modelos disponíveis e revisão seguem AGENTS.md; eventual fallback para OND-01/02 tem autorização própria.
- [ ] A liberação não inclui produção, publicação, redes/ativos reais nem reinício de ambiente compartilhado.

**Situação ao fim desta proposta:** somente a consolidação documental está pronta para revisão. G2/G3 da OND-01 e G1/G2/G3 pertinentes da OND-02 continuam abertos; nenhum código ou scaffold foi liberado por este arquivo.
