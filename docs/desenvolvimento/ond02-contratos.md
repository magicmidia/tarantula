# OND-02 — Contratos de enrollment, sessão e persistência AGENT

**Estado em 20/10/2026:** o `.proto`, o crate de contratos, identidade da sessão mTLS, início do stream e ingestão durável dos eventos de até 64 KiB estão implementados parcialmente. Isso não fecha G1–G4, OND-02, OND-00 ou T7/DEC-036. As seções 2–13 abaixo preservam a proposta-base de 15/10 como histórico de planejamento; quando dizem `TBD` ou descrevem arquivos como futuros, prevalecem o protocolo atual e as decisões/atualizações posteriores deste documento.

**Nota histórica:** `TBD` nas seções da proposta-base significa que o item ainda não estava especificado em 15/10/2026. O contrato implementado está em `Tarantula-SERVER/protocol/agent_session.proto`; decisões posteriores em `DECISOES.md` e as atualizações deste documento definem o estado atual.

**Atualização de 20/10/2026 — grants administrativos (DEC-089):** a API do SERVER oferece emissão, listagem sem segredo e revogação de grants por organização. O segredo de 256 bits é armazenado somente como SHA-256, retornado uma vez e tem TTL padrão de 30 minutos (limites: 60 segundos a 24 horas). Repetição idempotente devolve metadados e token nulo; se a resposta inicial se perder, revogar e emitir novo grant. Administrador global e Administrador da organização podem gerenciar grants no escopo permitido; outras funções não podem. A WEB oferece essa gestão e exibe o segredo somente uma vez. A migração 0023 e a integração API foram exercitadas em PostgreSQL 18.6 descartável; `agent_enrollment` passou. Esta fatia **não** implementa consumo, prova de posse, certificado, vínculo do AGENT ou integração com emissor/PKI, e não fecha G1–G4 nem OND-02.

**Correção de segurança e escala (21/10/2026):** a revisão encontrou que o primeiro desenho confiava em GUCs alteráveis pelo papel runtime e que a listagem retornava todo o histórico. As funções agora conferem as GUCs com sessão persistida vigente, a policy da tabela de sessões exige `current_user = tarantula_runtime`, e as tabelas de grants aplicam RLS com `FORCE ROW LEVEL SECURITY`; a listagem usa cursor keyset (padrão 50, máximo 100). Na WEB, o token cifrado na sessão é entregue uma vez pelo flash efêmero do Inertia, fora das props persistidas no histórico; a mesma chave idempotente é retida em `sessionStorage` durante retries. A migration revisada, as integrações PostgreSQL de identidade/enrollment e a suíte WEB passaram; consulte [STATUS-IMPLEMENTACAO](../STATUS-IMPLEMENTACAO.md) para escopo e limitações.

## 1. Fontes e escopo

Fontes: [DECISOES](../DECISOES.md), [ARQUITETURA](../arquitetura/ARQUITETURA.md), [REQUISITOS](../analise/REQUISITOS.md), [QUALIDADE](QUALIDADE.md), [plano OND-02](../superpowers/plans/2026-10-15-02-sessao-persistencia-agent.md), [plano OND-01](../superpowers/plans/2026-10-15-01-identidade-web-cadastro.md), [proposta de contrato OND-01](../arquitetura/CONTRATO-OND-01.md), [T7 temporal](homologacao/05-confianca.md) e [conclusão OND-00](homologacao/06-conclusao.md).

OND-02 prepara enrollment controlado, sessão autenticada, persistência organizacional e recuperação de pendências. Agendamento/coleta e ingestão/artefatos reais permanecem OND-03/04; os 30 dias de novas coletas/status offline exigem o ensaio real da OND-07. Spool recuperado, compilação ou microprova de transporte não demonstram autonomia completa, cofre real ou plataforma homologada.

## 2. Gates locais e dependências

| Gate local OND-02 | Situação e condição preservada |
|---|---|
| G0 — plano e integração | **Satisfeito por DEC-045** para execução condicionada. Somente trabalho independente dos gates pode avançar; alinhamento com OND-01 continua obrigatório antes da integração dependente. |
| G1 — bibliotecas/contratos | **ABERTO/BLOQUEANTE.** Aprovar contratos, parâmetros e dependências após provas. T4/T5 de OND-00 são evidências auxiliares, sem selecionar versões nem comprovar enrollment ou login runtime sem bypass. |
| G2 — chaves/PKI | **ABERTO/BLOQUEANTE.** PEN-004/013: emissão, prova de posse, proteção por SO, recuperação/rotação, permissões e enrollment precisam de contrato revisado e prova. Fake de cofre não libera dados sensíveis. |
| G3 — tempo | **BLOCKED** para operações dependentes. Faltam bootstrap seguro, proteção da âncora/replay entre reinícios, rotação e runtime Windows. `TimeGuard` intra-instância não comprova confiança entre boots. |
| G4 — ambiente/evidências | **PARTIAL.** Manter os recibos e limitações da OND-00. Reboot exige máquina/VM dedicada autorizada; Laragon/WSL e contêiner Linux em Windows não substituem os SOs da matriz. |

Esses identificadores não são os gates da OND-01 ou do plano mestre. A fronteira administrativa de grants depende também dos gates pertinentes da OND-01. Nenhum TBD é preenchido por analogia com provas, bibliotecas instaladas, valores do SDD ou 30 dias offline.

## 3. Autoridade, fontes únicas e ownership

| Responsabilidade | Limite e entrega proposta |
|---|---|
| Autoridade SERVER Rust | Mantém identidade de AGENT, vínculos, autorização atual, sessões, persistência central e auditoria/outbox. Não criar cadastro ou executor de migrações paralelo. |
| OND-01 | Fornece organizações, identidade/autorização administrativa, transações e migrações centrais; mantém `Tarantula-SERVER/protocol/admin.openapi.yaml` e contratos comuns. A proposta OND-01 ainda contém TBDs não aprovados. |
| OND-02 | Define semântica de grants/enrollment, vínculos/sessões AGENT e contrato gRPC em `Tarantula-SERVER/protocol/agent_session.proto`, somente após gates. Submete emissão/revogação administrativa ao owner OpenAPI OND-01. |
| Integrador SERVER único | Integra serialmente manifests e módulos compartilhados das duas ondas conforme os planos. OND-01 precede migrações OND-02; conferir sequência real, sem renumerar migração já aplicada. |
| AGENT | Inicia canal gRPC/mTLS e mantém SQLite, artefatos e chaves separados por organização. Não recebe autoridade administrativa geral nem credenciais gerais de broker/armazenamento. |

O futuro `.proto` é fonte única do protocolo AGENT; a OpenAPI administrativa continua única na OND-01. Não duplicar a operação de grant no protocolo AGENT como autoridade alternativa. A localização de contratos/crates no SERVER e o workspace Cargo na raiz seguem DEC-028/041; a aprovação desta organização não materializa o scaffold.

## 4. Vocabulário semântico proposto

| Conceito do plano | Significado a preservar | Definição concreta pendente |
|---|---|---|
| `OrganizationId` | Referência ao tipo comum fornecido pela OND-01; não será redefinido pela OND-02. Declarar organização não autentica nem autoriza. | Representação/validação e disponibilidade do fornecedor: TBD, alinhadas com OND-01 |
| `AgentId` | Identidade do AGENT distinta dos seus vínculos organizacionais | Origem, representação e ciclo de identidade: TBD |
| `BindingRevision` | Revisão do vínculo autorizativo usado para detectar contexto obsoleto | Representação e regras de concorrência: TBD |
| `SessionEpoch` | Contexto central de sessão que permite recusar sessão obsoleta | Emissão/persistência, comparação e política de concorrência: TBD; não revoga instantaneamente AGENT offline |
| `BootId` | Proveniência de uma execução do AGENT; não prova tempo confiável | Geração, persistência e uso no contrato: TBD; eventos antigos conservam a origem |
| `EventId` | Identidade estável da pendência através de replay/reconexão | Representação e domínio de unicidade: TBD; não gerar nova identidade para retry |
| `OrganizationBinding` | Associação autorizada entre identidade AGENT e organização | Campos, revisão, validade, assinatura e permissões: TBD |

Tipos já fornecidos pela OND-01 serão reutilizados, sem aliases incompatíveis ou segunda fonte editável. Vínculos e contextos autorizados só podem nascer após validação da autoridade; não são booleanos ou objetos arbitrários aceitos do payload. Este vocabulário não declara que os tipos já existem em código.

## 5. Grant, prova de posse e enrollment

**Contrato executável em 21/10/2026 (DEC-091):** o operador instala no AGENT um certificado de cliente emitido por uma CA confiada pelo SERVER (`TARANTULA_AGENT_CLIENT_CA`) e fornece o grant ao runtime uma vez. O handshake mTLS comprova posse da chave privada e valida a cadeia; o SERVER não assina certificados nem recebe a chave privada. O campo opcional `AgentHello.enrollment_token` transporta o segredo apenas no canal TLS. O SERVER exige exatamente uma organização no primeiro vínculo, valida o protocolo/ID/boot antes do commit e chama `consume_agent_enrollment_grant`: identidade, fingerprint leaf SHA-256 e vínculo são criados em uma transação. O banco guarda o hash do grant e associa o consumo ao mesmo ID e fingerprint. Repetição do mesmo token/certificado/ID/organização recupera o vínculo após resposta perdida; divergência é recusada. O runtime do AGENT mantém o segredo em memória zeroizável até aceitar a sessão; não grava o grant no spool.

**Evidência em 21/10/2026:** `agent_enrollment` passou com role `tarantula_runtime` sem superusuário (consumo, retry idempotente, fingerprint divergente, organização divergente, RLS/listagem e revogação). `server_mtls_e2e` passou após aplicar migrations 0001–0024 desde base vazia em PostgreSQL 18.6: o certificado cliente gerado para teste apresentou o token no primeiro hello; o handler criou identidade/vínculo e aceitou a sincronização de evento; certificado confiável sem registro e sem grant continuou recusado. Certificados, chave, evento e ativo são sintéticos e ficam em loopback/diretório temporário.

**Revogação T3 em 21/10/2026:** mantendo um stream mTLS aberto, o teste revoga o vínculo e confirma que o próximo evento recebe `BINDING_REVOKED`, não ganha recibo e permanece no spool. Em seguida incrementa o epoch sem derrubar o certificado: o próximo heartbeat no stream aberto encerra a sessão por epoch obsoleto. Após revogar a identidade, um handshake novo com aquele certificado também é recusado. Isso verifica a revogação central no próximo frame; não autoriza credencial offline expirada, não depende de cache, e não prova revogação enquanto o AGENT está sem comunicação.

Limites que continuam abertos em G2: emissão/instalação assistida e cross-platform da chave/certificado, rotação/revogação do fingerprint, política de expiração e recuperação de identidade, atualização de trust roots e evidência nas plataformas da matriz. A prova de consumo e retry agora está coberta no PostgreSQL e no handshake local; isso não fecha G2 nem homologa Linux/Windows da matriz.

### Ciclo semântico proposto

| Momento | Invariante exigida pelo plano | Questões a congelar antes de implementar |
|---|---|---|
| Emissão administrativa | Administrador autorizado solicita grant na API comum; domínio, auditoria e outbox usam transação central | Permissão, escopo, destinatário, validade, entrega/proteção e limites: TBD |
| Apresentação pelo AGENT | Grant não substitui prova de posse da chave; organização declarada não concede vínculo | Bootstrap autenticado, prova de posse, vinculação da solicitação à chave e dados autorizados: TBD |
| Consumo | Uso único, mesmo sob corrida; emissão de identidade e vínculo respeita autoridade atual | Coordenação do consumo com emissor/PKI, estado intermediário e ponto de confirmação: TBD |
| Resposta perdida | Repetição da mesma solicitação autenticada recupera o mesmo enrollment; não cria segunda identidade | Prova de equivalência, recuperação segura da resposta e persistência necessária: TBD |
| Chave/conteúdo divergente | Recusar reaproveitamento do grant por outra chave/conteúdo | Representação da correlação e erro seguro: TBD |
| Revogação ou expiração | Grant revogado/expirado não autoriza novo consumo; restart/replay não renova prazo | Corridas com consumo/emissão, efeito após consumo e recuperação operacional: TBD |
| Certificado perdido/vencido | Recuperação autorizada, sem desativar TLS ou reutilizar grant como permissão genérica | Procedimento de recuperação/rotação e efeitos nos vínculos/sessões: TBD |

Os momentos da tabela não são enums ou estados de banco aprovados. Grant, certificado, vínculo, sessão e autorização de operação têm finalidades distintas. Revogar um grant não deve ser apresentado como revogação automaticamente equivalente de todos os demais objetos; a relação exata após consumo exige decisão. Certificado válido não autoriza qualquer organização.

### Falhas e recuperação

O contrato deve distinguir falha antes do consumo, consumo/emissão em andamento e resultado já confirmado cuja resposta se perdeu. Falha do emissor não pode produzir falso sucesso, consumo reutilizável por outra chave ou segunda identidade em retry. A transação local não deve ser descrita como atomicidade automática com um emissor externo; fronteiras, persistência intermediária e reconciliação permanecem TBD/G1/G2.

Não liberar segredos antes do vínculo autorizado. Respostas, logs, auditoria e evidências não expõem grant secreto, chave privada ou credencial. Retenção do material necessário à recuperação, possibilidade de reapresentar resultado e comportamento quando a recuperação segura não for possível precisam de decisão explícita; não adotar emissão cega como fallback.

## 6. Sessão, vínculo atual e evolução do protocolo

O AGENT inicia a sessão bidirecional gRPC/mTLS. A identidade do peer vem da validação de transporte; `SessionHello` é uma proposta de negociação, não uma prova de identidade por campos declarados. `SessionAccepted` só pode refletir versão, capacidades e escopo efetivamente aceitos pelo SERVER.

- Validar certificado e vínculo/autorização atuais antes do efeito organizacional. Rejeitar organização incompatível, vínculo revogado e revisão/epoch obsoletos; identidade global sozinha não concede acesso.
- Verificar autorização a cada operação/frame pertinente. Revogação persistida impede nova autorização e deve ter encerramento/efeito observado e auditado. Não promete desfazer efeito já iniciado nem alcançar instantaneamente agente isolado.
- Definir a política de sessões concorrentes da mesma identidade antes de implementar. Detecção de duplicidade não equivale a proteção absoluta contra roubo de chave ou clonagem integral.
- Reinício do SERVER não apaga revogação nem permite a conexão antiga obter nova autoridade. Falha de banco não libera autenticação por cache irrestrito. Falha do broker preserva commit/outbox pendente.
- Negociar versões/capacidades; versão principal incompatível é recusada explicitamente. Evolução aditiva e tratamento seguro de campos/enums desconhecidos não permitem downgrade de autorização ou concessão de capacidade desconhecida.
- Reconexão conserva identidade/proveniência dos eventos e retoma pendências; não cria nova coleta/ocorrência. Ordenação do stream não garante ordenação entre reconexões ou boots.

Campos das mensagens, método de negociação, códigos/status, heartbeat, timeout, backoff, limites de entrada/concorrência e política de sessões são TBD. Não transportar payload volumoso pelo canal de controle por conveniência: o desenho prevê HTTPS separado para artefatos com autorização restrita; ingestão/upload real fica na OND-03.

## 7. Pendência, recibo e durabilidade

| Conceito proposto | Semântica necessária | Não equivale a |
|---|---|---|
| `PendingEnvelope` | Identifica organização, evento e proveniência da pendência; associa conteúdo/integridade conforme contrato futuro; preservado em retry/restart | Autorização vigente por possuir uma organização no payload |
| Persistência local confirmada (`PersistedPending` no plano) | Ponto contratado de durabilidade do conteúdo e metadados locais atingido, com intermediários recuperáveis | Recebimento em memória, escrita parcial ou confirmação central |
| ACK de canal | Progresso do transporte conforme protocolo futuro | Evidência de que o SERVER persistiu domínio e artefato |
| `DurableReceipt` | Recibo autenticado correspondente à organização, evento e hash, emitido após o ponto de durabilidade central contratado | Licença para remover qualquer pendência, aceitar novo escopo ou renovar validade |

Todas as representações, campos, assinaturas, hashes/algoritmos, limites e respostas continuam TBD. O teste de correspondência do recibo deve negar organização/evento/hash errados; repetição do recibo tem efeito idempotente. Perda de ACK causa reenvio da mesma pendência e um efeito lógico central.

No AGENT, arquivo temporário, cifra, integridade, sincronização durável, finalização e transação precisam de fronteiras verificáveis por SO. Crash entre arquivo e metadados deve ser recuperável; arquivo parcial não recebe confirmação durável e recuperação não elimina conteúdo referenciado. Reinício conserva IDs, conteúdo, organização e boot de origem; não reclassificar histórico como observação atual.

No SERVER, confirmação real de artefato depende da finalização no armazenamento persistente e do commit central correspondente. O padrão é armazenamento local do SERVER; S3 é opcional e Git não é cópia canônica. O receptor sintético de T6 prova apenas o contrato ensaiado, não a ingestão/artefatos de produto da OND-03.

Marcar confirmação local exige recibo válido; remover conteúdo exige também política de retenção local revisada. **Enquanto essa política estiver ausente, não apagar.** Retenção central não alcança pendências não sincronizadas. Disco cheio preserva pendências antigas, pausa novas operações que exigem espaço e sinaliza degradação; recuperação não fabrica resultado de coleta. Se não houver espaço para persistir novo diagnóstico, sinalizar degradação sem falso sucesso e registrar o diagnóstico após recuperação.

## 8. Isolamento, chaves e limites de segurança

Identidade de instância é separada de organização; instâncias exclusivas e compartilhadas mantêm SQLite, artefatos e chaves distintos por organização. Abrir um contexto para executar operações ou acessar conteúdo exige vínculo verificado, assinatura/destinatário/revisão e validade aplicável. Sem validade comprovável, ainda é preciso conservar e recuperar a estrutura local e as pendências sem conceder leitura operacional, decifração ou uso de credenciais; essa separação deve ser provada conforme DEC-036. Caminho não é autorização: verificar raiz, identidade interna da base, symlink/junction, troca durante abertura/gravação e recusa de chave/base estrangeira.

Chaves de transporte, assinatura e cifra têm finalidades separadas. Backend, algoritmo, custódia, recuperação e proteção Linux/Windows permanecem TBD/G2; não presumir TPM, criptografia própria, chave junto do backup ou segredo em log/SQLite sem o mecanismo aprovado. Cofre exclusivamente externo não gera cópia local nem fallback automático. Corrupção/falta de chave em A preserva seus dados e permite B quando independente; isolamento lógico não protege contra comprometimento integral do processo compartilhado.

No centro, reutilizar contexto por transação, FKs organizacionais, RLS complementar e runtime sem propriedade/superusuário/BYPASSRLS. Caminhos globais e vínculos são explícitos. Domínio, auditoria e outbox compartilham transação; credencial de manutenção é separada. Limites de payload, concorrência, disco, reserva, retry e retomada serão aprovados após provas, sem teto arbitrário de ativos ou valores escolhidos neste documento.

## 9. Dependência de tempo e conservação de dados

| Operação/caso | Regra a preservar | Dependência pendente |
|---|---|---|
| Consumir grant, validar certificado/vínculo e estabelecer sessão | Exigir validade comprovável quando o contrato depende de prazo; rejeitar expiração conhecida | Bootstrap/PKI e referência temporal: G2/G3 |
| Executar operação autorizada, inclusive leitura | Tempo desconhecido suspende somente operações cuja validade não pode ser comprovada; não permitir leitura em contingência de validade desconhecida | Pacote/credencial/autorização e fonte confiável: G2/G3 e ondas operacionais |
| Reconectar e sincronizar por transporte autenticado | Preservar histórico; envio continua sujeito a identidade/escopo e validade exigidos pelo transporte | Recuperação segura de certificado e tempo: TBD/G2/G3; não liberar TLS por urgência de sincronização |
| Recuperar, conservar e inspecionar spool local | Disponibilidade do armazenamento não concede validade nem nova autorização; inspeção respeita permissões/chaves | Pode ser planejada/testada sinteticamente de forma independente; backend sensível real ainda exige G2 |
| Receber revogação/perder vínculo | Impedir novo acesso; preservar histórico para reconciliação autorizada, sem transferi-lo a outra organização/vínculo | Fluxo autorizado de reconciliação: TBD |
| Retomar após tempo confiável | Reavaliar validade restante; restart/replay não renova prazo | Prova entre boots, restauração de estado antigo e rotação: G3 |

Expiração comprovada segue DEC-026: padrão suspende operações afetadas; alternativa explicitamente configurada suspende todas da organização afetada, preservando resultados e outras organizações. Tempo desconhecido segue DEC-036, sem confundir as duas condições. Alcance de expiração sobre diagnóstico/sincronização e operações em andamento permanece a detalhar; armazenamento independente não deve ser inutilizado para simular segurança.

Nenhuma duração de grant, certificado, vínculo, sessão ou escrita deriva dos 30 dias de coleta. Monotonicidade durante um processo, identidade de boot, watermark recuperado ou relógio injetado não comprovam tempo decorrido com máquina desligada. Suspensão prolongada não demonstra autonomia offline.

## 10. Decisões e perguntas materiais para revisão humana

Todas as alternativas são **PROPOSTAS**, sem seleção nem valores. Registrar a decisão canônica pelo coordenador antes da tarefa dependente.

| Questão material | Opções a comparar / implicações | Gate |
|---|---|---|
| Como entregar e vincular o grant à instalação autorizada? | Procedimento controlado de entrega; fluxo mediado por autoridade autenticada. Comparar custódia, prova do destinatário e recuperação sem expor segredo. Mecanismos/valores TBD | G1/G2 + OND-01 |
| Como comprovar posse e concluir emissão sem duplicidade? | Mecanismo suportado pelo emissor escolhido; desafio autenticado compatível a demonstrar. Comparar integração, persistência intermediária e recuperação; não escolher API/algoritmo antes da prova | G1/G2 |
| Qual o efeito da revogação do grant antes, durante e após consumo? | Revogar a autorização ainda disponível; avaliar ações explícitas separadas sobre certificado/vínculo/sessão após consumo. Aprovar corridas e autoridade de cada ação; não equiparar objetos | G1/G2 + OND-01 |
| Como recuperar resultado após falha do emissor/resposta perdida? | Reconciliar a mesma solicitação autenticada com estado persistido; exigir recuperação administrativa controlada quando não for possível comprová-la. Comparar recuperação automática segura e intervenção; nunca emitir segunda identidade cegamente | G1/G2 |
| Qual política para sessões simultâneas da mesma identidade? | Recusar concorrente; substituir sessão anterior com controle central e auditoria. Comparar recuperação operacional, races e falso positivo; política/limites TBD | G1/G2 |
| Como proteger e recuperar chaves nas plataformas aprovadas? | Avaliar mecanismos suportados pelos SOs/provedores autorizados, com alternativa explícita para indisponibilidade. Provar recuperação, rotação, separação de finalidade e ausência de fallback/copias indevidos | G2/G4 |
| Como provar validade no bootstrap e entre reinícios? | Demonstrar NTS/referência independente ou mecanismo local protegido previsto na arquitetura; manter tarefas afetadas bloqueadas até prova. Hardware e condições suportadas TBD | G3/G4 |
| Quando remover dados locais já confirmados? | Retenção por prazo, quantidade ou critérios combinados a avaliar; sempre após recibo correto e política aprovada. Comparar espaço e capacidade de recuperação; sem valores neste documento | G1/G2/G3 quando temporal |
| Quais limites e comportamento de retomada são aceitáveis? | Aprovar perfil após ensaio de carga/falhas; revisar recursos/perfil se insuficiente. Heartbeat, backoff, concorrência, payload, cotas/reserva e limiares TBD | G1/G4 |
| Qual contrato exato será congelado entre as ondas? | Revisar blocos semânticos e depois conjunto integrado. Fixar tipos/mensagens, campos/erros, capacidades, prova de compatibilidade e operação OpenAPI única após aprovação | G1/G2 + OND-01 |

## 11. Matriz de testes e arquivos futuros

Os paths e casos detalham a evidência da onda. A implementação parcial abaixo não fecha T4/T5, os gates G1–G4 nem OND-02.

**Evidência parcial em 20/10/2026:** `Tarantula-AGENT/src/spool.rs`, `src/key_provider.rs`, `migrations/0001_pending_events.sql` e `tests/spool_recovery.rs` existem. Sete testes de spool e dois testes de derivação/DPAPI executaram offline em Windows e passaram. A prova cobre reabertura da base, ID/conteúdo persistentes, ausência do payload em claro, chave incorreta rejeitada, IDs seguros, separação A/B, recusa de base copiada, adulteração de ciphertext e round-trip do DPAPI. Não cobre processo morto abruptamente, crash entre etapas, disk-full, symlink/junction sob corrida, proteção e execução Linux real, recibo autenticado, ou reboot/plataformas da matriz. O segredo mestre ainda é fornecido pelo chamador/credencial do serviço; enrollment e integração central permanecem pendentes.

**Atualização T1/credenciais em 20/10/2026:** o schema `protocol/agent_session.proto` e o crate compartilhado `Tarantula-SERVER/crates/contracts` foram gerados no Podman Linux; a ida/volta Protobuf foi testada. Tonic mTLS 0.14.6 e Prost 0.14.4 compilam em ambos os crates. No Linux, os 11 testes do AGENT passaram: derivação de chaves, leitura do arquivo de credencial com permissão 0400, 2 casos de wire protocol e 7 casos de spool. No Windows, o teste DPAPI e os demais testes locais já passaram; uma nova suíte completa será executada após concluir esta integração. O handler de sessão, mTLS de execução, validação de certificado/vínculo, persistência central e recibos autenticados não existem ainda.

T1–T6 continuam sendo entregas OND-02, com o estado parcial indicado nesta evidência.

| Tarefa / artefato futuro | Testes e evidência necessários | Condições |
|---|---|---|
| T1: `Tarantula-SERVER/protocol/agent_session.proto`; `Tarantula-SERVER/crates/contracts/src/agent_session.rs`; `Tarantula-SERVER/crates/contracts/tests/agent_session.rs` | Versão principal incompatível recusada; capacidade desconhecida não concede escopo; recibo exige organização/evento/hash correspondentes | G1/G2, alinhamento OND-01; tipos/limites aprovados |
| T2: `Tarantula-SERVER/src/agents/enrollment.rs`; `Tarantula-SERVER/src/agents/bindings.rs`; `Tarantula-SERVER/migrations/0003_agent_identity_session.sql`; `Tarantula-SERVER/tests/agent_enrollment.rs` | Consumo único sob corrida; resposta perdida recupera mesmo enrollment; chave diferente recusada; vínculo depende de autoridade atual; runtime sem bypass | G1/G2/G3 aplicável e núcleo/migrações OND-01 |
| T3: `Tarantula-SERVER/src/agents/session.rs`; `Tarantula-SERVER/tests/agent_session.rs` | Certificado inválido/expirado/revogado, organização adulterada e epoch antigo recusados; sessão concorrente segue política; revogação bloqueia próximo frame; reconnect conserva evento | T2, G1/G2/G3 e ambiente G4 |
| T4: `Tarantula-AGENT/src/identity.rs`; `Tarantula-AGENT/src/storage.rs`; `Tarantula-AGENT/migrations/0001_organization_state.sql`; `Tarantula-AGENT/tests/organization_storage.rs` | Separação A/B; agente exclusivo recusa segundo vínculo; base/chave estrangeiras recusadas; junction/symlink/troca de caminho impedidos; backup sem chave não abre conteúdo; corrupção preservada | T1, G1/G2, validade aplicável G3 e provas por SO G4 |
| T5: `Tarantula-AGENT/src/spool.rs`; `Tarantula-AGENT/tests/spool_recovery.rs` | Kill/crash antes/depois de arquivo/commit/ACK; parcial não confirmado; disco cheio preserva pendência; recibo incorreto não libera dados; recibo repetido idempotente | T4 e gates próprios; handshakes de falha, sem depender de sleeps |
| T6: `Tarantula-AGENT/src/session.rs`; `Tarantula-AGENT/tests/session_recovery.rs`; `Tarantula-AGENT/tests/support/mod.rs` | ACK perdido reenvia mesma pendência; restart SERVER mantém escopo; vínculo revogado preserva histórico sem novo acesso; novo processo não reutiliza confiança temporal; tempo desconhecido conserva armazenamento | T3/T5, G2/G3/G4; receptor sintético não comprova ingestão real |
| T6: `docs/desenvolvimento/ond02-verificacao.md` | Evidência por processo/reboot e ambiente auxiliar/SO alvo, hashes/assertions, PASS/FAIL/BLOCKED/NOT_RUN; retomada/estado antigo/chaves; limites e revisão independente | Ambiente dedicado autorizado para reboot; nenhuma homologação presumida |

A emissão/revogação administrativa de grant reutiliza as provas de identidade, isolamento, cadastros e continuidade previstas na OND-01; a OpenAPI só é alterada por seu owner. Integração de manifests e módulos compartilhados permanece serial pelo único Integrador SERVER. Futuro código só pode avançar após aprovação dos blocos aplicáveis e evidência dos gates; este documento encerra apenas a preparação documental independente.

## Incremento T2 do serviço SERVER (20/10/2026)

O módulo `Tarantula-SERVER/src/agents.rs` agora oferece o serviço gRPC mTLS inicial e o comando `serve` sobe HTTP e gRPC em paralelo com encerramento coordenado. O listener de agentes só inicia quando certificado de servidor, chave privada e CA de clientes são informados; sem TLS configurado ele permanece desabilitado, e configuração parcial interrompe o startup. A migração 0017 cria a identidade pelo fingerprint SHA-256 do certificado e os vínculos por organização. O runtime consulta e atualiza essas tabelas somente por funções SQL `SECURITY DEFINER` específicas, sem grants de leitura/escrita direta. `AgentHello` valida identidade, versão, boot ID, referências pendentes, limites e todos os vínculos atuais em uma consulta em lote. Heartbeats atualizam presença apenas para o epoch ativo. A suspensão de uma organização não revoga automaticamente seu vínculo do AGENT, para que trabalho cujo commit central já ocorreu possa ser reconciliado; a autorização da ingestão de cada evento ainda será feita no ponto de persistência.

**Snapshot T2 em 19/10/2026:** naquele ponto, eventos ainda recebiam rejeição temporária e faltavam ingestão central durável, deduplicação/recuperação de recibo e E2E mTLS. A atualização T3 abaixo substitui esse estado para a ingestão de eventos pequenos; enrollment, upload grande, confirmação/remoção no AGENT e sincronização ponta a ponta ainda não estão completos.

**Verificação T2:** a workspace passou com 41 testes no Windows e em Linux x86_64 dentro do Podman isolado (`rust:1.97.1-bookworm`). As migrações até `0017_agent_identity_session.sql` passaram em PostgreSQL 18.6 descartável. O handshake mTLS end-to-end ainda não foi exercitado.

## Incremento T3: ingestão durável de eventos pequenos (20/10/2026)

A migração `0018_agent_event_receipts.sql` adiciona a tabela de recibos e a função SQL de commit idempotente. Ela valida identidade, epoch e revisão exata do vínculo organizacional sob lock, preserva o primeiro recibo em retransmissões e rejeita reutilização do ID com hash diferente. O teste SQL sintético cobre runtime sem SELECT/INSERT direto, organização suspensa com vínculo ainda ativo, retransmissão idempotente, conflito e revisão revogada. O worker reportou execução bem-sucedida de 0001–0018 e do teste em PostgreSQL 18.6 descartável; esta sessão ainda não obteve uma repetição independente porque as tentativas de inicialização do container falharam por quoting do comando.

`src/artifacts.rs` cifra envelopes locais com AES-256-GCM, nonce aleatório, AAD e HKDF-SHA-256 a partir da chave exclusiva `TARANTULA_ARTIFACT_KEY`; o arquivo é sincronizado antes de chamar a função SQL. O boot ID de origem e horário observado são mantidos dentro do envelope cifrado e no recibo SQL, permitindo validar esses metadados durante recuperação; replay de boot anterior não é confundido com a sessão atual. `AgentEvent` verifica boot ID estrutural, identidade dos campos, limite de 64 KiB e SHA-256. A transação chama primeiro o lock SQL por evento, valida vínculo/epoch/revisão antes de criar arquivo, mantém lock durante fsync e commit, força `synchronous_commit=on` e responde somente depois do commit. Escritores cooperantes não removem arquivos parciais em uso; crash pré-commit libera o lock e permite uma tentativa serial de recuperação. O hello valida referências estruturalmente; autorização de organização é verificada individualmente por evento, para uma pendência revogada não bloquear outras organizações nem a reconciliação de recibo aceito. O mesmo stream pode transportar múltiplos eventos. Falha de storage/DB mantém evento pendente e não autoriza apagar spool. O caminho HTTPS para artefatos grandes, enrollment administrativo, E2E mTLS, integração de confirmação/retenção no AGENT e prova nas plataformas continuam pendentes. Em POSIX, a raiz exige modo restrito e suas entradas são sincronizadas. No Windows, ACL restritiva precisa ser provisionada pela instalação; a durabilidade de diretórios ainda não foi validada nessa plataforma.

Esta fatia não fecha OND-02 nem prova sincronização ponta a ponta. Limite, cifra local e variável própria da chave foram registrados como escolhas técnicas delegadas em DEC-082. Os testes unitários de cifra e contrato SQL devem ser executados junto com a suíte workspace; compilação não substitui handshake E2E, testes de falha/reboot ou validação de plataforma.

**Verificação T3 em 20/10/2026:** `cargo test --workspace --offline` passou no Windows (43 testes) e no Linux x86_64 do Podman, executado no overlayfs interno do container (incluindo as três provas POSIX de artefatos). `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings` e `git diff --check` passaram no Windows. Migrations `0001–0018` e `tests/sql/agent_event_receipts.sql` passaram em PostgreSQL 18.6 descartável, incluindo replay, suspensão/revogação e conflito de origem/metadados. O bind mount NTFS do workspace foi recusado pela checagem POSIX de permissões, portanto não foi usado como prova Linux. A raiz de artefatos no Windows ainda exige ACL restritiva provisionada; persistência de metadados do diretório não foi verificada e permanece bloqueio de implantação/homologação do ingestor nessa plataforma. Não houve handshake E2E mTLS, crash/reboot real, confirmação de recibos pelo AGENT nem remoção do spool.

## Incremento T5: aplicar recibo durável sem remover conteúdo (20/10/2026)

`OrganizationStore::apply_receipt` valida a organização, ID, hash, ID de commit e existência do evento pendente. Persistência do recibo é transacional e cifrada/autenticada com a chave exclusiva da organização; replays idênticos são idempotentes, divergência é recusada e `pending()` só deixa de retornar um evento após verificar o recibo protegido. O ciphertext original permanece no SQLite; não há política de retenção/remoção local. A migration `0002_durable_receipts.sql` relaciona recibos ao evento com `ON DELETE RESTRICT`. Testes cobrem recuperação após reabertura, recibo idempotente, escopo/hash incorretos, substituição conflitante e adulteração do recibo fail-closed. A chamada ainda não está ligada a um cliente gRPC/mTLS do AGENT; o envio/replay conectado e a autorização da revisão do vínculo continuam pendentes.

## Incremento T5 - proveniência durável do spool AGENT

Migration 0003 passou a persistir boot_id e revisão do vínculo junto a cada evento pendente. Os dois campos são autenticados no AAD do AES-256-GCM; adulteração no SQLite faz a leitura falhar fechada. Eventos anteriores à migration permanecem preservados e legíveis, mas sem proveniência não podem ser convertidos para transmissão. PendingEvent::to_protocol_event produz a mensagem do contrato compartilhado com organização, ID/hash persistentes, payload, boot de origem, instante observado e revisão do vínculo.

Verificação nesta entrega: 13 testes spool_recovery passaram offline no Windows, incluindo reabertura com proveniência estável, conversão wire, rejeição de valores inválidos e detecção de adulteração dos metadados. Este incremento fecha somente a persistência/conversão local. Não há produtor real de eventos, cliente mTLS no AGENT, scheduler/coleta offline ou sincronização de ponta a ponta; OND-02 e autonomia offline de 30 dias continuam abertas.

## Incremento T6 - cliente de sincronização do AGENT

Tarantula-AGENT/src/session.rs implementa a sessão cliente sobre o contrato gRPC compartilhado. O cliente exige URI HTTPS e ClientTlsConfig do chamador, verifica versão/epoch aceitos, envia referências pendentes no HELLO, transmite eventos um por vez, exige correspondência exata de organização/EventId/hash no recibo e aplica esse recibo na transação SQLite cifrada existente. Falha/rejeição mantém o evento para retry; a repetição após reconexão mantém o mesmo EventId. Pendências legadas sem proveniência não são enviadas e não são removidas.

A suíte sintética de loopback cobre sucesso, rejeição e retry, recibo divergente, indisponibilidade e URI plaintext. Não substitui a prova de handshake mTLS com PKI/enrollment reais, nem valida proteção da chave TLS, scheduler/coleta offline, disco cheio, crash/reboot ou plataformas da matriz. OND-02 e autonomia offline de 30 dias continuam abertas.

## Incremento T6 - handshake mTLS sintético

Foi acrescentada prova de transporte com CA e certificados efêmeros gerados por OpenSSL em diretório temporário. Um servidor gRPC local exige certificado de cliente; o AgentSyncClient com a identidade sintética conecta, transmite evento e aplica recibo. Tentativa sem identidade não confirma a pendência. Seis testes de sessão AGENT e 57 testes da workspace passaram em Windows com loopback local habilitado; clippy -D warnings e rustfmt também passaram.

Esta prova exercita o handshake criptográfico, mas usa receptor sintético: não verifica a identidade contra o registry SQL do SERVER, enrollment, rotação/revogação, integração do certificado com DPAPI/systemd nem a matriz de plataformas. Ela substitui a nota anterior que marcava handshake como não executado; os demais gates permanecem abertos.

## Incremento T6 - integração mTLS real com o handler do SERVER

O teste tests/server_mtls_e2e.rs no crate AGENT aplica migrations 0001-0019 a PostgreSQL descartável restrito a localhost e banco tarantula_agent_e2e. Ele cria identidade/certificado e vínculo sintéticos, inicia o handler real de agents::serve_with_listener com mTLS, envia pelo AgentSyncClient e valida o recibo durável e artefato cifrado. Um certificado da CA válida que não está no registry SQL é recusado e sua pendência permanece no SQLite. A execução passou em 20/10/2026 com PostgreSQL 18.6 descartável e OpenSSL para PKI efêmera.

Esta prova integra mTLS, fingerprint, vínculo/revisão, ArtifactStore, função SQL de commit e recibo AGENT numa execução local. Não substitui testes de revogação/rotação, crash/reboot, plataforma Linux/Windows, enrollment administrativo ou integração DPAPI/systemd.

Verificação final posterior ao E2E: cargo test --offline --workspace passou com 58 testes em 22 suites; server_mtls_e2e passou duas vezes contra PostgreSQL 18.6 descartável, sempre via loopback e removido ao final. Clippy com -D warnings, rustfmt e inspeção de integridade passaram. A suíte PostgreSQL do workspace permanece opcional sem URLs TARANTULA_TEST_*; a prova dedicada foi executada explicitamente com um banco criado para ela.

## Incremento T6 — provedor da identidade mTLS do AGENT

`ClientTlsIdentity` mantém a chave privada em `Zeroizing`, valida limites/marcadores PEM e constrói a identidade TLS do cliente. No Windows, DPAPI protege e recupera a identidade no contexto do serviço. No Linux, os arquivos entregues por systemd em `CREDENTIALS_DIRECTORY` são lidos sem seguir symlinks; a chave deve negar acesso a grupo/outros. A leitura também usa buffer zerizado. O cliente conectado a essa identidade exige HTTPS.

Verificação em 20/10/2026: testes do provedor TLS passaram, incluindo round-trip DPAPI no Windows; handshake sintético mTLS e `server_mtls_e2e` contra PostgreSQL 18.6 descartável passaram com a identidade integrada. A suíte workspace passou com 61 testes e Clippy `-D warnings`. Não foi executado o loader em Ubuntu/systemd nem provado enrollment, ACL de instalação, rotação/revogação ou reinício/crash. A identidade ainda precisa ser fornecida pela instalação; emissão e rotação automatizadas permanecem trabalho aberto.

## Incremento T6/OND-03 — contrato e confirmação de status observado

`AgentStatusEvent` no crate compartilhado reconhece apenas payloads com prefixo `TARANTULA_AGENT_STATUS_V1`; a carga JSON estrita inclui ID de ativo e status permitido. Outros payloads continuam opacos. A migration 0020 registra evento/status com FK para o recibo durável e ativo da mesma organização. O SERVER exige identidade e recibo correspondentes e atualiza o estado observado na transação do recibo, usando `committed_at` central para impedir regressão por replay atrasado. Ativo inexistente e payload inválido não recebem recibo, preservando a pendência AGENT.

Verificação em 20/10/2026: `server_mtls_e2e` passou em PostgreSQL 18.6 descartável com mTLS real; cobriu status válido, replay antigo, evento opaco, ativo ausente, payload malformado e identidade mTLS não cadastrada. Isso fecha somente a ingestão tipada de status, não o produtor/sondagem de ativos, agendas, medições reais, autonomia offline ou homologação de plataforma.

## Incremento 02-T9 — PKI gerenciada e `POST /agent/v1/enroll` (23/10/2026)

Fonte normativa do desenho: [PKI-AGENT](../arquitetura/PKI-AGENT.md) v1.1 (DEC-126). Este incremento é o contrato do endpoint (não pertence à OpenAPI administrativa: listener próprio, sem sessão de usuário).

**Requisição.** `POST /agent/v1/enroll` por HTTPS (TLS 1.2/1.3, sem certificado de cliente), `Authorization: Bearer TARENR_<64 hex minúsculos>` (token do grant, DEC-089), `Content-Type: application/json`, corpo ≤ 16 KiB, `deny_unknown_fields`:
`{"agent_instance_id": "<32 hex minúsculos, não zero>", "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----..."}`. O identificador nunca vem do CSR. O CSR é lido por parser estrito da forma que o AGENT emite (≤ 4 KiB, versão 0, SPKI P-256 não comprimido, ecdsa-with-SHA256, DER mínimo, sem bytes sobrando, prova de posse verificada); assunto, SAN, EKU e quaisquer extensões pedidas são ignorados.

**Resposta 200** (`Cache-Control: no-store`): `{"agent_instance_id", "certificate_chain_pem" (folha + intermediária; a raiz é só a âncora do SERVER), "not_after_unix_seconds"}`. A resposta só sai depois do COMMIT. Retry com o mesmo token, o mesmo identificador e a mesma SPKI (nova prova de posse) devolve o mesmo certificado, sem reassinar, enquanto ele estiver ativo e válido.

**Erros** (RFC 9457, `application/problem+json`): 401 `enrollment_denied` (token mal formado, desconhecido, expirado, revogado, já usado, de outro modo de PKI, organização suspensa, identificador ou chave já inscritos — todos idênticos); 400 `invalid_request` (JSON, campo, identificador, CSR ou prova de posse inválidos; `errors` por campo); 400 `unsupported` (algoritmo/curva fora de ECDSA P-256 + SHA-256); 413 `payload_too_large`; 429 `rate_limited` (`Retry-After: 60`); 503 `database_unavailable` (inclusive relógio do SERVER fora da validade da intermediária). Ordem: limite de taxa por endereço do socket → formato do token → JSON/CSR/prova → emissão e verificação → banco.

**Configuração (falha fechada).** Modo `external`: `TARANTULA_AGENT_CLIENT_CA` (DEC-091). Modo `managed`: `TARANTULA_PKI_DIR` (`root.cert.pem`, `intermediate.cert.pem`, `intermediate.key.enc`) + `TARANTULA_PKI_KEY` (64 hex, independente de `TARANTULA_TOTP_KEY` e `TARANTULA_ARTIFACT_KEY`); `TARANTULA_ENROLL_BIND` (padrão `127.0.0.1:7444`); `TARANTULA_PKI_LEAF_DAYS` (padrão 180, 1–398; provisório). O certificado do servidor (`TARANTULA_AGENT_TLS_CERT/KEY`) é o mesmo do gRPC, emitido pela CA do operador. Os dois modos, ou um modo incompleto, impedem a inicialização; a chave da raiz no diretório do serviço também. Limites provisórios do listener: 10 pedidos/min por endereço (IPv6 por /64), 600/min global, 4096 endereços rastreados, 256 conexões, 30 s por conexão.

**Conexões.** Teto de 8 simultâneas por chave de endereço antes do TLS, 256 no total, 10 s para o handshake e 30 s por conexão (provisórios).

**Banco (migração 0050).** `agent_certificates` (autoridade de autenticação; RLS forçada, só o dono), `agent_enrollment_grants.pki_mode`/`consumed_spki_sha256`, `consume_managed_agent_enrollment` (única, atômica, idempotente por SPKI; devolve `denied` em vez de exceção e audita grant conhecido), `resolve_agent_certificate` com `not_after`, `revoke_agent_certificate_console` e `list_revoked_agent_certificates` (somente o login do console). Auditoria: `agent.enrolled`, `agent.certificate_issued`, `agent.enrollment_denied`, `agent.certificate_revoked` (ator `console`), sem segredo. Fora deste incremento (02-T12): renovação, `superseded`, grant de reenrollment, `binding_mode` compartilhado, vínculo adicional no hello do modo `managed`.

**Verificação.** `cargo test -p tarantula-server --test agent_pki --test pki_cli --test migration_agent_certificates` (banco descartável; `openssl` no PATH) e `cargo test -p tarantula-agent --test managed_pki_e2e` (AGENT real, enrollment, sessão mTLS com a cadeia gerenciada, revogação e `not_after`). Evidência E2: testes automatizados contra PostgreSQL descartável. Mutação provada (o mutante foi aplicado e o teste falhou) somente para: prova de posse do CSR; verificador do handshake; chave da raiz no diretório do serviço; `pathlen:0` e EKU únicas na importação; limite de taxa; teto de corpo; `no-store`; ordem token antes do banco; carimbo e imutabilidade do `pki_mode`; conferência do modo na sessão e recusa do hello com token no modo `managed`; corte da sessão no `not_after` e sem relógio legível; reverificação da folha recuperada; teto de conexões por origem e prazo de handshake; `resolve` só com certificado ativo; replay só pela mesma chave; identidade/chave já inscritas; grant de outro modo, expirado ou de organização suspensa; replay de certificado revogado; bump de `session_epoch` na revogação; travas da corrida; falha fechada com intermediária vencida. NÃO há mutação provada para a verificação interna de `issue_leaf` (defesa em profundidade: um defeito de montagem só apareceria como cadeia inválida). Sem prova de plataforma da matriz (E4).

**Endurecimento pós-revisão (23/10/2026).** O `pki_mode` da instalação entra na decisão de autenticação: `resolve_agent_certificate` devolve o modo do certificado e a sessão gRPC recusa o do outro modo (`agents::serve_in_mode`; `serve`/`serve_with_listener` seguem como `external`); no modo `managed` o hello com token é recusado (a inscrição é só `/agent/v1/enroll`). `pki_mode` do grant é imutável (gatilho `BEFORE UPDATE`). Sem relógio legível a sessão com folha de `not_after` encerra. O `serve` não sobe com a intermediária vencida e registra aviso quando restam menos de 180 + 60 dias. O listener limita 8 conexões simultâneas por chave de endereço (a mesma do limite de taxa), contadas ANTES do handshake, com prazo de handshake de 10 s e vida total de 30 s (`ConnectionLimits`, injetável).

**Dívida registrada (não feita nesta tarefa).**
- B4: o corpo é lido antes de checar o token (o limite de 16 KiB e o de taxa o contêm).
- B5: auditar a recusa uma vez por grant, não por tentativa.
- B6: custódia em disco e ACL no Windows (permissão de arquivo só é verificada no Unix).
- B8: **feito na 02-T12** (`TARANTULA_PKI_RENEWAL_WINDOW_DAYS` precisa ser menor que `TARANTULA_PKI_LEAF_DAYS`; falha fechada na inicialização).
- Hello no modo `managed` para adicionar vínculo, `superseded`, grant de reenrollment, `binding_mode` e DEC-124 (sessão concorrente): **feitos na 02-T12** (seção abaixo).
- Limite global de taxa: conta só pedidos aceitos (um atacante distribuído pode esgotar a cota) e o agrupamento IPv6 é /64 (avaliar /56).
- Rotação da intermediária não é executável hoje: `import-intermediate` recusa sobrescrever e não há troca atômica de diretório; o `serve` só avisa. Ferramenta de rotação fica para depois.

## Incremento 02-T12 — renovação, revogação, reenrollment, modo e sessão única (23/10/2026)

Fonte normativa: [PKI-AGENT](../arquitetura/PKI-AGENT.md) §5 e §9 (como cada regra foi cumprida e as decisões de detalhe). Contrato do protocolo: `Tarantula-SERVER/protocol/agent_session.proto`, **v1.1 aditivo**.

**Protocolo.** `AgentFrame.renewal = 4` (`RenewalRequest{csr_pem}`) e `ServerFrame.renewal = 5` (`RenewalResponse{certificate_chain_pem, not_after_unix_seconds}`), somente em sessão que negociou 1.1: `SessionAccepted.protocol_minor = min(menor do hello, 1)`. Códigos novos de `SessionErrorCode`: `ENROLLMENT_REQUIRED = 9` (certificado vencido: inscrever de novo, ID e spool preservados), `PACKAGE_EXPIRED = 10` e `TIME_UNTRUSTED = 11` (reservados para 02-T13/T14, sem produtor ainda), `SUPERSEDED = 12` (folha substituída: sem nova tentativa; sessão substituída por outra: `retryable`), `RENEWAL_DENIED = 13` (`safe_message` diz o motivo). A revogação reaproveita `CERTIFICATE_REVOKED = 2`, `AGENT_DISABLED = 3` e `BINDING_REVOKED = 4` (o `REVOKED` genérico do roadmap seria duplicata). Toda queda de sessão aberta passa a ser um quadro `Rejected` tipado seguido do fim do fluxo (antes, erro gRPC opaco); no hello a recusa conhecida é o primeiro e único quadro. Fingerprint desconhecido ou de outro modo de PKI continua `UNAUTHENTICATED`. Teto do CSR em PEM: `tarantula_contracts::renewal::MAX_CSR_PEM_BYTES` (8 KiB). Compatibilidade provada em `crates/contracts/tests/agent_session_v1_1.rs` (v1.0 lê v1.1 sem erro e ignora o quadro novo, v1.1 lê v1.0, enum desconhecido não vira código, números dos códigos imutáveis); bindings regenerados em Linux (`tools/gen-proto.py generate`/`check`).

**Banco (migração 0051).** `agent_certificates` ganha `generation` (único por identidade), `renewed_from`, `first_used_at`, `superseded_at`, `clone_suspected_at` e o gatilho que impede `revoked → qualquer` e `superseded → active`; `agent_identities` ganha `binding_mode` e `active_session_epoch`; vínculos ganham o estado `suspended`; grants ganham `purpose` (`initial`/`reenrollment`), `reenrollment_agent_id` e `binding_mode` (imutáveis por gatilho). Funções para o runtime: `begin_agent_session`, `end_agent_session`, `diagnose_agent_session`, `renew_agent_certificate`, `consume_managed_binding_grant`, `revoke_agent_binding`, `revoke_agent_identity`, `reconfirm_agent_binding`, `issue_agent_reenrollment_grant`; fechadas ao runtime: `audit_agent_lifecycle`, `agent_admin_actor`, `reenroll_agent_identity`. `consume_agent_enrollment_grant_impl` e `consume_managed_agent_enrollment` foram substituídas (`CREATE OR REPLACE`, mesmas assinaturas). Auditoria nova (`actor_user_id` nulo, ou o ator humano nas rotinas administrativas): `agent.certificate_renewed`, `agent.certificate_superseded`, `agent.clone_suspected`, `agent.session_replaced`, `agent.reenrolled`, `agent.binding_added`, `agent.binding_suspended`, `agent.binding_reconfirmed`, `agent.binding_revoked`, `agent.identity_revoked`; eventos da identidade geram uma linha por organização ligada.

**Configuração.** `TARANTULA_PKI_RENEWAL_WINDOW_DAYS` (1 a 397; padrão `min(60 dias, validade/2)`), menor que `TARANTULA_PKI_LEAF_DAYS`. O gRPC do modo `managed` recebe a autoridade (`agents::SessionOptions` / `RenewalPolicy`, `serve_with_options`); sem ela (modo `external`, ou chamadores antigos de `serve_in_mode`) toda renovação é `RENEWAL_DENIED`.

**API HTTP.** Só o campo `binding_mode` em `POST .../agent-enrollment-grants` (OpenAPI). Revogar vínculo/identidade, grants de reenrollment e reconfirmar são rotinas de núcleo (`agent_lifecycle::{revoke_binding, revoke_identity, reconfirm_binding, issue_reenrollment_grant}`) para a trilha L3 ligar às rotas `.../agents/{id}/{revoke,re-enrollment-grants,...}`; elas exigem a transação já no contexto do ator (`set_organization_context`).

**Verificação.** `cargo test -p tarantula-server --test agent_lifecycle` (banco descartável; 21 testes: renovação e suas recusas, resposta perdida, corrida, supersessão no primeiro uso, suspeita de clonagem, sessão única, revogação por papel, reenrollment (vencido, compartilhado, revogado), `binding_mode` nos dois modos, gatilhos de estado, privilégios) e `cargo test -p tarantula-agent --test lifecycle_e2e` (13 testes no protocolo real com o AGENT real, incluindo duas organizações numa sessão só e a renovação feita pelo próprio AGENT) e `--test identity` (renovação e quedas de `identity.renewing`). Os E2E existentes `managed_pki_e2e` e `server_mtls_e2e` passaram a esperar a rejeição tipada (antes `is_err()` do fluxo).

**Dívida registrada (não feita).**
- (Feito após a revisão do Sênior) cliente de renovação do AGENT e sessão única por instância: ver PKI-AGENT §9.
- `active_session_epoch` fica velho depois de uma queda do SERVER (uma auditoria de substituição espúria, no máximo uma por hora).
- A antecedência da renovação do AGENT (60 dias) é constante; o SERVER pode ter janela menor (só atrasa o pedido); sem opção de configuração ainda.
- No modo `external` o `not_after` do certificado da CA do operador não é lido: a sessão não é cortada por ele.
- Revogar a folha ainda sem uso é o caminho para destravar a renovação de quem perdeu a chave nova; um comando administrativo dedicado fica para a API (L3).
- A API de revogação de certificado individual por administrador (hoje só o console, `pki revoke`).