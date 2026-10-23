# Tarântula — OND-02 Sessão e persistência AGENT Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Demonstrar enrollment controlado, sessão autenticada e recuperação da persistência organizacional do AGENT sem perda de pendências nem ampliação de permissões.

**Architecture:** O SERVER Rust mantém identidade de agente, vínculos autorizados e sessões. O AGENT inicia o canal gRPC/mTLS e mantém SQLite, artefatos e chaves separados por organização; contratos compartilhados ficam no SERVER. Autoridade administrativa, banco e migrações são comuns à OND-01.

**Tech Stack:** Rust; gRPC/Protobuf/mTLS; PostgreSQL e NATS JetStream no SERVER; SQLite no AGENT; Python somente auxiliar. Bibliotecas, versões, parâmetros de PKI e proteção de chaves aguardam os gates abaixo.

**Spec:** [ARQUITETURA](../../arquitetura/ARQUITETURA.md), [DECISOES](../../DECISOES.md), [REQUISITOS](../../analise/REQUISITOS.md), [QUALIDADE](../../desenvolvimento/QUALIDADE.md), [plano mestre](2026-10-13-plano-mestre.md) e [OND-00, Task 8](2026-10-13-00-fundacoes-homologacao.md).

**Estado em 15/10/2026: aprovado por DEC-045 para execução condicionada.** OND-00 permanece **PARTIAL**; T7/DEC-036 permanece **BLOCKED**. Somente tarefas independentes dos gates abertos podem avançar; OND02-G1/G2/G3 e demais gates continuam bloqueando tarefas dependentes. Esta aprovação não libera acesso a ativos reais.

## Global Constraints

- DEC-012/023/034/041: serviços Rust, autoridade única SERVER, contratos únicos e migrações SQL centrais ordenadas com checksum, bloqueio e credencial de manutenção; SQLite possui migrações próprias. Não escolher executor por herança da prova.
- DEC-013/030: identidade do AGENT é distinta dos vínculos organizacionais. Certificado válido não autoriza qualquer organização do payload. Agentes exclusivos e compartilhados preservam isolamento; processo compartilhado comprometido não é fronteira de segurança entre organizações.
- DEC-006/014: a primeira versão continua **novas coletas/status por até 30 dias** offline. OND-02 prepara persistência; agendamento/coleta e autonomia completa pertencem a OND-03/04, com ensaio real OND-07. Spool sobrevivente não comprova esse requisito completo.
- DEC-025/027: nunca apagar pendências não sincronizadas para liberar espaço ou aplicar retenção central a elas; pausar novas operações dependentes de espaço e sinalizar degradação.
- DEC-020/021/026/035/036: nenhuma extensão de validade em restart/replay; tempo desconhecido suspende somente operações dependentes, inclusive leituras. Expiração comprovada segue a política organizacional. Não inferir TTL de certificados, credenciais ou escrita a partir dos 30 dias.
- Cofres local cifrado, externo e combinado continuam conforme DEC-021; não criar cópia local ou fallback não autorizado. Chaves de transporte, assinatura e cifra têm finalidades separadas.
- Shell com `rtk`; Python Windows com `-X utf8`. Runtime/certificados/segredos/spool/logs fora do Git; dados sintéticos e rede isolada autorizada. Sem novos coletores, terminais, discovery ou alterações de equipamentos nesta onda.
- Matriz x86_64 de DEC-040 preservada: Ubuntu Server 24.04/26.04; Windows Server 2025 Standard/Datacenter Core/Desktop Experience; Windows 11 Pro 25H2/26H2 para AGENT; SERVER OCI Linux opcional. WSL/Windows desktop não substituem servidores reais.

## Review Focus

1. Duas requisições consomem a mesma autorização de enrollment: T2 testa concorrência e resposta perdida sem emitir identidade adicional.
2. Certificado correto com vínculo incorreto, revogado ou sessão antiga: T3 testa recusa antes de qualquer efeito organizacional.
3. Caminho de A redirecionado para B, chave trocada ou banco errado: T4 testa symlink/junction, conteúdo cifrado e identidade persistida da organização.
4. Crash entre arquivo, transação e confirmação; disco cheio: T5 testa cada fronteira, preservação e ausência de falso ACK.
5. Restart/reboot restaura autorização ou evento antigo como atual: T6 preserva IDs/proveniência e verifica bloqueio temporal sem bloquear armazenamento independente.

## Evidência disponível e gates

Os identificadores G0–G4 abaixo são **gates locais da OND-02**, não os gates G0–G5 do plano mestre.

| Gate | Situação e condição de liberação |
|---|---|
| G0 — plano e integração | **Satisfeito por DEC-045 em 15/10/2026.** OND-01 fornece organizações, autorização, auditoria/outbox e executor central; não criar alternativa local quando ainda ausentes. Alinhamento OND-01/02 continua obrigatório antes de scaffold/integração dependente. |
| G1 — bibliotecas/contratos | [T4](../../desenvolvimento/homologacao/02-transporte.md) prova transporte auxiliar, não enrollment/PKI. [T5](../../desenvolvimento/homologacao/03-persistencia.md) prova mecanismos, não login runtime próprio sem bypass. Aprovar dependências, contratos e parâmetros materiais antes das tarefas afetadas; não promover manifests/locks de prova ao produto. |
| G2 — chaves/PKI | PEN-004/013: emissão, prova de posse, recuperação/rotação, armazenamento protegido por SO, permissões e parâmetros de enrollment precisam de contrato revisado e prova. O fake de cofre T7 não libera armazenamento sensível de produto. |
| G3 — tempo | [T7](../../desenvolvimento/homologacao/05-confianca.md): faltam bootstrap seguro, âncora protegida/replay entre reinícios, rotação e runtime Windows. Não promover `TimeGuard` intra-instância à garantia entre boots. Operações dependentes continuam bloqueadas até evidência correspondente; persistência sintética pode ser planejada independentemente. |
| G4 — ambiente/evidências | [Conclusão parcial](../../desenvolvimento/homologacao/06-conclusao.md): T4/T5 Windows e Linux, T6 Windows, T7 e T8 passaram validação T2; hashes dos logs Linux T4/T5 conferem. T1/T3 possuem recibos próprios em estado BLOCKED para a execução histórica; T6 segue PARTIAL: revisão SOL/high aprovou a microprova, mas a distribuição das fontes no produto e o lifecycle de acessibilidade em páginas distintas ainda não foram comprovados. Reboot exige VM/máquina dedicada autorizada. |

Parâmetros ainda sem valor aprovado: limites/timeout/heartbeat/backoff, cotas/reserva/retomada, validade de vínculo/enrollment/certificado, retenção local confirmada, algoritmos/provedores de chaves e política de sessões concorrentes. T1 registra propostas e evidência para decisão; ausência não vira default. T6 WEB e pacotes de OND-00 permanecem pendentes, embora não sejam provas de spool.

## Propriedade e sequência

Os caminhos abaixo são **proposta de organização**, alinhada com OND-01, não scaffold existente. Na execução futura, o mesmo papel Integrador SERVER nomeado em OND-01 possui `Cargo.toml`, `Cargo.lock`, `Tarantula-SERVER/src/lib.rs`, `src/main.rs`, `src/agents/mod.rs` e `Tarantula-SERVER/crates/contracts/src/lib.rs`; alterações e merges são serializados entre as ondas. OND-01 entrega primeiro os tipos administrativos, persistência e migrações `0001`/`0002`; OND-02 integra depois seus tipos de agente e migração `0003`, após conferir a sequência real antes de aplicar. OND-01 mantém `identity.rs`, `authorization.rs`, `persistence.rs` e `protocol/admin.openapi.yaml`. OND-02 define semântica e ciclo de grants/enrollment e entrega a proposta de operação administrativa ao owner OpenAPI OND-01, sem especificação duplicada, editor concorrente ou autoridade paralela.

| Tarefa / owner | Arquivos de propriedade exclusiva na tarefa |
|---|---|
| T1 — SERVER/integrador | `Tarantula-SERVER/protocol/agent_session.proto`; `Tarantula-SERVER/crates/contracts/src/agent_session.rs`; `Tarantula-SERVER/crates/contracts/tests/agent_session.rs`; `docs/desenvolvimento/ond02-contratos.md` |
| T2 — SERVER | `Tarantula-SERVER/src/agents/enrollment.rs`; `Tarantula-SERVER/src/agents/bindings.rs`; `Tarantula-SERVER/migrations/0003_agent_identity_session.sql`; `Tarantula-SERVER/tests/agent_enrollment.rs` |
| T3 — SERVER | `Tarantula-SERVER/src/agents/session.rs`; `Tarantula-SERVER/tests/agent_session.rs` |
| T4 — AGENT | `Tarantula-AGENT/src/identity.rs`; `Tarantula-AGENT/src/storage.rs`; `Tarantula-AGENT/migrations/0001_organization_state.sql`; `Tarantula-AGENT/tests/organization_storage.rs` |
| T5 — AGENT | `Tarantula-AGENT/src/spool.rs`; `Tarantula-AGENT/tests/spool_recovery.rs` |
| T6 — AGENT + verificação | `Tarantula-AGENT/src/session.rs`; `Tarantula-AGENT/tests/session_recovery.rs`; `Tarantula-AGENT/tests/support/mod.rs`; `docs/desenvolvimento/ond02-verificacao.md` |

O owner AGENT cria/ajusta `Tarantula-AGENT/Cargo.toml`, `src/lib.rs` e `src/main.rs`; o mesmo Integrador SERVER de OND-01 mantém os manifests e módulos compartilhados SERVER/contracts, exclusivamente em fila serial, após os gates aplicáveis. Nome/número de migração deve ser conferido contra a sequência OND-01 antes da revisão final; conflito exige atualizar este mapa, não renumerar migração já aplicada. Aprovação do plano não aprova dependências: instalação e uso aguardam G1 e seleção humana pertinente.

Dependências: T1 → T2 → T3; T1 → T4 → T5; T3 + T5 → T6. T2/T4 podem executar em paralelo apenas após gates próprios, sem compartilhar manifests; wiring fica com integrador. T2 depende da autoridade/migrações OND-01 para integração real. Codificação/revisão seguem os papéis de AGENTS.md; não presumir que fallback autorizado somente para OND-00 se estende a esta onda.

## Tarefas após aprovação

### Task 1: Fixar contratos compartilhados e gates de execução

**Interfaces propostas:** `AgentId`, `OrganizationId`, `BindingRevision`, `SessionEpoch`, `BootId`, `EventId`; reutilizar tipos da OND-01 em vez de defini-los novamente. Mensagens `SessionHello`, `SessionAccepted`, `OrganizationBinding`, `PendingEnvelope`, `DurableReceipt` e erros estáveis têm campos, versões e limites registrados no `.proto` único. Identidade de peer vem do mTLS; organização declarada nunca autentica.

- [x] **Parte independente autorizada:** registrar em `ond02-contratos.md` as propostas de G1/G2, parâmetros pendentes, fornecedor/tipos comuns OND-01, operação administrativa proposta para emitir/revogar grant e quais operações exigem tempo comprovado. Documentar negociação de versão/capacidade, epoch central, identidade de boot/evento, revisão do vínculo, confirmação durável e recuperação de enrollment; não preencher números, APIs de biblioteca ou decisão de produto. Revisão independente SOL/high não encontrou bloqueio material; esclarecida a fronteira entre conservação do spool e acesso operacional ao conteúdo. Esta saída é proposta, não contrato aprovado nem scaffold.
- [ ] **Parte condicionada a G1/G2 e alinhamento OND-01:** após aprovar as decisões materiais e tipos comuns, registrar campos/versionamento no `.proto` único e módulo Rust, escrever testes `incompatible_major_is_rejected`, `unknown_capability_never_grants_scope`, `receipt_requires_matching_org_event_and_digest` e executar RED/GREEN com `rtk cargo test --manifest-path Tarantula-SERVER/crates/contracts/Cargo.toml --test agent_session`. Enum desconhecido não concede capacidade; versão principal incompatível falha explicitamente; ACK de canal não equivale a recibo durável. Erro de build/ambiente não conta como RED.
- [ ] Revisar assinaturas públicas e o mapa de arquivos com consumidores; commits futuros limitados aos arquivos próprios. **Done:** contratos testados, decisões referenciadas e gates abertos explicitamente registrados; nenhuma biblioteca candidata declarada aprovada.

### Task 2: Enrollment e vínculos sob autoridade SERVER

**Interfaces:** `enroll(request: EnrollmentRequest, context: EnrollmentContext) -> Result<EnrollmentResult, EnrollmentError>` e `resolve_binding(agent: AgentId, organization: OrganizationId) -> Result<AuthorizedBinding, BindingError>`, assíncronas quando houver I/O. T1 define os campos concretos após OND02-G2; `EnrollmentContext` inclui a autoridade aprovada, não um booleano fornecido pelo cliente. OND-02 define semântica, permissões e erros da emissão/revogação administrativa do grant; o endpoint entra na OpenAPI única pelo owner OND-01, e o mesmo Integrador SERVER faz o wiring sem duplicar autoridade.

- [ ] Escrever `grant_is_consumed_once_under_race`, `lost_response_recovers_same_enrollment`, `different_key_cannot_reuse_grant`, `binding_requires_current_authority`, `runtime_cannot_bypass_rls`; executar `rtk cargo test --manifest-path Tarantula-SERVER/Cargo.toml --test agent_enrollment` e registrar RED funcional.
- [ ] Implementar autorização de uso único por administrador, prova de posse e emissão conforme G2. Tratar falha do emissor e resposta perdida com estado persistido/idempotência: repetir a mesma solicitação autenticada não cria segunda identidade; outra chave/conteúdo é recusado. Não liberar segredos antes do vínculo.
- [ ] Persistir identidade global separada dos vínculos, revisão/revogação e sessão; domínio, auditoria e outbox usam a transação comum. Dados organizacionais têm FKs/escopo/RLS; login runtime não é proprietário, superusuário ou BYPASSRLS. Sem contexto/reuso da conexão não pode herdar A em B.
- [ ] Rodar novamente a suíte e revisar/commitar somente arquivos próprios. **Done:** identidade não concede vínculo implícito; consumo concorrente e perda de resposta têm resultado único verificável. Certificado vencido/perdido exige recuperação autorizada; nunca desativar validação TLS.

### Task 3: Sessão autenticada, revogação e reconexão

**Interfaces:** `open_session(peer: AuthenticatedAgent, hello: SessionHello) -> Result<SessionAccepted, SessionError>`; `authorize_frame(session: SessionContext, organization: OrganizationId, binding_revision: BindingRevision) -> Result<AuthorizedBinding, SessionError>`. Contextos são construídos pelo SERVER após validação; T1 fixa a política de concorrência antes da implementação.

- [ ] Escrever `invalid_expired_revoked_certificate_is_denied`, `payload_org_cannot_replace_binding`, `stale_epoch_is_rejected`, `duplicate_identity_follows_reviewed_policy`, `revocation_blocks_next_frame`, `reconnect_preserves_event_identity`; RED/GREEN por `rtk cargo test --manifest-path Tarantula-SERVER/Cargo.toml --test agent_session`.
- [ ] Implementar canal bidirecional iniciado pelo AGENT, negociação, heartbeat e limites configurados. Consultar vínculo/autorização atuais por operação; rejeitar epoch obsoleto sem assumir que epoch revoga instantaneamente agente offline. Não criar uma nova ocorrência por reconectar.
- [ ] Testar encerramento de sessão e restart do SERVER: revogação persiste, conexão antiga não adquire autorização nova e falha do banco não permite autenticação por cache irrestrito. Broker indisponível mantém outbox pendente sem inventar falha do commit concluído.
- [ ] Revisar/commitar arquivos próprios. **Done:** dois agentes/duas organizações não atravessam escopo; duplicidade detectada não é alegada como proteção absoluta contra roubo de chave/clonagem integral.

### Task 4: Identidade e armazenamento isolado por organização no AGENT

**Interfaces:** `open_organization(binding: VerifiedBinding, root: DataRoot, keys: OrganizationKeyAccess) -> Result<OrganizationStore, StorageError>`; `recover_identity(root: DataRoot) -> Result<AgentIdentity, IdentityError>`. G2 define backend/chaves; `VerifiedBinding` somente nasce após validar assinatura, destinatário, revisão e validade exigida.

- [ ] Escrever `two_orgs_have_distinct_databases_artifacts_and_keys`, `exclusive_agent_refuses_second_binding`, `foreign_database_is_rejected`, `junction_or_symlink_escape_is_denied`, `foreign_key_cannot_open_ciphertext`, `backup_without_key_cannot_open_content`; RED/GREEN por `rtk cargo test --manifest-path Tarantula-AGENT/Cargo.toml --test organization_storage`.
- [ ] Implementar raiz configurada validada, identidade de instância separada e subárvores organizacionais com `state.sqlite`, artefatos e referências de chaves próprias. Caminhos não derivam diretamente de texto arbitrário; conferir identidade organizacional dentro da base. Recusar redirecionamento para outra organização/fora da raiz e provar proteção contra troca durante abertura/gravação nos SOs suportados.
- [ ] Aplicar migração SQLite não destrutiva e recuperação sob identidade autorizada do serviço. Criptografia autenticada/backend de G2, sem criptografia própria, segredo em SQLite/log ou chave junto do backup. Cofre exclusivamente externo não cria cópia local; falha de chave de A não autoriza chave de B.
- [ ] Testar corrupção, permissão negada, migração interrompida e abertura em novo processo; preservar arquivo original, sinalizar organização afetada e continuar B quando independente. **Done:** prova com backend real aprovado; fake só permite testar contrato, não fechar G2 nem declarar armazenamento sensível pronto.

### Task 5: Spool durável, falta de espaço e recuperação

**Interfaces:** `enqueue(store: &mut OrganizationStore, envelope: PendingEnvelope, artifact: Option<EncryptedArtifact>) -> Result<PersistedPending, SpoolError>`; `apply_receipt(store: &mut OrganizationStore, receipt: DurableReceipt) -> Result<ReceiptOutcome, SpoolError>`. Somente `PersistedPending` confirma persistência local; tipos concretos vêm de T1/T4.

- [ ] Escrever `committed_pending_survives_process_kill`, `crash_between_file_and_commit_is_recovered`, `partial_artifact_has_no_durable_ack`, `disk_full_preserves_existing_pending`, `wrong_receipt_cannot_release_pending`, `repeated_receipt_is_idempotent`; RED/GREEN por `rtk cargo test --manifest-path Tarantula-AGENT/Cargo.toml --test spool_recovery -- --test-threads=1`.
- [ ] Implementar arquivo temporário/cifra/integridade, sincronização durável apropriada ao SO, finalização e transação curta; não confirmar antes do ponto contratado. Recuperar intermediários e distinguir órfão de arquivo referenciado. Testar encerramento de processo antes/depois de cada fronteira com handshake, sem depender de sleeps.
- [ ] Injetar SQLite cheio e falhas de escrita/fsync/rename em runtime descartável. Preservar pendências e sinalizar pausa; não expulsar dados antigos. Sinalizar degradação mesmo se não houver espaço para novo evento persistido; ao recuperar, registrar diagnóstico sem falso resultado de coleta.
- [ ] Marcar confirmação somente com recibo autenticado correspondente a organização/evento/hash e durabilidade central. Retenção/remoção local exige política revisada; enquanto ausente, não apagar. **Done:** nenhuma perda dos dados confirmados localmente; reinício mantém IDs, conteúdo e organização, sem renomear eventos antigos para o boot atual.

### Task 6: Recuperação integrada e pacote de evidências

**Interfaces:** cliente `connect_and_resume(identity: AgentIdentity, stores: OrganizationStores) -> Result<ResumeReport, SessionError>` consome T1/T3/T5. `OrganizationStores` agrega handles isolados, não banco único com filtro. Receptor durável sintético em `tests/support/mod.rs` serve somente aos testes; ingestão/artefatos reais ficam em OND-03.

- [ ] Escrever `lost_ack_replays_same_pending`, `reconnect_after_server_restart_preserves_scope`, `revoked_binding_preserves_history_without_new_access`, `new_process_does_not_reuse_temporal_trust`, `time_unknown_keeps_durable_storage_available`; RED/GREEN por `rtk cargo test --manifest-path Tarantula-AGENT/Cargo.toml --test session_recovery -- --test-threads=1`.
- [ ] Testar agente exclusivo e compartilhado com A/B: queda de transporte, resposta perdida, reinício de ambos os processos, corrupção/espaço/chave indisponível em A e B íntegra. Recibo da organização errada não confirma pendência. Histórico de vínculo revogado é preservado para reconciliação autorizada, sem transferi-lo para novo vínculo/organização.
- [ ] Testar relógio regressivo/intervalo desconhecido sem alterar relógio do host: nenhuma credencial/prazo renovado; operações dependentes suspensas e motivo explícito. Recuperar/inspecionar spool não exige conceder validade. Conexão TLS e envio que dependam de identidade temporal válida continuam sujeitos a G3; relógio injetado não fecha T7.
- [ ] Após ambiente dedicado autorizado, repetir persistência em reboot real, restauração de estado antigo e recuperação de chaves nas plataformas pertinentes. Registrar separadamente processo/reboot, ambiente auxiliar/SO alvo, PASS/FAIL/BLOCKED/NOT_RUN, hashes e assertions. Não reiniciar host/WSL global como efeito implícito.
- [ ] Executar `rtk cargo fmt --all -- --check`, suítes focais e `rtk cargo clippy --workspace --all-targets -- -D warnings` no workspace aprovado; conferir diff/segredos e commits próprios. **Done:** `ond02-verificacao.md` identifica tudo que foi efetivamente exercitado e os gates restantes; prova parcial não libera OND-02 completa nem os 30 dias.

## Cobertura e revisão final

| Fonte / item | Cobertura e limite |
|---|---|
| GOAL — OND-02 enrollment/sessão/restart/spool | T1–T6; produto somente após aprovação e gates pertinentes |
| REQ-009/012/016/019 | T2–T6: replay, mTLS/enrollment, isolamento e preservação sob disco cheio |
| REQ-006/017/023 | T1–T3: autoridade comum, auditoria e contratos; API administrativa integrada pelo owner OND-01 |
| REQ-008/010/011/013/027/032 | Base T1/T4–T6; autonomia, ingestão/upload real, cofres completos e aceite final permanecem OND-03/04/06/07, sem reduzir a primeira versão |
| RESEARCH — T4/T5/T7 e conclusão parcial | G1–G4: não promover allowlist de fixture, credencial administrativa do laboratório ou watermark em memória ao produto |
| CONTEXT — DEC-012/013/014/023/025/028/030/034/041/044 | Rust, monorepo, isolamento, persistência e autoridade preservados; S3 opcional não bloqueia o padrão local. A evidência de banco/artefato/chaves desta onda cobre apenas separação de dados; isolamento completo de agendas, trabalhos e credenciais, sob REQ-016/QUALIDADE, permanece para integração OND-03/04 e aceite OND-07. |
| CONTEXT — DEC-020/021/026/035/036/039/040/042 | G2/G3 e T4–T6: validade/chaves/plataformas, sem TTL inventado ou substituição da matriz |

A aprovação condicionada foi recebida em 15/10/2026. A parte documental proposta de T1 pode avançar; `.proto`, código, dependências e demais tarefas permanecem sujeitos a OND02-G1/2/3 e alinhamento OND-01. Contratos e mapa devem ser revisados antes de scaffold integrado. Nenhuma evidência auxiliar foi convertida em homologação do produto.
