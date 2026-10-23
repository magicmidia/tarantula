# OND-02 — pacote de evidências de sessão e persistência

Atualizado em 21/10/2026. Este registro consolida somente verificações executadas no workspace Tarântula. PASS se aplica à assertion e ao ambiente descritos; não significa aceite de produção, compatibilidade universal ou fechamento de gate.

## Matriz de evidências

| Caso | Estado | Evidência executada | Limite da conclusão |
|---|---|---|---|
| ACK perdido, retomada e isolamento A/B | PASS | `shared_agent_recovers_lost_ack_without_crossing_organization_spools`: um processo filho do harness abre os dois spools com diretórios e chaves distintos, envia A ao receptor loopback que encerra sem ACK e termina. O pai reabre A/B, verifica EventIds e payloads, confirma B e reapresenta A. | Exercita o cliente Rust e os stores através de uma fronteira de processo; não inicia um serviço instalável do AGENT. Receptor sintético, sem broker ou rede de ativos. |
| Revogação durante stream gRPC aberto | PASS | `server_mtls_e2e`: PostgreSQL descartável, migrations 0001–0024, identidade/enrollment e PKI sintéticos. Revogar vínculo impede novo evento com rejeição `BINDING_REVOKED`, sem recibo e mantendo a pendência local; epoch obsoleto encerra a sessão. | Laboratório Windows/loopback; sem AGENT offline, broker, CA de produção ou equipamento real. |
| Persistência da revogação após reinício do SERVER | PASS | No mesmo `server_mtls_e2e`, o serviço inicial encerra e um processo filho inicia gRPC com o mesmo banco. A identidade revogada continua recusada; a pendência permanece no spool e o banco não registra recibo para ela. | Reinício do processo SERVER no host de teste. Não exercita reboot do host, restauração de backup ou outra plataforma. |
| Spool preservado após ACK perdido | PASS | A/B são fechados antes de iniciar o processo filho; após a saída, o pai reabre ambos e verifica ID e conteúdo. A confirmação de B não consome a pendência de A. | Não mede retenção prolongada nem volume correspondente a 30 dias. |
| Evento confirmado e retomada após saída abrupta do AGENT | PASS | `committed_pending_survives_process_kill` grava evento no processo filho e chama `process::exit` após o commit; o pai recupera conteúdo e proveniência. | Não simula falha de energia, crash do SO, falha física de fsync ou crash entre operações de arquivo e banco. |
| Falta de espaço SQLite | PASS | `sqlite_full_is_classified_and_preserves_existing_pending_events` limita o banco de teste, força `SQLITE_FULL` e reabre o store para conferir preservação do evento antigo. | Limite lógico de páginas, não esgotamento físico do volume nem limiar operacional/retomada de coleta. |
| Tempo desconhecido depois de novo boot | PARTIAL | `unknown_time_after_new_boot_keeps_spool_readable_without_reusing_old_trust` inicia um processo filho que reabre o spool, rejeita evidência identificada com o boot anterior, mantém a guarda sem tempo confiável e lê o evento pendente. O processo pai confirma que o conteúdo continua íntegro. | Boot e evidência são sintéticos; não comprovam âncora protegida/replay contra restauração, fonte temporal autenticada no serviço, reboot nem runtime temporal nas plataformas alvo. |
| Restauração de estado central antigo, rotação/recuperação de chaves e PKI completa | NOT_RUN | Não há recibo de homologação dessas operações nesta entrega. | Requer decisão e prova dos mecanismos e parâmetros de G2/G3. |
| Queda do broker, recuperação de entrega pendente e operação por 30 dias | NOT_RUN | Os testes de perda de ACK usam receptor gRPC sintético; não iniciam nem interrompem NATS JetStream nem executam carga de 30 dias. | Requisito permanece; teste curto não permite inferir duração ou capacidade. |
| Matriz Linux/Windows e reboot de host | PARTIAL | Suíte do workspace e provas focais foram executadas no Windows; PostgreSQL de integração ficou em Podman/WSL com bind somente em `127.0.0.1`. | O container Linux é ambiente auxiliar, não valida binários ou serviço Windows/Linux nativos. Linux nativo e reboot dedicado não foram testados nesta evidência; macOS é futuro. |

## Comandos e resultado

- `rtk proxy cargo test --workspace --offline --no-fail-fast --quiet` — 94 testes passaram em 25 suítes no Windows. Sem credenciais de teste, os E2Es que dependem de PostgreSQL não são executados; por isso `server_mtls_e2e` foi rodado separadamente.
- `rtk proxy cargo test -p tarantula-agent --lib shared_agent_recovers_lost_ack_without_crossing_organization_spools --offline -- --nocapture` — 1 teste passou, incluindo o processo filho e receptor loopback.
- `rtk proxy cargo test -p tarantula-agent --test spool_recovery unknown_time_after_new_boot_keeps_spool_readable_without_reusing_old_trust --offline -- --nocapture` — 1 teste passou; um processo filho rejeita evidência temporal do boot anterior e lê o spool durável com a guarda sem confiança.
- `rtk proxy cargo test -p tarantula-agent --test server_mtls_e2e --offline -- --test-threads=1` — 1 teste passou com `TARANTULA_TEST_MIGRATION_DATABASE_URL` e `TARANTULA_TEST_DATABASE_URL` apontadas ao PostgreSQL 18.6 descartável em loopback. O container foi removido depois; PKI e dados eram sintéticos.
- `rtk proxy cargo clippy --workspace --all-targets --offline -- -D warnings` — passou.
- `rtk proxy cargo fmt --all -- --check` — passou.

Os avisos do Cargo sobre hard links no cache incremental indicam cópia de arquivos no volume de trabalho; não são avisos de lint nem alteram os resultados dos comandos acima.

## Gates e conclusão

- **G1 — bibliotecas/contratos:** permanece aberto para as escolhas e parâmetros ainda não aprovados no contrato OND-02.
- **G2 — PKI/chaves:** permanece aberto para ciclo de vida, armazenamento protegido, rotação/recuperação e validação multiplataforma.
- **G3 — tempo:** permanece aberto para bootstrap sem relógio confiável, âncora/replay protegidos entre boots e runtime nas plataformas alvo.
- **G4 — ambiente/evidências:** permanece parcial. As provas acima são locais e não substituem as evidências T2/revisão independente de cada ambiente e assertion que estiverem pendentes.

Esta matriz não fecha OND-02, não declara serviço instalável do AGENT, não comprova coleta contínua por 30 dias e não autoriza acesso a redes ou ativos reais. A proposta de artefatos locais continua dependente do contrato de OND-03; nenhum formato de artefato foi introduzido por esta prova.
