> Parte do CONTRATO-OND-07. Um arquivo por tarefa. **Implementado (16/11/2026). Revisão do Sênior: pendente** (obrigatória: migração, credenciais, protocolo).

## Porta de gerência por ativo e segredo de elevação (`enable_secret`) (07-T20)

Fontes: DEC-113 (sistema 100% funcional), DEC-021 (cofre), [CONTRATO-INVENTARIO](../CONTRATO-INVENTARIO.md), [03-T9-credenciais](../ond03/03-T9-credenciais.md).
Duas lacunas do ambiente local `full`: o ativo não tinha porta de gerência (o AGENT usava a do modelo, SSH 22) e o cofre do AGENT entregava `enable_secret: None` (o modelo Cisco IOS falhava em `missing_credential`).

### Porta de gerência (`assets.management_port`)

- **Banco** (`0580_asset_management_port.sql`): coluna `integer` opcional com `CHECK (1..65535)`. Dois caminhos levam a porta ao AGENT, sem refazer `dispatch_candidates` (0420):
  - `dispatch_asset_ports(agente, época, organização, ativos[])` (`SECURITY DEFINER`, só `tarantula_runtime`): exige o contexto da organização e a sessão de AGENT válida (`agent_job_session`), e só devolve ativos dela, não excluídos, com porta. O SERVER a chama uma vez por lote em `dispatch.rs` e preenche `Assignment.port` (0 = sem porta) → `JobAssignment.port` (`agents.rs`). Cobre coleta manual, facts, `change.apply` e `neighbors.collect`.
  - `collection_schedule_entries` refeita da última definição (0541, lição 12a): cada ativo da agenda leva `management_port`. Vai em `ScheduleAssetRef.management_port` (campo 3, aditivo, `uint32`, 0 = nenhuma) do pacote de operação; a mudança da porta é mudança de conteúdo, logo nova revisão do pacote.
- **API** (`assets.rs`, `admin.openapi.yaml`): `management_port` em `Asset`, `AssetInput` e `AssetPatch` (`clear_fields` aceita `management_port`); fora de 1..65535 responde `400` com `errors.management_port = out_of_range`. CSV: sem coluna (a atualização por CSV não toca a porta). api-client, `forms_data.rs` da TUI (gerado) e o golden `device_edit_form_80x24.txt` seguem a OpenAPI; a CLI é genérica por operação.
- **AGENT** (`jobs.rs`, `schedule.rs`): `management_port(port, padrão)`: 0 = a do modelo; 1..65535 = a do ativo; qualquer outro valor falha fechado (`invalid_target`), nunca cai silenciosamente na porta do modelo. A ocorrência offline usa `Resolved.port`; uma porta > 65535 no pacote descarta a agenda (pacote malformado).
- **WEB**: campo "Porta de gerenciamento" no mesmo diálogo de dispositivo, linha no detalhe; o PHP só valida a forma (inteiro 1..65535) e envia inteiro (ou `clear_fields`).

### Segredo de elevação (`enable_secret`)

- Campo **opcional** do segredo de `ssh_password`, `ssh_key` e `telnet_password` (mesmo objeto `secret`, mesma cifra, mesma rotação por `PUT .../secret`, mesma auditoria: nenhum valor em log, auditoria ou resposta). Recusado nos demais tipos (`not_allowed`). `credential_profiles.rs` (`SecretInput`, `secret_field`), OpenAPI, api-client, CLI (`SECRET_FIELDS`), WEB (campo na lista de segredos do tipo).
- AGENT (`vault.rs`): o campo é aceito para esses tipos e entregue em `Credentials.enable_secret` (`ssh_password`/`telnet_password` por `into_collector_credentials`; `ssh_key` em `jobs.rs`). O coletor já o usava e o redigia da saída (`collector/engine.rs`).
- Sem o campo, nada muda: o modelo que o exige continua em `missing_credential`.

### Compatibilidade

SERVER e AGENT saem juntos. `JobAssignment.port` já existia no protocolo e o AGENT antigo já o lia, então com SERVER novo o AGENT antigo **já usa** a porta do ativo nos trabalhos despachados (coleta manual, mudança); só a agenda offline (campo 3 do pacote, ignorado por ele) continua na porta do modelo. O AGENT antigo **recusa** (falha fechada, `missing_credential`/credencial ilegível) uma credencial com `enable_secret`, que ele não conhece. SERVER antigo + AGENT novo: porta 0 e sem `enable_secret`, como antes.

### Revisão do Sênior (aplicada)

- M1: SNMP (UDP) nunca usa a porta de gerência; `management_port(transporte, …)` mantém a do modelo. Teste em `jobs::tests`.
- M2: mudar `management_port` desliga o interruptor Telnet do ativo como a troca de IP (gatilho `assets_terminal_telnet_off` refeito na própria 0580: `UPDATE OF management_ip, management_port` com `WHEN` em IP OU porta). Teste `terminal::changing_the_management_port_turns_telnet_off…` (controles: outro campo e a mesma porta não desligam).
- B1: `collections_api::the_asset_ports_routine_serves_only_a_live_session_in_its_own_organization` (controle positivo; contexto de outra organização `PTA20`; vínculo e identidade revogados `PTA01`; ativo de outra organização ausente; papel sem grant `42501`).
- B2: o `enable_secret` é plantado nas varreduras de segredo: `credential_profiles` (varredura de tabelas/respostas e a de auditoria) e `jobs_e2e::no_secret_reaches_the_log_the_local_table_or_the_server_rows`.
- B6: `enable_secret` com finalidade `git_export` responde `secret.enable_secret = not_allowed` (criação e troca do segredo).
- B3/B4: ver Dívidas.

### Provado / não provado

- Provado: `assets::tests` (faixa da porta, `clear_fields`), `credential_profiles::tests` (onde o `enable_secret` vale, vazio recusado, Debug sem valor, plaintext), `jobs::tests` e `schedule::tests` do AGENT (porta, ocorrência offline, porta inválida), `vault::tests` (entrega ao coletor, `https_basic` recusa); com banco descartável: `collections_api` (a oferta leva a porta do ativo e 0 sem porta) e `schedules_flow` (o pacote leva a porta e muda de revisão); `AssetsScreenTest`, `VueContractTest`.
- Não provado: coleta real em Cisco IOS com enable (sem equipamento nem persona com enable no simulador); a WEB ao vivo (sem navegador nesta rodada); desempenho de `dispatch_asset_ports` sob carga (uma chamada por lote de até 16 trabalhos, por chave primária da organização).

### Dívidas

- Uma porta só por ativo, para o SSH, Telnet ou HTTPS do fluxo executado (SNMP não a usa): se o mesmo equipamento precisar de SSH em uma porta e HTTPS em outra, é preciso um campo por transporte (decisão de produto). (B3)
- A confiança TLS de um ativo REST é por certificado e IP; mudar só a porta não a revoga. A importação CSV não traz a coluna e preserva a porta existente. (B4)
- `tools/dev_full.py` ainda usa as variantes `lab.*` do modelo; ver o relatório da trilha para o que trocar.

### Dívidas fechadas na trilha FIM-C (terminal na porta do ativo; rotação que preserva o `enable_secret`)

**Terminal na porta de gerência (migração `0600_terminal_management_port.sql`).** A autorização assinada do terminal levava sempre 22 (SSH) ou 23 (Telnet), e o AGENT só aceitava 22 em produção. Agora `terminal_authorization_prepare` (refeita da ÚLTIMA definição, a 0450; conferido em todas as migrações) assina para SSH `COALESCE(assets.management_port, 22)` e continua 23 para Telnet (o AGENT não serve terminal Telnet; a porta do ativo é a do SSH). A porta vem do inventário, lida pelo banco na emissão; nunca do navegador nem do corpo do pedido. O AGENT (`terminal_gate.rs`, passo 6) deixou de exigir 22: valida a porta do corpo assinado como entrada não confiável (1..=65535, 0 e acima disso `refused_address`) e MANTÉM a lista de negação fixa (`HARD_DENIED`, loopback incluso), o endereço igual ao do pacote e a recusa do próprio host: a porta não abre nada que a lista fecha (teste com loopback em 22 e 2222). Sem campo novo no protocolo. Limite declarado: o pacote do AGENT (`AssetAssignment`) não leva a porta, então o AGENT não confere a porta assinada contra o pacote como faz com o endereço; o valor continua sendo de um SERVER que assina (05-T1, M8: a checagem é de consistência, não defesa contra SERVER comprometido). Levar `management_port` em `AssetAssignment` (campo aditivo) fecharia isso e mudaria a revisão do pacote; fica como dívida. Prova: `tests/terminal.rs::the_signed_ssh_authorization_carries_the_management_port_of_the_asset_and_22_without_one` (controle: sem porta = 22), `Tarantula-AGENT/tests/terminal_gate.rs` (qualquer porta válida passa em produção; loopback e 0/70000 seguem recusados) e `terminal_gate::tests`.

**Rotação que preserva o `enable_secret`.** `PUT .../credentials/{id}/secret` trocava o objeto cifrado inteiro e quem girava só a senha perdia o `enable_secret`. Contrato: o `enable_secret` que o novo segredo não traz é MANTIDO (aberto para a revisão antiga na própria transação, como `seal_again`, e selado de novo com o resto para a nova revisão; o valor nunca sai do processo); `clear_fields: ["enable_secret"]` no corpo o remove (mesma convenção dos PATCH; junto de um `enable_secret` novo é `400 conflicts_with_clear`; tipo que não o aceita, `400 clear_fields = not_allowed`); um `enable_secret` novo o substitui. A auditoria `credential.secret_replaced` ganha `enable_secret: "preserved" | "removed"` (só isso; nada se registra quando não havia nenhum). OpenAPI (`CredentialSecretReplacement.clear_fields`), api-client (`CredentialSecretReplacementClearFieldsItem`), CLI (`credentials set-secret --set clear_fields='["enable_secret"]'`; a TUI ganha o campo opcional `clear_fields` no formulário de rotação, gerado) e WEB (a dica do campo na rotação diz "Em branco: mantém a senha de elevação atual"; sem controle novo). A WEB NÃO oferece a remoção do `enable_secret` (seria visual novo); remover = API/CLI, ou recriar o perfil. Prova: `tests/credential_profiles.rs::rotating_the_password_keeps_the_enable_secret_and_only_clear_fields_removes_it` (preserva, substitui, conflito, campo inválido, remove, perfil sem enable, auditoria sem valor) e `V4CredentialsTest`/`v4.test.mjs`.
