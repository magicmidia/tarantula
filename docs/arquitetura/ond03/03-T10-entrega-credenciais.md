> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Entrega de credenciais, cofre do AGENT e cofre externo (03-T10)

Fontes: [DECISOES](../../DECISOES.md) DEC-021, 026, 036, 079, 082, 126, 127 (P-33). Código: SERVER
[`src/credential_delivery.rs`](../../../Tarantula-SERVER/src/credential_delivery.rs), migração
[`0130_credential_delivery.sql`](../../../Tarantula-SERVER/migrations/0130_credential_delivery.sql), bytes canônicos em
[`crates/contracts/src/credential_bundle.rs`](../../../Tarantula-SERVER/crates/contracts/src/credential_bundle.rs); AGENT `src/credential_bundle.rs`
(recebimento), `src/vault.rs` (cofre local e resolução por organização), `src/vault_external.rs` (cofre externo),
`vault_migrations/`. Provas: `tests/credential_delivery.rs` (SERVER, PostgreSQL), `tests/vault.rs`, `tests/vault_external.rs`,
`tests/credential_delivery_e2e.rs` (AGENT; SERVER real, PostgreSQL, cofre externo falso sobre TLS).

### Protocolo (1.2, aditivo; `PROTOCOL_MINOR = 2` nos dois lados)

`CredentialRequest` (AGENT→SERVER), `CredentialBundle` (SERVER→AGENT, resposta ao pedido), `CredentialAck` (AGENT→SERVER, sem resposta),
código `SESSION_ERROR_CREDENTIAL_UNAVAILABLE = 14`. Só valem numa sessão que negociou a versão menor ≥ 2; numa 1.1 o SERVER responde
"indisponível" e não emite nada. Um pedido é atendido por função Rust (`CredentialDelivery::bundle_for`), **sem endpoint HTTP**; a
sessão limita 64 pedidos por sessão (acima: `SESSION_ERROR_TEMPORARY`, tentar depois). **A recusa informa o motivo como código
fechado em `safe_message`** (`local_copy_not_authorized`, `credential_unavailable`, `credential_expired`, `not_linked`,
`binding_inactive`, `agent_not_current`, `duplicate_request`, `invalid_request`): o AGENT precisa dele para apagar uma cópia que não será mais
renovada (abaixo). Perfil de outra organização e perfil inexistente continuam respondendo igual (`credential_unavailable`).

**Política da organização (DEC-021, Revisão Sênior A1).** `credential_delivery_policy` (migração 0130): `local_copy_allowed`, padrão
**falso**; sem linha vale o padrão (revisão 1; a primeira escrita cria a linha na revisão 2). Com falso **nenhuma entrega ocorre**: a rotina
recusa `local_copy_not_authorized` (auditado). Leitura e escrita pelo administrador da organização ou global
(`Capability::CredentialPolicyManage`, `credential_policy.manage`; operador e leitor recebem 403, administrador de outra organização 404):
`GET|PUT /organizations/{o}/credential-policy` (`If-Match`, `Idempotency-Key`, corpo `{"local_copy_allowed": bool}`, Problem Details,
OpenAPI, linhas novas na matriz T-04). Auditoria `credential_policy.updated` (só o booleano e a revisão; o autor fica em `updated_by`) e
`credential_policy.read` quando o administrador global lê sem vínculo. Retirar a autorização faz o SERVER responder
`local_copy_not_authorized` e o AGENT apagar a cópia no próximo pedido.

### Criptografia

- **Chave de acordo EFÊMERA por pedido** (X25519, gerada no AGENT, só em memória, consumida ao abrir o pacote). *Desvio do briefing:* a
  `ring` 0.17 só expõe X25519 efêmero (sem importar chave privada) e nenhuma crate de acordo de chaves está no lockfile; uma chave
  persistente exigiria X25519 próprio ou crate nova. A forma efêmera dispensa registrar chave do AGENT no SERVER e dá sigilo
  prospectivo (um pacote antigo não abre mais, nem com o cofre do AGENT roubado). Custo: o SERVER só entrega a pedido do AGENT (o
  despachante pede ao AGENT que busque; a cópia local atende o período offline).
- **ECIES:** X25519 efêmero do SERVER + HKDF-SHA256 (sal `tarantula/credential-bundle/ecies/v1`, contexto = as duas chaves públicas) +
  AES-256-GCM. **AAD** = organização, perfil, pedido, AGENT de destino, revisão do segredo, emissão e validade (com prefixo de
  comprimento). **Assinatura:** Ed25519 da chave dedicada `TARANTULA_PACKAGE_SIGNING_KEY` (semente de 64 hex; independente de TOTP,
  credencial, artefato e PKI; o `serve` recusa igualdade com qualquer uma; ausente = entrega desligada, presente e inválida = não sobe)
  sobre AAD + chave pública do SERVER + chave pública do AGENT + nonce + texto cifrado, com rótulo próprio (domínio separado de futuros
  pacotes de operação). A chave pública que o AGENT confia é configuração do AGENT.
- O conteúdo cifrado é `{"v":1,"type":..,"username":..,"expires_at":..,"secret":{..}}` (o `secret` é o objeto que 03-T9 guarda).
- **Verificação no AGENT, antes de abrir ou gravar:** tamanhos → assinatura → destino (organização, perfil, pedido, AGENT) → validade
  comprovada no futuro com tempo confiável (`TrustedTime`; sem ele `time_unproven`, DEC-036) e prazo entre 1 s e 400 dias → AES-GCM → perfil
  bem formado. Só então `store`. **O instante vem de uma fonte, não de uma amostra guardada (M4):** `open`, `resolve` e `accept_into_vault` recebem um
`&dyn TimeSource` e pedem o instante na hora de CADA verificação; `GuardedTime` liga o `TrustedTimeGuard` ao produtor de amostras e aplica a
idade máxima da amostra a cada chamada (uma amostra velha deixa de provar validade). Os códigos (`bad_signature`, `wrong_destination`, `expired`, `time_unproven`, `undecryptable`,
  `stale_revision`, `malformed`, `storage_failed`) são a lista fechada do `CredentialAck`.

### SERVER (migração 0130)

`issue_credential_delivery` (SECURITY DEFINER) é o **único** caminho do processo do SERVER até o texto cifrado; autoriza e audita na mesma
chamada: identidade ativa na sessão corrente (`session_epoch`), vínculo ativo com a organização, organização ativa, perfil existente, não
excluído, não vencido, ligado a ao menos um ativo não excluído, `request_id` inédito. Validade = `min(agora + máximo, vencimento do perfil)`
(máximo padrão 90 dias, provisório; `with_max_validity_seconds`). *Desvio da nota do 03-T9:* não há `SELECT (nonce, ciphertext)` para o
runtime (a rotina definer é mais estreita: o runtime continua sem ler a coluna; teste prova). O acordo X25519/HKDF é feito **antes** de qualquer chamada ao banco (M1): chave de ordem baixa ou
inválida é `InvalidRequest` e não consome `request_id`, não grava entrega nem auditoria. `credential_deliveries` (só dono) registra
quem recebeu qual revisão e até quando; `record_credential_delivery_ack` aceita a confirmação uma vez, só do AGENT destinatário.
Auditoria sem ator (DEC-105): `credential.delivered`, `credential.delivery_refused` (com o motivo), `credential.delivery_acked`,
`credential.delivery_rejected_by_agent`; detalhes são ids, revisão, validade e código, nunca segredo. Uma recusa é gravada sob a
organização pedida **somente se o AGENT está vinculado a ela**; caso contrário (outra organização, vínculo inativo) sem organização
(L2: nada de um AGENT é escrito na trilha de uma organização que não é a dele). A auditoria e o livro-razão são evidência de melhor
esforço escrita pelo próprio runtime do SERVER: **não resistem a rollback ou reescrita por esse mesmo runtime** (M3).

### Cofre local do AGENT (`vault.sqlite`)

Um arquivo por organização, ao lado do spool (`<estado>/<organização>/vault.sqlite`), com migrações próprias em `vault_migrations/`
(*desvio:* não usa a numeração de `migrations/` do spool, para não colidir com outras trilhas nem editar o spool). AES-256-GCM com
subchave HKDF da chave da organização do `MasterKeyProvider` (distinta da do spool). Tipo, usuário e segredo só existem dentro do texto
cifrado; `credential_id`, `revision` e `valid_until` ficam em claro e entram na AAD da entrada (editar um deles, trocar o texto cifrado
entre perfis ou truncá-lo faz a entrada deixar de abrir). Uma prova de chave (`vault_meta`) faz uma cópia do arquivo sem a chave
(ou copiada para outra organização) falhar ao abrir. A escrita é um único `INSERT .. ON CONFLICT .. WHERE`: só vale
`(revisão, `issued_at`)` estritamente maior, onde `issued_at` é a emissão pelo SERVER (guardada e na AAD): **o pacote mais novo prevalece,
inclusive para ENCURTAR a validade** (M2); regressão ou repetição é `Stale`. `LocalVault::remove` e `apply_refusal` apagam a cópia quando o
SERVER recusa, sem permissão de retentar, por `credential_unavailable`, `credential_expired`, `not_linked` ou `local_copy_not_authorized`
(outros motivos, ou recusa retentável, não tocam a cópia): a cópia não é usada até vencer e, no escopo `Organization`, uma entrada morta
não mantém a organização suspensa para sempre.

### Modos por organização e expiração (`CredentialSource`)

| Modo | Fontes existentes | Comportamento |
|---|---|---|
| `LocalOnly` | só a cópia local | lê o cofre local |
| `ExternalOnly` | só o cofre externo | **não existe cópia local** (o construtor recusa as duas); externo fora do ar bloqueia a operação |
| `Combined` | os dois | externo primeiro; cópia local só se o externo está **inacessível** (rede, TLS, prazo, 5xx/429). 401/403/404/corpo inválido do cofre **não** caem para a cópia: a revogação no cofre vale |

Escolher `Combined` é a autorização explícita da cópia local (DEC-021). Credencial vencida **nunca** sai de `resolve`; o motivo é
`CredentialUnavailable::code()` (`credential_expired`, `credential_time_unproven`, `organization_credentials_suspended`,
`credential_not_found`, `external_vault_unreachable|denied|invalid`, `local_vault_failure`), que o chamador grava ao suspender a
operação (resultados já coletados não são tocados). `ExpirationScope::AffectedOperations` (padrão) suspende só o perfil vencido;
`Organization` suspende toda leitura **local** da organização enquanto houver cópia local vencida sem renovação (a renovação volta tudo).
A validade só é "comprovada" quando o intervalo inteiro do tempo confiável está antes de `valid_until`; no limite ou sem tempo é
`TimeUnproven`.

### Cofre externo (`vault_external.rs`, P-33)

KV v2 somente leitura: `GET /v1/<mount>/data/<prefixo>/<organização>/<perfil>`, cabeçalho `X-Vault-Token`. TLS só com a CA configurada
(nome e validade conferidos), HTTP/1.1 próprio, prazos de conexão (5 s) e total (10 s, 1–60 s configurável), cabeçalho ≤ 16 KiB, corpo ≤ 64 KiB,
sem redirecionamento, só `application/json`, `Transfer-Encoding` só `chunked` bem formado. O caminho é montado de segmentos com alfabeto
fechado (`[A-Za-z0-9._-]`, sem `.`/`..`; o id do perfil sem `.`). Token em arquivo absoluto, regular, sem symlink, ≤ 512 bytes, modo sem
acesso a grupo/outros (Unix), relido a cada pedido (rotação). Dados do segredo: `type`, `username`, `expires_at` (segundos Unix, texto,
opcional; vencido = nunca usado) e os campos do tipo, **todos texto**.

### Limites e itens abertos (03-T10)

- **Limite assumido (M3).** Um runtime do SERVER comprometido que detenha a chave de credenciais e a de assinatura e apresente um `agent_id`
  e `session_epoch` válidos obtém os segredos das organizações às quais esse AGENT está vinculado e ativo; a auditoria dele não prova o
  contrário.
- **Menor privilégio dentro da organização (dívida de produto).** Hoje qualquer perfil vinculado a algum ativo vivo da organização é
  entregável a qualquer AGENT vinculado a ela: não existe relação AGENT↔ativo geral. O alvo é entregar só os perfis dos ativos atendidos
  pelo AGENT (03-T13 / atribuição de ativos a AGENTs).
- **Ativação bloqueada até a multiplexação.** `request_credential` abre sessão própria (como a renovação) e, pela DEC-124, substitui a
  sessão de sincronização aberta. Não foi multiplexado no fluxo compartilhado nesta rodada: **não ligar o pedido no supervisor** antes de
  fazê-lo (pedir `CredentialRequest` no mesmo stream do `sync_stores`) ou aceitar `SESSION_ERROR_SUPERSEDED` repetível.
- **L3 (dívidas).** Não há limite por AGENT nem janela de tempo (só 64 pedidos por sessão; sessões são ilimitadas e cada recusa grava
  auditoria); `credential_deliveries` e as linhas `credential.delivery*` não têm retenção definida.
- **L4/L5.** O token do cofre externo no Windows não tem checagem de ACL; o host do cofre externo aceita só nome DNS ou IPv4
  (literal IPv6 é recusado na configuração, o cabeçalho `Host` não leva colchetes).
- **Sessão única por identidade (DEC-124).** `AgentSyncClient::request_credential` abre uma sessão própria (como a renovação) e por isso
  substitui uma sessão de sincronização aberta; a integração no supervisor deve fazer o pedido no fluxo da sessão compartilhada ou
  tolerar o `SESSION_ERROR_SUPERSEDED` repetível.
- **Política da organização** (modo, escopo de expiração, endereço/CA/token do cofre externo) é construída pelo chamador (`CredentialSource::new`);
  **não há** armazenamento no SERVER, API/WEB de administração, entrega assinada da política nem ligação no `config.toml` do AGENT.
  A chave pública de assinatura do SERVER também ainda não está no `config.toml`.
- **Quando pedir.** Nada agenda renovação: o despachante (03-T13) ou o supervisor deve pedir antes de `valid_until` (a cópia expira de
  verdade). Excluir/desvincular um perfil no SERVER só apaga a cópia do AGENT quando ele pedir de novo e receber a recusa (`apply_refusal`);
  até lá a cópia vale até o seu `valid_until`.
- **Reversão do arquivo.** Restaurar uma cópia antiga de `vault.sqlite` com a mesma chave devolve revisões antigas (sem contador monotônico
  fora do arquivo). `credential_deliveries` não tem retenção definida.
- **Windows:** o arquivo de token do cofre externo não tem verificação de ACL (só modo Unix); proteger por ACL do diretório de instalação.
- **SNMPv3 (requisito aberto de 03-T9):** engine ID por ativo, com alerta de mudança, **não** foi tratado aqui (exige campo de inventário).
- Rotação da `TARANTULA_PACKAGE_SIGNING_KEY` e a confiança do AGENT em mais de uma chave pública não existem (uma chave por instalação).

