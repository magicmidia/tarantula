# Referência da API administrativa e da CLI

Parte de [docs/operacao](README.md). A API REST/OpenAPI do SERVER é a **autoridade única** de dados, regras e autorização (DEC-034); a WEB, a CLI `tarantula` e a TUI são clientes dela. Este arquivo não tem regra própria: o contrato é `Tarantula-SERVER/protocol/admin.openapi.yaml` (versão do contrato `1.0.0`, servidor `/api/v1`) e a tabela de operações abaixo é **gerada** dele; `python -X utf8 tools/check_docs.py` falha se ela envelhecer.

Regra da v1 declarada no próprio OpenAPI: o documento cobre o que o código já implementa, não é prova de que toda a API prevista para a v1 existe. Contrato sem implementação não entra aqui.

## Convenções (DEC-034, aprovadas; o lint do contrato as confere)

| Tema | Regra | Onde está |
|---|---|---|
| Versão | Versão principal explícita no caminho: `/api/v1`. | OpenAPI `servers`, regra `OAS-01` de `Tarantula-SERVER/tools/openapi_lint.py` |
| Autenticação | `Authorization: Bearer <token>`. `POST /auth/login` (usuário e senha, mais o TOTP enquanto o segundo fator da conta está ligado, DEC-139) devolve um token opaco de sessão; o login é a única operação pública da API. | OpenAPI `security`, regra `SEC-01` |
| Sessão | 15 min de inatividade e 8 h absolutas (valor aprovado para prova, DEC-061; `expires_in` = 28800 s). Sessões simultâneas são permitidas e individualmente revogáveis. | `docs/arquitetura/ond06/06-T4-cli.md`, seção "Credenciais, sessão e perfis" |
| Paginação | Cursor opaco: parâmetros `cursor` e `limit`; resposta `{ "data": [...], "next_cursor": string ou null }`. Listas sem cursor só com a marca `x-bounded-list` e o motivo no contrato. | regras `PAG-01`, `PAG-02` |
| Concorrência otimista | Recurso com revisão devolve `ETag`; a mutação exige `If-Match`. Revisão velha: `412`; `If-Match` ausente: `428`. | regras `CONC-01` a `CONC-03` |
| Idempotência | Mutação exige `Idempotency-Key` (1 a 128 caracteres). Repetir a mesma chave com o mesmo corpo devolve a resposta guardada; a mesma chave com outro corpo é `409`. | regra `IDEM-01` |
| Erros | RFC 9457 (`application/problem+json`) com `type`, `title`, `status`, `detail` e `code` estável; todo `4xx`/`5xx` referencia `components.responses.Problem`. | regra `ERR-01` |
| Acesso de conta de serviço | Toda operação declara `x-service-access`: `role` (token de serviço alcança; papel, escopo e dono decidem), `denied` (fechada a token: `403 service_token_not_allowed`) ou `self` (o token lê a si mesmo). | regra `SVC-01`; `Tarantula-SERVER/src/service_routes.rs` |

**Ordem das respostas de erro** (lição repetida nas revisões, `docs/desenvolvimento/LICOES-REVISAO.md`, item 1): `401` antes de tudo; organização inexistente ou alheia `404` (a mesma resposta); capacidade que o papel não tem `403`; só então o corpo inválido `400`. Exceções declaradas em contrato: a busca global valida o **formato** da consulta antes de olhar a organização (07-T15), e o modo manutenção responde `503` antes da autenticação nas escritas.

**Operação em equipamento exige grant explícito com escopo e validade para todos os papéis**, inclusive Administrador global e da organização (DEC-126 #4): coleta, descoberta, terminal e aplicar mudança. A tabela abaixo mostra a capacidade; o grant é outra camada, decidida no SERVER.

**Falha ambígua** (rede cai depois do envio): o cliente repete com a mesma `Idempotency-Key` e obtém o mesmo efeito; sem chave (operação idempotente por natureza), consulte o recurso antes de repetir (`docs/arquitetura/ond06/06-T4-cli.md`).

## Operações (gerado)

Colunas: **Autorização de acesso** vem de `security` e `x-service-access`; **Capacidade** é a que o portão de conta de serviço exige, não a decisão final por papel (o papel e o grant são decididos no handler; a matriz de papéis está em `docs/arquitetura/CONTRATO-OND-01.md` e é testada em `Tarantula-SERVER/tests/authorization_matrix.rs`). O WebSocket do terminal (`GET /terminal/ws`) aparece como operação do contrato, **mas a camada real de WebSocket está desligada**: veja [operacao.md](operacao.md#terminal-remoto).

<!-- gerado:api:inicio -->
**291 operações** em 62 grupos, lidas de `Tarantula-SERVER/protocol/admin.openapi.yaml` (caminhos relativos a `/api/v1`). Capacidade = a que o portão de conta de serviço exige (`Tarantula-SERVER/src/service_routes.rs`); `—` = fechada a token ou sem escopo de capacidade; `n/d` = a rota não está na tabela do portão.

#### Grupo `agent-enrollment-grants` (3)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/agent-enrollment-grants` | `listAgentEnrollmentGrants` | sessão ou token de serviço | AgentManage | `tarantula agents enrollment-grants list` |
| POST | `/organizations/{organizationId}/agent-enrollment-grants` | `issueAgentEnrollmentGrant` | sessão ou token de serviço | AgentManage | `tarantula agents enrollment-grants issue` |
| DELETE | `/organizations/{organizationId}/agent-enrollment-grants/{grantId}` | `revokeAgentEnrollmentGrant` | sessão ou token de serviço | AgentManage | `tarantula agents enrollment-grants revoke` |

#### Grupo `agents` (10)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/agents` | `listAgents` | sessão ou token de serviço | AgentRead | `tarantula agents list` |
| GET | `/organizations/{organizationId}/agents/{agentId}` | `getAgent` | sessão ou token de serviço | AgentRead | `tarantula agents get` |
| PATCH | `/organizations/{organizationId}/agents/{agentId}` | `updateAgent` | sessão ou token de serviço | AgentManage | `tarantula agents update` |
| GET | `/organizations/{organizationId}/agents/{agentId}/bindings` | `getAgentBindings` | sessão ou token de serviço | AgentRead | `tarantula agents bindings` |
| GET | `/organizations/{organizationId}/agents/{agentId}/logs` | `getAgentLogs` | sessão ou token de serviço | AgentLogRead | `tarantula agents logs show` |
| GET | `/organizations/{organizationId}/agents/{agentId}/logs/download` | `downloadAgentLogs` | sessão ou token de serviço | AgentLogRead | `tarantula agents logs download` |
| POST | `/organizations/{organizationId}/agents/{agentId}/reconfirm-binding` | `reconfirmAgentBinding` | só sessão (token de serviço recusado) | — | `tarantula agents reconfirm-binding` |
| POST | `/organizations/{organizationId}/agents/{agentId}/reenrollment-grants` | `issueAgentReenrollmentGrant` | só sessão (token de serviço recusado) | — | `tarantula agents reenroll` |
| POST | `/organizations/{organizationId}/agents/{agentId}/revoke-binding` | `revokeAgentBinding` | só sessão (token de serviço recusado) | — | `tarantula agents revoke-binding` |
| POST | `/organizations/{organizationId}/agents/{agentId}/revoke-identity` | `revokeAgentIdentity` | só sessão (token de serviço recusado) | — | `tarantula agents revoke-identity` |

#### Grupo `alert-settings` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/alert-settings` | `getAlertSettings` | sessão ou token de serviço | AlertConfigManage | `tarantula alert-settings get` |
| PUT | `/organizations/{organizationId}/alert-settings` | `putAlertSettings` | sessão ou token de serviço | AlertConfigManage | `tarantula alert-settings set` |

#### Grupo `alerts` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/alerts` | `listAlerts` | sessão ou token de serviço | AlertRead | `tarantula alerts list` |
| GET | `/organizations/{organizationId}/alerts/{alertId}` | `getAlert` | sessão ou token de serviço | AlertRead | `tarantula alerts get` |
| POST | `/organizations/{organizationId}/alerts/{alertId}/acknowledge` | `acknowledgeAlert` | sessão ou token de serviço | AlertAcknowledge | `tarantula alerts acknowledge` |
| POST | `/organizations/{organizationId}/alerts/{alertId}/resolve` | `resolveAlert` | sessão ou token de serviço | AlertAcknowledge | `tarantula alerts resolve` |
| POST | `/organizations/{organizationId}/alerts/{alertId}/silence` | `silenceAlert` | sessão ou token de serviço | AlertAcknowledge | `tarantula alerts silence` |

#### Grupo `assets` (37)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/assets` | `listOrganizationAssets` | sessão ou token de serviço | AssetRead | `tarantula assets list` |
| POST | `/organizations/{organizationId}/assets` | `createOrganizationAsset` | sessão ou token de serviço | AssetCreate | `tarantula assets create` |
| GET | `/organizations/{organizationId}/assets/export` | `exportOrganizationAssets` | sessão ou token de serviço | AssetRead | `tarantula assets export` |
| POST | `/organizations/{organizationId}/assets/import` | `importOrganizationAssets` | sessão ou token de serviço | AssetCreate | `tarantula assets import` |
| GET | `/organizations/{organizationId}/assets/summary` | `summarizeOrganizationAssets` | sessão ou token de serviço | AssetRead | `tarantula assets summary` |
| DELETE | `/organizations/{organizationId}/assets/{assetId}` | `deleteOrganizationAsset` | sessão ou token de serviço | AssetDelete | `tarantula assets delete` |
| GET | `/organizations/{organizationId}/assets/{assetId}` | `getOrganizationAsset` | sessão ou token de serviço | AssetRead | `tarantula assets get` |
| PATCH | `/organizations/{organizationId}/assets/{assetId}` | `updateOrganizationAsset` | sessão ou token de serviço | AssetUpdate | `tarantula assets update` |
| GET | `/organizations/{organizationId}/assets/{assetId}/compliance` | `listAssetCompliance` | sessão ou token de serviço | PolicyRead | `tarantula assets compliance` |
| GET | `/organizations/{organizationId}/assets/{assetId}/configuration` | `getAssetConfiguration` | sessão ou token de serviço | ArtifactRead | `tarantula assets configuration` |
| GET | `/organizations/{organizationId}/assets/{assetId}/credentials` | `getAssetCredentials` | sessão ou token de serviço | CredentialRead | `tarantula assets credentials list` |
| POST | `/organizations/{organizationId}/assets/{assetId}/credentials` | `linkAssetCredential` | sessão ou token de serviço | CredentialManage | `tarantula assets credentials link` |
| DELETE | `/organizations/{organizationId}/assets/{assetId}/credentials/{credentialId}` | `unlinkAssetCredential` | sessão ou token de serviço | CredentialManage | `tarantula assets credentials unlink` |
| PATCH | `/organizations/{organizationId}/assets/{assetId}/credentials/{credentialId}` | `updateAssetCredential` | sessão ou token de serviço | CredentialManage | `tarantula assets credentials update` |
| GET | `/organizations/{organizationId}/assets/{assetId}/facts` | `listAssetFacts` | sessão ou token de serviço | AssetRead | `tarantula assets facts` |
| GET | `/organizations/{organizationId}/assets/{assetId}/host-keys` | `listAssetHostKeys` | sessão ou token de serviço | HostKeyRead | `tarantula assets host-keys list` |
| POST | `/organizations/{organizationId}/assets/{assetId}/host-keys` | `registerAssetHostKey` | sessão ou token de serviço | HostKeyManage | `tarantula assets host-keys register` |
| PATCH | `/organizations/{organizationId}/assets/{assetId}/host-keys/{hostKeyId}` | `decideAssetHostKey` | sessão ou token de serviço | HostKeyManage | `tarantula assets host-keys decide` |
| GET | `/organizations/{organizationId}/assets/{assetId}/neighbors` | `getAssetNeighbors` | sessão ou token de serviço | TopologyRead | `tarantula assets neighbors` |
| DELETE | `/organizations/{organizationId}/assets/{assetId}/rest-trust` | `revokeAssetRestTrust` | sessão ou token de serviço | HostKeyManage | `tarantula assets rest-trust revoke` |
| GET | `/organizations/{organizationId}/assets/{assetId}/rest-trust` | `getAssetRestTrust` | sessão ou token de serviço | HostKeyRead | `tarantula assets rest-trust get` |
| PUT | `/organizations/{organizationId}/assets/{assetId}/rest-trust` | `setAssetRestTrust` | sessão ou token de serviço | HostKeyManage | `tarantula assets rest-trust set` |
| POST | `/organizations/{organizationId}/assets/{assetId}/restore` | `restoreOrganizationAsset` | sessão ou token de serviço | AssetRestore | `tarantula assets restore` |
| GET | `/organizations/{organizationId}/assets/{assetId}/snmp-engine` | `getAssetSnmpEngine` | sessão ou token de serviço | HostKeyRead | `tarantula assets snmp-engine get` |
| PATCH | `/organizations/{organizationId}/assets/{assetId}/snmp-engine` | `decideAssetSnmpEngine` | sessão ou token de serviço | HostKeyManage | `tarantula assets snmp-engine decide` |
| GET | `/organizations/{organizationId}/assets/{assetId}/terminal-availability` | `getTerminalAvailability` | só sessão (token de serviço recusado) | — | `tarantula terminal availability` |
| GET | `/organizations/{organizationId}/assets/{assetId}/terminal-credentials` | `getTerminalCredentials` | só sessão (token de serviço recusado) | — | `tarantula terminal credentials get` |
| PUT | `/organizations/{organizationId}/assets/{assetId}/terminal-credentials` | `putTerminalCredentials` | só sessão (token de serviço recusado) | — | `tarantula terminal credentials set` |
| POST | `/organizations/{organizationId}/assets/{assetId}/terminal-sessions` | `createTerminalSession` | só sessão (token de serviço recusado) | — | `tarantula terminal sessions create` |
| GET | `/organizations/{organizationId}/assets/{assetId}/transport-policy` | `getAssetTransportPolicy` | sessão ou token de serviço | TransportPolicyRead | `tarantula assets transport-policy get` |
| PATCH | `/organizations/{organizationId}/assets/{assetId}/transport-policy` | `patchAssetTransportPolicy` | sessão ou token de serviço | TransportPolicyManage | `tarantula assets transport-policy set` |
| GET | `/organizations/{organizationId}/assets/{assetId}/versions` | `listAssetVersions` | sessão ou token de serviço | ArtifactRead | `tarantula assets versions list` |
| GET | `/organizations/{organizationId}/assets/{assetId}/versions/{versionId}` | `getAssetVersion` | sessão ou token de serviço | ArtifactRead | `tarantula assets versions get` |
| GET | `/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/content` | `getAssetVersionContent` | sessão ou token de serviço | ArtifactRead | `tarantula assets versions content` |
| DELETE | `/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/protection` | `unprotectConfigVersion` | sessão ou token de serviço | RetentionManage | `tarantula assets versions unprotect` |
| PUT | `/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/protection` | `protectConfigVersion` | sessão ou token de serviço | RetentionManage | `tarantula assets versions protect` |
| POST | `/organizations/{organizationId}/assets/{assetId}/versions/{versionId}/restore` | `restoreConfigVersion` | sessão ou token de serviço | ChangeApply | `tarantula assets versions restore` |

#### Grupo `audit-events` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/audit-events` | `listAuditEvents` | só sessão (token de serviço recusado) | — | `tarantula audit installation` |
| GET | `/organizations/{organizationId}/audit-events` | `listOrganizationAuditEvents` | sessão ou token de serviço | AuditRead | `tarantula audit list` |

#### Grupo `auth` (13)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| POST | `/auth/login` | `login` | pública (sem sessão) | — | `tarantula login` |
| POST | `/auth/logout` | `logout` | só sessão (token de serviço recusado) | — | `tarantula logout` |
| GET | `/auth/me` | `getCurrentIdentity` | só sessão (token de serviço recusado) | — | `tarantula whoami` |
| PATCH | `/auth/me` | `updateOwnProfile` | só sessão (token de serviço recusado) | — | `tarantula account profile update` |
| GET | `/auth/me/grants` | `listMyOperatorGrants` | só sessão (token de serviço recusado) | — | `tarantula account grants` |
| POST | `/auth/mfa/disable` | `disableOwnMfa` | só sessão (token de serviço recusado) | — | `tarantula account mfa disable` |
| POST | `/auth/mfa/enable` | `enableOwnMfa` | só sessão (token de serviço recusado) | — | `tarantula account mfa enable` |
| POST | `/auth/password` | `changeCurrentPassword` | só sessão (token de serviço recusado) | — | `tarantula account password change` |
| GET | `/auth/service-token` | `getOwnServiceToken` | token de serviço (o próprio) | — | `tarantula whoami` |
| GET | `/auth/sessions` | `listOwnSessions` | só sessão (token de serviço recusado) | — | `tarantula account sessions list` |
| POST | `/auth/sessions/revoke-others` | `revokeOtherSessions` | só sessão (token de serviço recusado) | — | `tarantula account sessions revoke-others` |
| DELETE | `/auth/sessions/{sessionId}` | `revokeOwnSession` | só sessão (token de serviço recusado) | — | `tarantula account sessions revoke` |
| POST | `/auth/totp` | `rotateCurrentTotp` | só sessão (token de serviço recusado) | — | `tarantula account totp rotate` |

#### Grupo `automation-authorizations` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/automation-authorizations` | `listAutomationAuthorizations` | só sessão (token de serviço recusado) | — | `tarantula automation-authorizations list` |
| POST | `/organizations/{organizationId}/automation-authorizations` | `createAutomationAuthorization` | só sessão (token de serviço recusado) | — | `tarantula automation-authorizations create` |
| DELETE | `/organizations/{organizationId}/automation-authorizations/{authorizationId}` | `revokeAutomationAuthorization` | só sessão (token de serviço recusado) | — | `tarantula automation-authorizations revoke` |
| GET | `/organizations/{organizationId}/automation-authorizations/{authorizationId}` | `getAutomationAuthorization` | só sessão (token de serviço recusado) | — | `tarantula automation-authorizations get` |
| PUT | `/organizations/{organizationId}/automation-authorizations/{authorizationId}` | `renewAutomationAuthorization` | só sessão (token de serviço recusado) | — | `tarantula automation-authorizations renew` |

#### Grupo `automation-settings` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/automation-settings` | `getAutomationSettings` | só sessão (token de serviço recusado) | — | `tarantula automation-settings get` |
| PUT | `/organizations/{organizationId}/automation-settings` | `putAutomationSettings` | só sessão (token de serviço recusado) | — | `tarantula automation-settings set` |

#### Grupo `change-cycle-blocks` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/change-cycle-blocks` | `listChangeCycleBlocks` | sessão ou token de serviço | ChangeRead | `tarantula change-cycle-blocks list` |
| POST | `/organizations/{organizationId}/change-cycle-blocks/{blockId}/release` | `releaseChangeCycleBlock` | sessão ou token de serviço | AutomationManage | `tarantula change-cycle-blocks release` |

#### Grupo `change-settings` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/change-settings` | `getChangeSettings` | sessão ou token de serviço | WritePolicyManage | `tarantula change-settings get` |
| PUT | `/organizations/{organizationId}/change-settings` | `putChangeSettings` | só sessão (token de serviço recusado) | — | `tarantula change-settings set` |

#### Grupo `change-windows` (6)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/change-windows` | `listChangeWindows` | sessão ou token de serviço | ScheduleRead | `tarantula change-windows list` |
| POST | `/organizations/{organizationId}/change-windows` | `createChangeWindow` | sessão ou token de serviço | ScheduleManage | `tarantula change-windows create` |
| GET | `/organizations/{organizationId}/change-windows/evaluate` | `evaluateChangeWindows` | sessão ou token de serviço | ScheduleRead | `tarantula change-windows evaluate` |
| DELETE | `/organizations/{organizationId}/change-windows/{windowId}` | `removeChangeWindow` | sessão ou token de serviço | ScheduleManage | `tarantula change-windows remove` |
| GET | `/organizations/{organizationId}/change-windows/{windowId}` | `getChangeWindow` | sessão ou token de serviço | ScheduleRead | `tarantula change-windows get` |
| PUT | `/organizations/{organizationId}/change-windows/{windowId}` | `replaceChangeWindow` | sessão ou token de serviço | ScheduleManage | `tarantula change-windows replace` |

#### Grupo `changelog` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/changelog` | `getChangelog` | só sessão (token de serviço recusado) | — | `tarantula changelog` |

#### Grupo `changes` (8)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/changes` | `listChanges` | sessão ou token de serviço | ChangeRead | `tarantula changes list` |
| POST | `/organizations/{organizationId}/changes` | `createChange` | sessão ou token de serviço | ChangeApply | `tarantula changes create` |
| POST | `/organizations/{organizationId}/changes/preview` | `previewChange` | sessão ou token de serviço | ChangeApply | `tarantula changes preview` |
| GET | `/organizations/{organizationId}/changes/{changeId}` | `getChange` | sessão ou token de serviço | ChangeRead | `tarantula changes get` |
| POST | `/organizations/{organizationId}/changes/{changeId}/cancel` | `cancelChange` | sessão ou token de serviço | ChangeManage | `tarantula changes cancel` |
| POST | `/organizations/{organizationId}/changes/{changeId}/confirm` | `confirmChange` | só sessão (token de serviço recusado) | — | `tarantula changes confirm` |
| POST | `/organizations/{organizationId}/changes/{changeId}/preview` | `previewExistingChange` | sessão ou token de serviço | ChangeApply | `tarantula changes preview-existing` |
| POST | `/organizations/{organizationId}/changes/{changeId}/resolve` | `resolveChange` | só sessão (token de serviço recusado) | — | `tarantula changes resolve` |

#### Grupo `collections` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/collections` | `listCollections` | sessão ou token de serviço | CollectionRead | `tarantula collections list` |
| POST | `/organizations/{organizationId}/collections` | `createCollection` | sessão ou token de serviço | CollectionRun | `tarantula collections create` |
| GET | `/organizations/{organizationId}/collections/{collectionId}` | `getCollection` | sessão ou token de serviço | CollectionRead | `tarantula collections get` |
| POST | `/organizations/{organizationId}/collections/{collectionId}/cancel` | `cancelCollection` | sessão ou token de serviço | PolicyManage | `tarantula collections cancel` |
| POST | `/organizations/{organizationId}/collections/{collectionId}/jobs/{jobId}/resolution` | `resolveUncertainJob` | sessão ou token de serviço | PolicyManage | `tarantula collections resolve` |

#### Grupo `compliance` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/compliance/changes` | `listComplianceChanges` | sessão ou token de serviço | PolicyRead | `tarantula compliance changes` |
| GET | `/organizations/{organizationId}/compliance/summary` | `getComplianceSummary` | sessão ou token de serviço | PolicyRead | `tarantula compliance summary` |

#### Grupo `credential-policy` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/credential-policy` | `getCredentialDeliveryPolicy` | sessão ou token de serviço | CredentialPolicyManage | `tarantula credential-policy get` |
| PUT | `/organizations/{organizationId}/credential-policy` | `putCredentialDeliveryPolicy` | sessão ou token de serviço | CredentialPolicyManage | `tarantula credential-policy set` |

#### Grupo `credentials` (6)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/credentials` | `listCredentials` | sessão ou token de serviço | CredentialRead | `tarantula credentials list` |
| POST | `/organizations/{organizationId}/credentials` | `createCredential` | sessão ou token de serviço | CredentialManage | `tarantula credentials create` |
| DELETE | `/organizations/{organizationId}/credentials/{credentialId}` | `deleteCredential` | sessão ou token de serviço | CredentialManage | `tarantula credentials delete` |
| GET | `/organizations/{organizationId}/credentials/{credentialId}` | `getCredential` | sessão ou token de serviço | CredentialRead | `tarantula credentials get` |
| PATCH | `/organizations/{organizationId}/credentials/{credentialId}` | `updateCredential` | sessão ou token de serviço | CredentialManage | `tarantula credentials update` |
| PUT | `/organizations/{organizationId}/credentials/{credentialId}/secret` | `replaceCredentialSecret` | sessão ou token de serviço | CredentialManage | `tarantula credentials set-secret` |

#### Grupo `diff` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| POST | `/organizations/{organizationId}/diff` | `compareTexts` | sessão ou token de serviço | AssetRead | `tarantula diff texts` |

#### Grupo `discovery-candidates` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/discovery-candidates` | `listDiscoveryCandidates` | sessão ou token de serviço | DiscoveryRead | `tarantula discovery candidates list` |
| GET | `/organizations/{organizationId}/discovery-candidates/{candidateId}` | `getDiscoveryCandidate` | sessão ou token de serviço | DiscoveryRead | `tarantula discovery candidates get` |
| POST | `/organizations/{organizationId}/discovery-candidates/{candidateId}/ignore` | `ignoreDiscoveryCandidate` | só sessão (token de serviço recusado) | — | `tarantula discovery candidates ignore` |
| POST | `/organizations/{organizationId}/discovery-candidates/{candidateId}/register` | `registerDiscoveryCandidate` | só sessão (token de serviço recusado) | — | `tarantula discovery candidates register` |
| POST | `/organizations/{organizationId}/discovery-candidates/{candidateId}/restore` | `restoreDiscoveryCandidate` | só sessão (token de serviço recusado) | — | `tarantula discovery candidates restore` |

#### Grupo `discovery-runs` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/discovery-runs` | `listDiscoveryRuns` | sessão ou token de serviço | DiscoveryRead | `tarantula discovery runs list` |
| POST | `/organizations/{organizationId}/discovery-runs` | `createDiscoveryRun` | só sessão (token de serviço recusado) | — | `tarantula discovery runs create` |
| GET | `/organizations/{organizationId}/discovery-runs/{runId}` | `getDiscoveryRun` | sessão ou token de serviço | DiscoveryRead | `tarantula discovery runs get` |
| POST | `/organizations/{organizationId}/discovery-runs/{runId}/cancel` | `cancelDiscoveryRun` | só sessão (token de serviço recusado) | — | `tarantula discovery runs cancel` |
| GET | `/organizations/{organizationId}/discovery-runs/{runId}/candidates` | `listDiscoveryRunCandidates` | sessão ou token de serviço | DiscoveryRead | `tarantula discovery runs candidates` |

#### Grupo `discovery-scopes` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/discovery-scopes` | `listDiscoveryScopes` | sessão ou token de serviço | DiscoveryRead | `tarantula discovery scopes list` |
| POST | `/organizations/{organizationId}/discovery-scopes` | `createDiscoveryScope` | só sessão (token de serviço recusado) | — | `tarantula discovery scopes create` |
| DELETE | `/organizations/{organizationId}/discovery-scopes/{scopeId}` | `removeDiscoveryScope` | só sessão (token de serviço recusado) | — | `tarantula discovery scopes remove` |
| GET | `/organizations/{organizationId}/discovery-scopes/{scopeId}` | `getDiscoveryScope` | sessão ou token de serviço | DiscoveryRead | `tarantula discovery scopes get` |
| PUT | `/organizations/{organizationId}/discovery-scopes/{scopeId}` | `updateDiscoveryScope` | só sessão (token de serviço recusado) | — | `tarantula discovery scopes replace` |

#### Grupo `git-destinations` (9)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/git-destinations` | `listGitDestinations` | sessão ou token de serviço | GitExportRead | `tarantula git-destinations list` |
| POST | `/organizations/{organizationId}/git-destinations` | `createGitDestination` | sessão ou token de serviço | GitExportManage | `tarantula git-destinations create` |
| DELETE | `/organizations/{organizationId}/git-destinations/{destinationId}` | `deleteGitDestination` | sessão ou token de serviço | GitExportManage | `tarantula git-destinations delete` |
| GET | `/organizations/{organizationId}/git-destinations/{destinationId}` | `getGitDestination` | sessão ou token de serviço | GitExportRead | `tarantula git-destinations get` |
| PATCH | `/organizations/{organizationId}/git-destinations/{destinationId}` | `updateGitDestination` | sessão ou token de serviço | GitExportManage | `tarantula git-destinations update` |
| POST | `/organizations/{organizationId}/git-destinations/{destinationId}/acknowledge-divergence` | `acknowledgeGitDestinationDivergence` | sessão ou token de serviço | GitExportManage | `tarantula git-destinations acknowledge-divergence` |
| GET | `/organizations/{organizationId}/git-destinations/{destinationId}/exports` | `listGitDestinationExports` | sessão ou token de serviço | GitExportRead | `tarantula git-destinations exports` |
| POST | `/organizations/{organizationId}/git-destinations/{destinationId}/run` | `runGitDestination` | sessão ou token de serviço | GitExportManage | `tarantula git-destinations run` |
| POST | `/organizations/{organizationId}/git-destinations/{destinationId}/test` | `testGitDestination` | sessão ou token de serviço | GitExportManage | `tarantula git-destinations test` |

#### Grupo `instance` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/instance` | `getInstanceSettings` | só sessão (token de serviço recusado) | — | `tarantula instance get` |
| PATCH | `/instance` | `changeInstanceSettings` | só sessão (token de serviço recusado) | — | `tarantula instance set` |

#### Grupo `maintenance` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/maintenance` | `getMaintenance` | só sessão (token de serviço recusado) | — | `tarantula maintenance get` |
| PATCH | `/maintenance` | `changeMaintenance` | só sessão (token de serviço recusado) | — | `tarantula maintenance set` |

#### Grupo `memberships` (3)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/memberships` | `listOrganizationMemberships` | sessão ou token de serviço | MembershipManage | `tarantula members list` |
| POST | `/organizations/{organizationId}/memberships` | `createOrganizationMembership` | sessão ou token de serviço | MembershipManage | `tarantula members add` |
| PATCH | `/organizations/{organizationId}/memberships/{userId}` | `updateOrganizationMembership` | sessão ou token de serviço | MembershipManage | `tarantula members update` |

#### Grupo `models` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/models` | `listDeviceModels` | só sessão (token de serviço recusado) | — | `tarantula models list` |
| GET | `/models/{modelSha256}` | `getDeviceModel` | só sessão (token de serviço recusado) | — | `tarantula models get` |

#### Grupo `notification-channels` (6)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/notification-channels` | `listNotificationChannels` | sessão ou token de serviço | NotificationManage | `tarantula notification-channels list` |
| POST | `/organizations/{organizationId}/notification-channels` | `createNotificationChannel` | sessão ou token de serviço | NotificationManage | `tarantula notification-channels create` |
| DELETE | `/organizations/{organizationId}/notification-channels/{channelId}` | `deleteNotificationChannel` | sessão ou token de serviço | NotificationManage | `tarantula notification-channels delete` |
| GET | `/organizations/{organizationId}/notification-channels/{channelId}` | `getNotificationChannel` | sessão ou token de serviço | NotificationManage | `tarantula notification-channels get` |
| PUT | `/organizations/{organizationId}/notification-channels/{channelId}` | `replaceNotificationChannel` | sessão ou token de serviço | NotificationManage | `tarantula notification-channels replace` |
| POST | `/organizations/{organizationId}/notification-channels/{channelId}/test` | `testNotificationChannel` | sessão ou token de serviço | NotificationManage | `tarantula notification-channels test` |

#### Grupo `notification-deliveries` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/notification-deliveries` | `listNotificationDeliveries` | sessão ou token de serviço | NotificationManage | `tarantula notification-deliveries list` |
| POST | `/organizations/{organizationId}/notification-deliveries/{deliveryId}/retry` | `retryNotificationDelivery` | sessão ou token de serviço | NotificationManage | `tarantula notification-deliveries retry` |

#### Grupo `notification-destinations` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/notification-destinations` | `listNotificationDestinations` | só sessão (token de serviço recusado) | — | `tarantula notification-destinations list` |
| POST | `/notification-destinations` | `createNotificationDestination` | só sessão (token de serviço recusado) | — | `tarantula notification-destinations create` |
| DELETE | `/notification-destinations/{destinationId}` | `deleteNotificationDestination` | só sessão (token de serviço recusado) | — | `tarantula notification-destinations delete` |
| PUT | `/notification-destinations/{destinationId}` | `replaceNotificationDestination` | só sessão (token de serviço recusado) | — | `tarantula notification-destinations replace` |

#### Grupo `notification-rules` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/notification-rules` | `listNotificationRules` | sessão ou token de serviço | NotificationManage | `tarantula notification-rules list` |
| POST | `/organizations/{organizationId}/notification-rules` | `createNotificationRule` | sessão ou token de serviço | NotificationManage | `tarantula notification-rules create` |
| DELETE | `/organizations/{organizationId}/notification-rules/{ruleId}` | `deleteNotificationRule` | sessão ou token de serviço | NotificationManage | `tarantula notification-rules delete` |
| PUT | `/organizations/{organizationId}/notification-rules/{ruleId}` | `replaceNotificationRule` | sessão ou token de serviço | NotificationManage | `tarantula notification-rules replace` |

#### Grupo `notifications` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/notifications` | `listNotifications` | só sessão (token de serviço recusado) | — | `tarantula notifications list` |
| POST | `/organizations/{organizationId}/notifications/read-all` | `readAllNotifications` | só sessão (token de serviço recusado) | — | `tarantula notifications read-all` |
| GET | `/organizations/{organizationId}/notifications/unread-count` | `getUnreadNotificationCount` | só sessão (token de serviço recusado) | — | `tarantula notifications unread-count` |
| POST | `/organizations/{organizationId}/notifications/{notificationId}/read` | `readNotification` | só sessão (token de serviço recusado) | — | `tarantula notifications read` |

#### Grupo `operator-grant-limits` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/operator-grant-limits` | `listOperatorGrantLimits` | sessão ou token de serviço | OperatorGrantManage | `tarantula operator-grants limits list` |
| PUT | `/organizations/{organizationId}/operator-grant-limits/{capability}` | `setOperatorGrantLimit` | sessão ou token de serviço | OperatorGrantManage | `tarantula operator-grants limits set` |

#### Grupo `operator-grants` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/operator-grants` | `listOperatorGrants` | sessão ou token de serviço | OperatorGrantManage | `tarantula operator-grants list` |
| POST | `/organizations/{organizationId}/operator-grants` | `createOperatorGrant` | sessão ou token de serviço | OperatorGrantManage | `tarantula operator-grants create` |
| DELETE | `/organizations/{organizationId}/operator-grants/{grantId}` | `revokeOperatorGrant` | sessão ou token de serviço | OperatorGrantManage | `tarantula operator-grants revoke` |
| GET | `/organizations/{organizationId}/operator-grants/{grantId}` | `getOperatorGrant` | sessão ou token de serviço | OperatorGrantManage | `tarantula operator-grants get` |
| PATCH | `/organizations/{organizationId}/operator-grants/{grantId}` | `updateOperatorGrant` | sessão ou token de serviço | OperatorGrantManage | `tarantula operator-grants update` |

#### Grupo `organizations` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations` | `listOrganizations` | só sessão (token de serviço recusado) | — | `tarantula organizations list` |
| POST | `/organizations` | `createOrganization` | só sessão (token de serviço recusado) | — | `tarantula organizations create` |
| GET | `/organizations/{organizationId}` | `getOrganization` | sessão ou token de serviço | (sem escopo) | `tarantula organizations get` |
| PATCH | `/organizations/{organizationId}` | `updateOrganization` | sessão ou token de serviço | OrganizationManage | `tarantula organizations update` |

#### Grupo `password-check` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/password-check` | `getOrganizationPasswordCheck` | sessão ou token de serviço | MembershipManage | `tarantula organizations password-check get` |
| PATCH | `/organizations/{organizationId}/password-check` | `changeOrganizationPasswordCheck` | sessão ou token de serviço | MembershipManage | `tarantula organizations password-check set` |
| GET | `/password-check` | `getPasswordCheckSettings` | só sessão (token de serviço recusado) | — | `tarantula password-check get` |
| PATCH | `/password-check` | `changePasswordCheckSettings` | só sessão (token de serviço recusado) | — | `tarantula password-check set` |

#### Grupo `policies` (22)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/policies` | `listPolicies` | sessão ou token de serviço | PolicyRead | `tarantula policies list` |
| POST | `/organizations/{organizationId}/policies` | `createPolicy` | sessão ou token de serviço | PolicyManage | `tarantula policies create` |
| GET | `/organizations/{organizationId}/policies/{policyId}` | `getPolicy` | sessão ou token de serviço | PolicyRead | `tarantula policies get` |
| DELETE | `/organizations/{organizationId}/policies/{policyId}/draft` | `discardPolicyDraft` | sessão ou token de serviço | PolicyManage | `tarantula policies draft discard` |
| POST | `/organizations/{organizationId}/policies/{policyId}/draft` | `restorePolicyDraft` | sessão ou token de serviço | PolicyManage | `tarantula policies draft restore` |
| PUT | `/organizations/{organizationId}/policies/{policyId}/draft` | `updatePolicyDraft` | sessão ou token de serviço | PolicyManage | `tarantula policies draft put` |
| POST | `/organizations/{organizationId}/policies/{policyId}/duplicate` | `duplicatePolicy` | sessão ou token de serviço | PolicyManage | `tarantula policies duplicate` |
| GET | `/organizations/{organizationId}/policies/{policyId}/exceptions` | `listPolicyExceptions` | sessão ou token de serviço | PolicyRead | `tarantula policies exceptions list` |
| POST | `/organizations/{organizationId}/policies/{policyId}/exceptions` | `createPolicyException` | sessão ou token de serviço | PolicyManage | `tarantula policies exceptions create` |
| DELETE | `/organizations/{organizationId}/policies/{policyId}/exceptions/{exceptionId}` | `revokePolicyException` | sessão ou token de serviço | PolicyManage | `tarantula policies exceptions revoke` |
| POST | `/organizations/{organizationId}/policies/{policyId}/from-diff` | `generatePolicyFromDiff` | sessão ou token de serviço | PolicyManage | `tarantula policies from-diff` |
| POST | `/organizations/{organizationId}/policies/{policyId}/import-reference` | `importPolicyReference` | sessão ou token de serviço | PolicyManage | `tarantula policies import-reference` |
| POST | `/organizations/{organizationId}/policies/{policyId}/publish` | `publishPolicy` | sessão ou token de serviço | PolicyManage | `tarantula policies publish` |
| GET | `/organizations/{organizationId}/policies/{policyId}/results` | `listPolicyResults` | sessão ou token de serviço | PolicyRead | `tarantula policies results` |
| POST | `/organizations/{organizationId}/policies/{policyId}/retire` | `retirePolicy` | sessão ou token de serviço | PolicyManage | `tarantula policies retire` |
| GET | `/organizations/{organizationId}/policies/{policyId}/revisions` | `listPolicyRevisions` | sessão ou token de serviço | PolicyRead | `tarantula policies revisions list` |
| GET | `/organizations/{organizationId}/policies/{policyId}/revisions/diff` | `comparePolicyRevisions` | sessão ou token de serviço | PolicyRead | `tarantula policies revisions diff` |
| GET | `/organizations/{organizationId}/policies/{policyId}/revisions/{revision}` | `getPolicyRevision` | sessão ou token de serviço | PolicyRead | `tarantula policies revisions get` |
| POST | `/organizations/{organizationId}/policies/{policyId}/simulate` | `simulatePolicy` | sessão ou token de serviço | PolicyManage | `tarantula policies simulate` |
| GET | `/organizations/{organizationId}/policies/{policyId}/simulations/{simulationId}` | `getPolicySimulation` | sessão ou token de serviço | PolicyManage | `tarantula policies simulations get` |
| GET | `/organizations/{organizationId}/policies/{policyId}/simulations/{simulationId}/affected` | `listPolicySimulationAffected` | sessão ou token de serviço | PolicyManage | `tarantula policies simulations affected` |
| POST | `/organizations/{organizationId}/policies/{policyId}/simulations/{simulationId}/cancel` | `cancelPolicySimulation` | sessão ou token de serviço | PolicyManage | `tarantula policies simulations cancel` |

#### Grupo `port-checks` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/port-checks` | `listPortChecks` | sessão ou token de serviço | DiscoveryRead | `tarantula port-checks list` |
| POST | `/organizations/{organizationId}/port-checks` | `createPortCheck` | só sessão (token de serviço recusado) | — | `tarantula port-checks create` |
| GET | `/organizations/{organizationId}/port-checks/{checkId}` | `getPortCheck` | sessão ou token de serviço | DiscoveryRead | `tarantula port-checks get` |
| POST | `/organizations/{organizationId}/port-checks/{checkId}/cancel` | `cancelPortCheck` | só sessão (token de serviço recusado) | — | `tarantula port-checks cancel` |

#### Grupo `problem-reports` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/problem-reports` | `listProblemReports` | só sessão (token de serviço recusado) | — | `tarantula problem-reports list` |
| POST | `/organizations/{organizationId}/problem-reports` | `createProblemReport` | só sessão (token de serviço recusado) | — | `tarantula problem-reports create` |
| GET | `/organizations/{organizationId}/problem-reports/{reportId}` | `getProblemReport` | só sessão (token de serviço recusado) | — | `tarantula problem-reports get` |
| GET | `/organizations/{organizationId}/problem-reports/{reportId}/download` | `downloadProblemReport` | só sessão (token de serviço recusado) | — | `tarantula problem-reports download` |

#### Grupo `recovery-material` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/recovery-material` | `getRecoveryMaterialState` | só sessão (token de serviço recusado) | — | `tarantula recovery-material status` |

#### Grupo `restore-hold` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/restore-hold` | `getRestoreHold` | só sessão (token de serviço recusado) | — | `tarantula restore-hold get` |
| POST | `/restore-hold/release` | `releaseRestoreHold` | só sessão (token de serviço recusado) | — | `tarantula restore-hold release` |

#### Grupo `retention` (3)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/retention/estimate` | `getRetentionEstimate` | sessão ou token de serviço | RetentionManage | `tarantula retention estimate` |
| POST | `/organizations/{organizationId}/retention/runs` | `runRetention` | sessão ou token de serviço | RetentionManage | `tarantula retention run` |
| POST | `/organizations/{organizationId}/retention/what-if` | `whatIfRetention` | sessão ou token de serviço | RetentionManage | `tarantula retention what-if` |

#### Grupo `retention-policy` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/retention-policy` | `getRetentionPolicy` | sessão ou token de serviço | RetentionRead | `tarantula retention policy get` |
| PUT | `/organizations/{organizationId}/retention-policy` | `putRetentionPolicy` | sessão ou token de serviço | RetentionManage | `tarantula retention policy set` |

#### Grupo `roles` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/roles` | `getRoleCatalog` | só sessão (token de serviço recusado) | — | `tarantula roles list` |

#### Grupo `schedule-policy` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/schedule-policy` | `getSchedulePolicy` | sessão ou token de serviço | ScheduleRead | `tarantula schedule-policy get` |
| PUT | `/organizations/{organizationId}/schedule-policy` | `updateSchedulePolicy` | sessão ou token de serviço | ScheduleManage | `tarantula schedule-policy set` |

#### Grupo `schedules` (10)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/schedules` | `listSchedules` | sessão ou token de serviço | ScheduleRead | `tarantula schedules list` |
| POST | `/organizations/{organizationId}/schedules` | `createSchedule` | sessão ou token de serviço | ScheduleManage | `tarantula schedules create` |
| DELETE | `/organizations/{organizationId}/schedules/{scheduleId}` | `removeSchedule` | sessão ou token de serviço | ScheduleManage | `tarantula schedules remove` |
| GET | `/organizations/{organizationId}/schedules/{scheduleId}` | `getSchedule` | sessão ou token de serviço | ScheduleRead | `tarantula schedules get` |
| PUT | `/organizations/{organizationId}/schedules/{scheduleId}` | `replaceSchedule` | sessão ou token de serviço | ScheduleManage | `tarantula schedules replace` |
| GET | `/organizations/{organizationId}/schedules/{scheduleId}/executions` | `listScheduleExecutions` | sessão ou token de serviço | ScheduleRead | `tarantula schedules executions list` |
| POST | `/organizations/{organizationId}/schedules/{scheduleId}/executions/{executionId}/cancel` | `cancelScheduleExecution` | sessão ou token de serviço | ScheduleManage | `tarantula schedules executions cancel` |
| POST | `/organizations/{organizationId}/schedules/{scheduleId}/pause` | `pauseSchedule` | sessão ou token de serviço | ScheduleManage | `tarantula schedules pause` |
| POST | `/organizations/{organizationId}/schedules/{scheduleId}/resume` | `resumeSchedule` | sessão ou token de serviço | ScheduleManage | `tarantula schedules resume` |
| POST | `/organizations/{organizationId}/schedules/{scheduleId}/run` | `runSchedule` | sessão ou token de serviço | ScheduleManage | `tarantula schedules run` |

#### Grupo `search` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/search` | `searchGlobal` | só sessão (token de serviço recusado) | — | `tarantula search` |

#### Grupo `second-factor-policy` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/second-factor-policy` | `getOrganizationSecondFactorPolicy` | só sessão (token de serviço recusado) | — | `tarantula organizations second-factor-policy get` |
| PATCH | `/organizations/{organizationId}/second-factor-policy` | `changeOrganizationSecondFactorPolicy` | só sessão (token de serviço recusado) | — | `tarantula organizations second-factor-policy set` |

#### Grupo `server-runs` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/server-runs` | `listServerRuns` | sessão ou token de serviço | ScheduleRead | `tarantula server-runs list` |

#### Grupo `service-accounts` (9)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/service-accounts` | `listServiceAccounts` | só sessão (token de serviço recusado) | — | `tarantula service-accounts list` |
| POST | `/organizations/{organizationId}/service-accounts` | `createServiceAccount` | só sessão (token de serviço recusado) | — | `tarantula service-accounts create` |
| DELETE | `/organizations/{organizationId}/service-accounts/{serviceAccountId}` | `revokeServiceAccount` | só sessão (token de serviço recusado) | — | `tarantula service-accounts revoke` |
| GET | `/organizations/{organizationId}/service-accounts/{serviceAccountId}` | `getServiceAccount` | só sessão (token de serviço recusado) | — | `tarantula service-accounts get` |
| PATCH | `/organizations/{organizationId}/service-accounts/{serviceAccountId}` | `updateServiceAccount` | só sessão (token de serviço recusado) | — | `tarantula service-accounts update` |
| POST | `/organizations/{organizationId}/service-accounts/{serviceAccountId}/adopt` | `adoptServiceAccount` | só sessão (token de serviço recusado) | — | `tarantula service-accounts adopt` |
| GET | `/organizations/{organizationId}/service-accounts/{serviceAccountId}/tokens` | `listServiceAccountTokens` | só sessão (token de serviço recusado) | — | `tarantula service-accounts tokens list` |
| POST | `/organizations/{organizationId}/service-accounts/{serviceAccountId}/tokens` | `issueServiceAccountToken` | só sessão (token de serviço recusado) | — | `tarantula service-accounts tokens issue` |
| DELETE | `/organizations/{organizationId}/service-accounts/{serviceAccountId}/tokens/{tokenId}` | `revokeServiceAccountToken` | só sessão (token de serviço recusado) | — | `tarantula service-accounts tokens revoke` |

#### Grupo `sites` (5)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/sites` | `listSites` | sessão ou token de serviço | SiteRead | `tarantula sites list` |
| POST | `/organizations/{organizationId}/sites` | `createSite` | sessão ou token de serviço | SiteManage | `tarantula sites create` |
| DELETE | `/organizations/{organizationId}/sites/{siteId}` | `deleteSite` | sessão ou token de serviço | SiteManage | `tarantula sites delete` |
| GET | `/organizations/{organizationId}/sites/{siteId}` | `getSite` | sessão ou token de serviço | SiteRead | `tarantula sites get` |
| PATCH | `/organizations/{organizationId}/sites/{siteId}` | `updateSite` | sessão ou token de serviço | SiteManage | `tarantula sites update` |

#### Grupo `status-agents` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/status-agents` | `listStatusAgents` | sessão ou token de serviço | StatusScheduleManage | `tarantula status-agents list` |

#### Grupo `status-schedules` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/status-schedules` | `listStatusSchedules` | sessão ou token de serviço | StatusScheduleManage | `tarantula status-schedules list` |
| POST | `/organizations/{organizationId}/status-schedules` | `createStatusSchedule` | sessão ou token de serviço | StatusScheduleManage | `tarantula status-schedules create` |
| DELETE | `/organizations/{organizationId}/status-schedules/{scheduleId}` | `revokeStatusSchedule` | sessão ou token de serviço | StatusScheduleManage | `tarantula status-schedules revoke` |
| PATCH | `/organizations/{organizationId}/status-schedules/{scheduleId}` | `updateStatusSchedule` | sessão ou token de serviço | StatusScheduleManage | `tarantula status-schedules update` |

#### Grupo `terminal` (1)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/terminal/ws` | `connectTerminalWebSocket` | pública (sem sessão) | — | (isenção na CLI) |

#### Grupo `terminal-sessions` (4)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/terminal-sessions` | `listTerminalSessions` | só sessão (token de serviço recusado) | — | `tarantula terminal sessions list` |
| GET | `/organizations/{organizationId}/terminal-sessions/{sessionId}` | `getTerminalSession` | só sessão (token de serviço recusado) | — | `tarantula terminal sessions get` |
| POST | `/organizations/{organizationId}/terminal-sessions/{sessionId}/close` | `closeTerminalSession` | só sessão (token de serviço recusado) | — | `tarantula terminal sessions close` |
| GET | `/organizations/{organizationId}/terminal-sessions/{sessionId}/recording` | `downloadTerminalRecording` | só sessão (token de serviço recusado) | — | `tarantula terminal sessions recording` |

#### Grupo `terminal-settings` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/terminal-settings` | `getTerminalSettings` | só sessão (token de serviço recusado) | — | `tarantula terminal settings get` |
| PUT | `/organizations/{organizationId}/terminal-settings` | `putTerminalSettings` | só sessão (token de serviço recusado) | — | `tarantula terminal settings set` |

#### Grupo `topology` (11)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/topology/graph` | `getTopologyGraph` | sessão ou token de serviço | TopologyRead | `tarantula topology graph` |
| GET | `/organizations/{organizationId}/topology/links` | `listTopologyLinks` | sessão ou token de serviço | TopologyRead | `tarantula topology links list` |
| POST | `/organizations/{organizationId}/topology/links` | `createTopologyLink` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology links create` |
| DELETE | `/organizations/{organizationId}/topology/links/{linkId}` | `deleteTopologyLink` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology links delete` |
| GET | `/organizations/{organizationId}/topology/links/{linkId}` | `getTopologyLink` | sessão ou token de serviço | TopologyRead | `tarantula topology links get` |
| PATCH | `/organizations/{organizationId}/topology/links/{linkId}` | `updateTopologyLink` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology links update` |
| POST | `/organizations/{organizationId}/topology/links/{linkId}/resolve` | `resolveTopologyLink` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology links resolve` |
| GET | `/organizations/{organizationId}/topology/nodes` | `listTopologyNodes` | sessão ou token de serviço | TopologyRead | `tarantula topology nodes list` |
| POST | `/organizations/{organizationId}/topology/nodes/{nodeId}/bind` | `bindTopologyNode` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology nodes bind` |
| POST | `/organizations/{organizationId}/topology/nodes/{nodeId}/unbind` | `unbindTopologyNode` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology nodes unbind` |
| POST | `/organizations/{organizationId}/topology/refresh` | `refreshTopology` | sessão ou token de serviço | CollectionRun | `tarantula topology refresh` |

#### Grupo `topology-settings` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/topology-settings` | `getTopologySettings` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology settings get` |
| PUT | `/organizations/{organizationId}/topology-settings` | `putTopologySettings` | sessão ou token de serviço | TopologyLinkManage | `tarantula topology settings set` |

#### Grupo `transport-policy` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/transport-policy` | `getOrganizationTransportPolicy` | sessão ou token de serviço | TransportPolicyRead | `tarantula transport-policy get` |
| PUT | `/organizations/{organizationId}/transport-policy` | `putOrganizationTransportPolicy` | sessão ou token de serviço | TransportPolicyManage | `tarantula transport-policy set` |

#### Grupo `users` (8)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/users` | `listUsers` | só sessão (token de serviço recusado) | — | `tarantula users list` |
| POST | `/users` | `createUser` | só sessão (token de serviço recusado) | — | `tarantula users create` |
| GET | `/users/{userId}` | `getUser` | só sessão (token de serviço recusado) | — | `tarantula users get` |
| PATCH | `/users/{userId}` | `updateUser` | só sessão (token de serviço recusado) | — | `tarantula users update` |
| GET | `/users/{userId}/memberships` | `listUserMemberships` | só sessão (token de serviço recusado) | — | `tarantula users memberships` |
| DELETE | `/users/{userId}/sessions` | `revokeUserSessions` | só sessão (token de serviço recusado) | — | `tarantula users sessions revoke-all` |
| GET | `/users/{userId}/sessions` | `listUserSessions` | só sessão (token de serviço recusado) | — | `tarantula users sessions list` |
| DELETE | `/users/{userId}/sessions/{sessionId}` | `revokeUserSession` | só sessão (token de serviço recusado) | — | `tarantula users sessions revoke` |

#### Grupo `write-authorizations` (3)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/write-authorizations` | `listWriteAuthorizations` | sessão ou token de serviço | ChangeRead | `tarantula write-authorizations list` |
| GET | `/organizations/{organizationId}/write-authorizations/{authorizationId}` | `getWriteAuthorization` | sessão ou token de serviço | ChangeRead | `tarantula write-authorizations get` |
| POST | `/organizations/{organizationId}/write-authorizations/{authorizationId}/revoke` | `revokeWriteAuthorization` | sessão ou token de serviço | ChangeManage | `tarantula write-authorizations revoke` |

#### Grupo `write-policy` (2)

| Método | Caminho | operationId | Autorização de acesso | Capacidade | CLI |
|---|---|---|---|---|---|
| GET | `/organizations/{organizationId}/write-policy` | `getWritePolicy` | sessão ou token de serviço | WritePolicyManage | `tarantula write-policy get` |
| PUT | `/organizations/{organizationId}/write-policy` | `putWritePolicy` | só sessão (token de serviço recusado) | — | `tarantula write-policy set` |

<!-- gerado:api:fim -->

## CLI `tarantula`

Binário único para CLI e TUI (`tarantula tui`). É cliente puro da API: valida só a forma antes de enviar, o SERVER decide. Comandos e opções em inglês; mensagens, ajuda e erros em português. Cada operação do OpenAPI tem comando (coluna **CLI** acima) ou isenção registrada em `Tarantula-SERVER/crates/cli/parity.json`; a ligação OpenAPI, CLI e TUI é conferida por `python -X utf8 Tarantula-SERVER/tools/check_parity.py --estrito --exigir-decisao --verificar-doc`. A ajuda real de cada comando é `tarantula <grupo> <verbo> --help`.

Gramática: `tarantula [GLOBAIS] <recurso> <verbo> [ARGS]`.

**Comandos locais** (não são operação da API): `profile add|list|use|remove`, `token store|forget`, `doctor` (diagnostica o **cliente**: URL, TLS, relógio, credencial, versão da API; não é o `tarantula-server doctor`), `status`, `sync` (atalho de `collections create` por filtro), `tui`, `version`, `login`, `logout`.

**Opções globais** (saída de `tarantula --help` de 13/11/2026):

| Opção | Efeito |
|---|---|
| `--profile NOME` | perfil (padrão: o de `profiles.json`) |
| `--server URL` | URL do SERVER (`https://`, ou `http://` só em loopback) |
| `-o, --organization ORG` | organização: o ID ou o nome exato |
| `--output human\|json\|ndjson` | `human` em terminal, `json` sem terminal; a forma estável para scripts é `--output` explícito |
| `--pretty`, `--no-color`, `--quiet` | formatação |
| `--timeout SEG` | tempo máximo de uma resposta |
| `--ca-file CAMINHO` | PEM de uma CA adicional (sem isto só valem as raízes embutidas) |
| `--yes` | dispensa a confirmação `[s/N]`; **não** dispensa `changes confirm` |
| `--wait`, `--wait-timeout SEG` | em operação aceita (`202`), espera o estado final lido do SERVER (padrão 300 s) |
| `--token-file CAMINHO`, `--token-stdin` | fonte do token de serviço (arquivo com modo 0600 em Unix, ou uma linha em stdin) |
| `--idempotency-key CHAVE`, `--if-match REVISÃO` | nas mutações; a revisão vem da leitura (`ETag`) |
| `--set CHAVE=VALOR`, `--data-file ARQUIVO` | corpo da mutação: campo de topo (nunca para segredo) ou JSON (`-` lê stdin) |

**Segredos nunca em argumento nem em variável de ambiente.** Não existe opção que receba o valor de senha, TOTP, segredo ou token: só fontes (`--password-stdin`, `--secret-stdin`, `--secret-file`, `--token-stdin`, `--token-file`) ou o prompt mascarado do terminal. A única variável sobre credencial é `TARANTULA_TOKEN_FILE` (um **caminho**). `login`, troca de senha, rotação de TOTP, criação de usuário, `changes confirm`/`resolve`, `change-settings set`, `write-policy set` e emissão/adoção de token de serviço **exigem terminal** (humano presente); sem terminal a CLI nunca pergunta e sai com 11. Fonte: `docs/arquitetura/ond06/06-T4-cli.md`, seções "Segredos nunca em `argv`" e "TTY × não-TTY".

**Credencial armazenada.** `tarantula login` guarda só o token de sessão (nunca a senha nem o TOTP) com a origem para a qual foi emitido; a CLI recusa enviá-lo a outra origem. Windows: cifrado com DPAPI. Linux: arquivo `0600` em diretório `0700` (leitura recusada se modo ou dono estiverem errados), ou `systemd-creds` por perfil (sem queda silenciosa para arquivo).

**Códigos de saída** (estáveis; contrato de `docs/arquitetura/ond06/06-T4-cli.md`):

| Código | Significado |
|---|---|
| 0 | sucesso (inclui `202` aceito sem `--wait`) |
| 1 | erro interno da CLI |
| 2 | uso inválido (sintaxe) |
| 3 | entrada recusada (`400`, `413`, `415`, `422`) ou configuração local inválida |
| 4 | não autenticado (`401`, sem credencial, sessão vencida) |
| 5 | proibido (`403`, inclui organização suspensa e `password_change_required`) |
| 6 | não encontrado (`404`, `410`) |
| 7 | conflito (`409`, `412`, `428`) |
| 8 | limite de taxa (`429`) |
| 9 | SERVER ou rede indisponível (`5xx`, DNS, TCP, TLS, tempo esgotado) |
| 10 | resposta fora do contrato |
| 11 | interação necessária ou negada (sem terminal, confirmação recusada, Ctrl-C) |
| 12 | aceito mas não concluído com sucesso (`--wait`) |
| 13 | resultado truncado (`--all` atingiu `--max-items`) |

Variáveis visuais da TUI: `TARANTULA_ASCII` e `TARANTULA_HIGH_CONTRAST`; perfis e credencial: `TARANTULA_PROFILE`, `TARANTULA_SERVER`, `TARANTULA_CONFIG_DIR` (tabela completa em [operacao.md](operacao.md#variáveis-de-ambiente)).

### Exemplos que foram lidos do `--help` real

```bash
tarantula maintenance get
tarantula maintenance set --if-match 3 --set enabled=true --set confirmation=LIGAR
tarantula --output json organizations list
tarantula search --help
tarantula models list
tarantula profile add --help
```

(`maintenance set` exige `--if-match`; a revisão vem de `maintenance get`. Não existe `--enabled`. Pede a prova da pessoa no terminal e, ao ligar ou desligar, `--set confirmation=LIGAR|DESLIGAR`.)

## CLI do console do SERVER: `tarantula-server`

Estes comandos **não** passam pela API: rodam no host do SERVER, com credenciais de banco que o serviço nunca recebe, e não devem ser confundidos com `tarantula`. Uso literal impresso pelo binário (13/11/2026):

| Comando | Uso | Credencial |
|---|---|---|
| `serve` | sobe o serviço | runtime (`TARANTULA_DATABASE_URL`) |
| `migrate` | sem argumento aplica as migrações; `migrate status [--json]` só lê; `migrate plan [--json]` só lê e dá o veredito do upgrade | dono do schema (`TARANTULA_MIGRATION_DATABASE_URL`) |
| `doctor [--json] [--offline]` | diagnóstico do SERVER (não é o `tarantula doctor`) | só lê |
| `config check [--json]` | valida o ambiente sem imprimir valores | só lê o ambiente |
| `backup create --out DIR [--artifacts DIR]`, `verify`, `restore`, `check`, `status`, `reconcile` | ver [backup-restauracao.md](backup-restauracao.md) | ver o próprio arquivo |
| `maintenance off` | saída de emergência do modo manutenção | dono do schema |
| `bootstrap` | cria o primeiro Administrador global (terminal obrigatório) | runtime |
| `recover-account`, `recover-with-material`, `rotate-recovery-material` | recuperação de conta (DEC-062, DEC-097, DEC-107) | console (`TARANTULA_RECOVERY_DATABASE_URL`) |
| `user set-mfa --login LOGIN --on\|--off` | liga ou desliga o segundo fator (TOTP) de uma conta, sem o código; encerra todas as sessões da conta (DEC-139) | console (`TARANTULA_RECOVERY_DATABASE_URL`), administrador global com senha |
| `keys rotate --key totp\|credential\|pki [--dry-run]` | gira uma chave de aplicação com o SERVER **parado** (`artifact` e `recording` recusam: dívida); ver [runbooks.md](runbooks.md#girar-uma-chave-de-aplicação) | dono do schema (`TARANTULA_MIGRATION_DATABASE_URL`) |
| `pki init-root\|sign-intermediate\|init-intermediate\|import-intermediate\|status\|revoke` | PKI dos AGENTs | ver [instalacao.md](instalacao.md#pki-dos-agents) |
| `models validate\|publish\|list\|attach-evidence\|set-maturity` | modelos de equipamento | ver [autoria-de-modelos.md](autoria-de-modelos.md) |
| `collections resolve --organization ID --collection ID --job ID --decision retry\|discard [--server 127.0.0.1:8080]` | decisão sobre coleta incerta no console | sessão no console |

## `tarantula-agent`

Uso impresso pelo binário (`Tarantula-AGENT/src/main.rs`): `tarantula-agent <run|check|init|time reset-anchor> --config <file.toml>`, `tarantula-agent diag --config <file.toml> --out <file.json>` e `tarantula-agent enroll --config <file.toml> (--token-stdin | --token-file <file>)`. O token nunca é argumento. Detalhes de cada código de saída: [operacao.md](operacao.md#diagnóstico-do-agent) e `docs/desenvolvimento/agent-servico.md`.
