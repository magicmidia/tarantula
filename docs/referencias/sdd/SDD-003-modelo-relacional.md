# Tarantula
## Modelo Relacional Completo / ERD
### System Design Document — SDD-003 v0.1

**Status:** Draft arquitetural implementável  
**Dependências:** SDD-001 — System Design Geral / SDD-002 — Master, Agent e gRPC  
**Banco principal:** PostgreSQL  
**Persistência de objetos:** S3-compatible Object Storage  
**Mensageria:** NATS JetStream  
**Arquitetura:** Multi-tenant-aware / Open-Core / Enterprise-ready

---

# 1. Objetivo

Este documento define o modelo relacional principal do Tarantula.

O banco deverá sustentar:

- organizações;
- usuários;
- AAA;
- assets;
- sites;
- grupos;
- interfaces;
- inventário;
- vendors;
- platforms;
- Device Models;
- Masters;
- Agents;
- sessões;
- jobs;
- attempts;
- dispatches;
- leases;
- artefatos;
- configurações;
- versionamento;
- diffs;
- mudanças;
- compliance;
- segurança;
- CVEs;
- lifecycle;
- automação;
- change requests;
- credenciais;
- integrações;
- notificações;
- relatórios;
- auditoria;
- licenciamento.

O PostgreSQL armazenará **metadados e estado transacional**.

Conteúdos grandes não deverão residir no PostgreSQL.

```text
PostgreSQL
├── metadata
├── indexes
├── relationships
├── states
├── jobs
├── findings
├── audit metadata
└── object references

Object Storage
├── raw configurations
├── sanitized configurations
├── command outputs
├── reports
├── evidence packs
├── model packages
├── policy packages
└── session recordings
```

---

# 2. Princípios do Modelo

## 2.1 UUIDv7

IDs principais utilizarão:

```text
UUIDv7
```

preferencialmente gerados pela aplicação.

Benefícios:

- não expõe cardinalidade;
- distribuição segura entre serviços;
- aproximadamente ordenável por tempo;
- melhor localidade de índice que UUIDv4;
- adequado ao ambiente distribuído Master/Agent.

---

# 3. Convenções

Tabelas:

```text
snake_case
plural
```

Exemplo:

```text
config_versions
credential_profiles
policy_rules
```

Primary key:

```text
id uuid
```

Tenant:

```text
organization_id uuid
```

Datas:

```text
created_at timestamptz
updated_at timestamptz
```

Soft delete quando aplicável:

```text
deleted_at timestamptz null
```

Eventos imutáveis normalmente não terão `updated_at`.

---

# 4. Timestamps

Usar sempre:

```text
timestamptz
```

Nunca:

```text
timestamp without time zone
```

para dados operacionais.

Banco trabalha em UTC.

Interface converte para timezone do usuário.

---

# 5. Enum Strategy

Evitar excessivo uso de PostgreSQL native enums.

Preferência:

```text
varchar + CHECK
```

Exemplo:

```sql
status varchar(32) NOT NULL
CHECK (
    status IN (
        'queued',
        'running',
        'succeeded',
        'failed'
    )
)
```

Motivo:

migrations e evolução do produto ficam mais simples.

Entidades customizáveis pelo usuário deverão usar tabelas de referência.

---

# 6. JSONB Strategy

JSONB será usado para:

- dados flexíveis;
- snapshots;
- vendor-specific metadata;
- configurações não relacionais;
- payloads pequenos.

Não deverá substituir modelagem relacional de elementos críticos.

Errado:

```text
assets.data
```

contendo todo o domínio.

Correto:

```text
assets
asset_interfaces
asset_addresses
asset_inventory_items
```

mais:

```text
assets.metadata jsonb
```

para propriedades secundárias.

---

# 7. Schemas PostgreSQL

Recomendo separar namespaces.

```text
public
```

não será o domínio inteiro.

Estrutura:

```text
iam
inventory
models
execution
configuration
security
automation
integration
reporting
audit
licensing
system
```

Isso melhora:

- organização;
- segurança;
- ownership;
- grants;
- migrations;
- documentação.

---

# 8. Visão Geral do ERD

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ ORGANIZATION_USERS : contains
    USERS ||--o{ ORGANIZATION_USERS : belongs

    ORGANIZATIONS ||--o{ SITES : owns
    ORGANIZATIONS ||--o{ ASSETS : owns

    SITES ||--o{ ASSETS : contains

    VENDORS ||--o{ PLATFORMS : provides
    PLATFORMS ||--o{ ASSETS : identifies

    ASSETS ||--o{ ASSET_INTERFACES : contains
    ASSETS ||--o{ ASSET_ADDRESSES : has
    ASSETS ||--o{ ASSET_INVENTORY_ITEMS : has

    ORGANIZATIONS ||--o{ AGENT_GROUPS : owns
    AGENT_GROUPS ||--o{ AGENTS : contains
    AGENTS ||--o{ AGENT_SESSIONS : establishes

    ASSETS ||--o{ CONFIG_VERSIONS : produces
    CONFIG_VERSIONS ||--o{ CONFIG_CHANGES : generates

    ASSETS ||--o{ JOBS : targets
    JOBS ||--o{ JOB_ATTEMPTS : attempts
    JOB_ATTEMPTS ||--o{ JOB_DISPATCHES : dispatches

    AGENTS ||--o{ JOB_DISPATCHES : executes

    JOBS ||--o{ ARTIFACTS : produces

    POLICY_RULES ||--o{ FINDINGS : detects
    ASSETS ||--o{ FINDINGS : contains

    CHANGE_REQUESTS ||--o{ CHANGE_REQUEST_ASSETS : targets
    ASSETS ||--o{ CHANGE_REQUEST_ASSETS : affected

    ORGANIZATIONS ||--o{ AUDIT_EVENTS : produces
```

---

# 9. IAM Domain

Schema:

```text
iam
```

---

# 10. organizations

Tenant fundamental.

```text
iam.organizations
```

Campos:

```text
id                      uuid PK
slug                    varchar(100)
name                    varchar(255)

status                  varchar(32)

default_timezone        varchar(64)
default_locale          varchar(16)

settings                jsonb

created_at              timestamptz
updated_at              timestamptz
deleted_at              timestamptz null
```

Constraints:

```text
UNIQUE(slug)
```

Status:

```text
active
suspended
disabled
```

---

# 11. users

Usuários são globais.

```text
iam.users
```

Campos:

```text
id
name
email

password_hash nullable

status

locale
timezone

last_login_at
password_changed_at

created_at
updated_at
deleted_at
```

Unique:

```text
lower(email)
```

---

# 12. organization_users

N:N usuário ↔ organização.

```text
iam.organization_users
```

Campos:

```text
id
organization_id FK
user_id FK

status

joined_at
last_access_at

created_at
updated_at
```

Unique:

```text
(organization_id, user_id)
```

---

# 13. roles

```text
iam.roles
```

Campos:

```text
id
organization_id nullable

key
name
description

system_role boolean

created_at
updated_at
```

`organization_id = NULL`:

role de sistema predefinida.

---

# 14. permissions

```text
iam.permissions
```

Exemplos:

```text
asset.view
config.view
config.restore
credential.manage
automation.execute
automation.approve
terminal.open
audit.view
```

Campos:

```text
id
key
description
```

---

# 15. role_permissions

```text
iam.role_permissions
```

PK composta lógica:

```text
role_id
permission_id
```

Unique:

```text
(role_id, permission_id)
```

---

# 16. organization_user_roles

```text
iam.organization_user_roles
```

Campos:

```text
organization_user_id
role_id
```

Unique:

```text
(organization_user_id, role_id)
```

---

# 17. authentication_identities

Suporte a múltiplas formas de login.

```text
iam.authentication_identities
```

Campos:

```text
id
user_id

provider_type
provider_id

external_subject
metadata jsonb

created_at
updated_at
```

Exemplos:

```text
password
oidc
saml
ldap
webauthn
```

---

# 18. service_accounts

Para automação e APIs.

```text
iam.service_accounts
```

Campos:

```text
id
organization_id

name
description

status

expires_at
last_used_at

created_at
updated_at
```

---

# 19. api_tokens

Guardar apenas hash.

```text
iam.api_tokens
```

Campos:

```text
id
organization_id

user_id nullable
service_account_id nullable

name
token_hash

scopes jsonb

expires_at
last_used_at
revoked_at

created_at
```

Constraint:

exatamente um:

```text
user_id
service_account_id
```

deve estar preenchido.

---

# 20. Inventory Domain

Schema:

```text
inventory
```

---

# 21. sites

```text
inventory.sites
```

Campos:

```text
id
organization_id

parent_site_id nullable

code
name
description

site_type

timezone

country_code
region
city
address

latitude nullable
longitude nullable

metadata jsonb

created_at
updated_at
deleted_at
```

Permite hierarquia:

```text
Brazil
 └── Recife
      └── DC-01
```

Unique:

```text
(organization_id, code)
```

---

# 22. locations

Opcional para granularidade física.

```text
inventory.locations
```

Exemplos:

```text
Building
Floor
Room
Rack
```

Campos:

```text
id
organization_id
site_id
parent_location_id

name
type

metadata

created_at
updated_at
```

---

# 23. vendors

Global.

```text
inventory.vendors
```

Campos:

```text
id
key
name
website
metadata
```

Exemplos:

```text
cisco
juniper
fortinet
aruba
mikrotik
```

---

# 24. platforms

```text
inventory.platforms
```

Campos:

```text
id
vendor_id

key
name

family
operating_system

metadata
```

Exemplo:

```text
cisco_iosxe
cisco_nxos
juniper_junos
fortinet_fortios
```

---

# 25. asset_models

Representa hardware/modelo comercial.

```text
inventory.asset_models
```

Campos:

```text
id
vendor_id
platform_id nullable

model_code
display_name

device_type
metadata
```

Exemplo:

```text
C9300-48P
MX204
FortiGate 100F
```

---

# 26. assets

Tabela central do inventário.

```text
inventory.assets
```

Campos:

```text
id
organization_id

site_id nullable
location_id nullable

vendor_id nullable
platform_id nullable
asset_model_id nullable

hostname
display_name

management_address inet nullable
management_port integer nullable

serial_number nullable
asset_tag nullable

os_version nullable
firmware_version nullable

role nullable

administrative_state
operational_state

criticality

environment

source

metadata jsonb

first_seen_at
last_seen_at

created_at
updated_at
deleted_at
```

---

# 27. Asset Administrative State

```text
planned
active
maintenance
decommissioning
decommissioned
```

---

# 28. Asset Operational State

```text
unknown
reachable
unreachable
degraded
auth_failed
collection_failed
```

---

# 29. Asset Criticality

```text
low
medium
high
critical
```

Ou futuramente tabela customizável.

---

# 30. Índices assets

Obrigatórios:

```text
(organization_id, hostname)

(organization_id, management_address)

(organization_id, site_id)

(organization_id, vendor_id)

(organization_id, platform_id)

(organization_id, operational_state)

(organization_id, criticality)
```

Parcial:

```text
WHERE deleted_at IS NULL
```

quando aplicável.

---

# 31. asset_addresses

Para assets com vários IPs.

```text
inventory.asset_addresses
```

Campos:

```text
id
organization_id
asset_id

address inet
prefix_length smallint nullable

type
is_management boolean
is_primary boolean

created_at
updated_at
```

Tipos:

```text
management
loopback
interface
service
other
```

---

# 32. asset_interfaces

```text
inventory.asset_interfaces
```

Campos:

```text
id
organization_id
asset_id

name
normalized_name

description

interface_type

mac_address macaddr nullable

admin_status
oper_status

speed_bps bigint nullable
mtu integer nullable

parent_interface_id nullable

metadata jsonb

first_seen_at
last_seen_at

created_at
updated_at
```

Unique:

```text
(asset_id, normalized_name)
```

---

# 33. interface_addresses

```text
inventory.interface_addresses
```

Campos:

```text
id
organization_id
interface_id

address inet
prefix_length smallint

is_primary boolean
```

---

# 34. asset_inventory_items

Hardware descoberto.

```text
inventory.asset_inventory_items
```

Exemplos:

- chassis;
- module;
- PSU;
- fan;
- SFP;
- line card.

Campos:

```text
id
organization_id
asset_id

parent_item_id nullable

item_type

name
description

manufacturer
model
serial_number
part_number
revision

slot

metadata jsonb

first_seen_at
last_seen_at
```

---

# 35. tags

```text
inventory.tags
```

Campos:

```text
id
organization_id

key
name
color
description
```

Unique:

```text
(organization_id, key)
```

---

# 36. asset_tags

```text
inventory.asset_tags
```

Campos:

```text
asset_id
tag_id
```

Unique:

```text
(asset_id, tag_id)
```

---

# 37. asset_groups

Grupos lógicos.

```text
inventory.asset_groups
```

Exemplo:

```text
All Core Routers
PCI Network
Branch Switches
Production Firewalls
```

Campos:

```text
id
organization_id

name
description

group_type

filter_expression jsonb nullable

created_at
updated_at
```

Tipos:

```text
static
dynamic
```

---

# 38. asset_group_members

Somente grupos estáticos precisam materializar membros explicitamente.

```text
inventory.asset_group_members
```

Campos:

```text
asset_group_id
asset_id
```

---

# 39. custom_field_definitions

```text
inventory.custom_field_definitions
```

Campos:

```text
id
organization_id

entity_type

key
name
data_type

required
validation jsonb

created_at
updated_at
```

---

# 40. custom_field_values

```text
inventory.custom_field_values
```

Campos:

```text
id
organization_id

definition_id

entity_type
entity_id

value jsonb
```

Unique:

```text
(definition_id, entity_type, entity_id)
```

---

# 41. Asset State History

Nunca depender apenas do status atual.

```text
inventory.asset_state_events
```

Campos:

```text
id
organization_id
asset_id

state_type
old_value
new_value

reason

observed_at
created_at
```

---

# 42. Device Model Domain

Schema:

```text
models
```

---

# 43. device_models

Identidade conceitual do driver.

```text
models.device_models
```

Campos:

```text
id

vendor_id
platform_id nullable

key
name
description

publisher_type
publisher_id nullable

status

created_at
updated_at
```

Exemplo:

```text
cisco-iosxe
```

---

# 44. device_model_versions

Versionamento imutável.

```text
models.device_model_versions
```

Campos:

```text
id
device_model_id

version

schema_version

content_hash
signature

artifact_id

minimum_agent_version nullable

status

published_at
created_at
```

Unique:

```text
(device_model_id, version)
```

Uma versão publicada não será editada.

---

# 45. device_model_capabilities

```text
models.device_model_capabilities
```

Campos:

```text
device_model_version_id
capability
version
```

Exemplo:

```text
config_backup
inventory
config_push
restore
```

---

# 46. device_model_tests

Metadados de fixtures/testes.

```text
models.device_model_tests
```

Campos:

```text
id
device_model_version_id

name

fixture_artifact_id
expected_result jsonb

status
last_run_at
```

---

# 47. Policy Domain

Policies permanecerão em:

```text
security
```

---

# 48. policy_packs

```text
security.policy_packs
```

Campos:

```text
id
organization_id nullable

key
name
description

publisher_type

created_at
updated_at
```

`organization_id NULL`:

pack global/oficial.

---

# 49. policy_pack_versions

```text
security.policy_pack_versions
```

Campos:

```text
id
policy_pack_id

version

artifact_id
content_hash
signature

status
published_at

created_at
```

---

# 50. policy_rules

Regra lógica.

```text
security.policy_rules
```

Campos:

```text
id
policy_pack_version_id

rule_key

title
description

severity

category

rule_type

definition jsonb

remediation jsonb

references jsonb

enabled_by_default

created_at
```

`definition` representa AST/configuração da Policy DSL.

---

# 51. policy_assignments

Define onde policies são aplicadas.

```text
security.policy_assignments
```

Campos:

```text
id
organization_id

policy_pack_version_id nullable
policy_rule_id nullable

target_type
target_id nullable

filter_expression jsonb nullable

enabled

created_at
updated_at
```

Target:

```text
organization
site
asset_group
asset
```

---

# 52. Execution Domain

Schema:

```text
execution
```

---

# 53. masters

```text
execution.masters
```

Campos:

```text
id

instance_id
boot_id

hostname
version

status

started_at
last_seen_at

metadata jsonb
```

Master não pertence necessariamente a tenant.

É infraestrutura da plataforma.

---

# 54. agent_groups

Representa conjunto HA de Agents.

```text
execution.agent_groups
```

Campos:

```text
id
organization_id

site_id nullable

name
description

selection_strategy

labels jsonb

created_at
updated_at
```

---

# 55. agents

```text
execution.agents
```

Campos:

```text
id
organization_id

agent_group_id nullable
site_id nullable

name

status

instance_id nullable
last_boot_id nullable

software_version
protocol_major
protocol_minor

hostname
os
architecture

labels jsonb
capabilities jsonb

enrolled_at
last_connected_at
last_seen_at

certificate_expires_at

created_at
updated_at
deleted_at
```

---

# 56. agent_status

Possíveis:

```text
enrolling
registered
connecting
ready
degraded
draining
quarantined
disconnected
revoked
upgrading
```

---

# 57. agent_certificates

Nunca armazenar private key.

```text
execution.agent_certificates
```

Campos:

```text
id
agent_id

serial_number

fingerprint_sha256

not_before
not_after

status

revoked_at
revocation_reason

created_at
```

---

# 58. enrollment_tokens

```text
execution.enrollment_tokens
```

Campos:

```text
id
organization_id

site_id nullable
agent_group_id nullable

token_hash

expires_at

max_uses
used_count

created_by

created_at
last_used_at
revoked_at
```

Nunca armazenar token plaintext.

---

# 59. agent_sessions

Histórico das sessões gRPC.

```text
execution.agent_sessions
```

Campos:

```text
id
agent_id
master_id

session_epoch bigint

boot_id
instance_id

protocol_major
protocol_minor

connected_at
last_heartbeat_at
disconnected_at

disconnect_reason

remote_address inet nullable

metadata jsonb
```

Unique:

```text
(agent_id, session_epoch)
```

---

# 60. agent_presence

Projeção atual opcional.

```text
execution.agent_presence
```

Campos:

```text
agent_id PK

master_id
session_id

session_epoch

state

last_heartbeat_at

active_jobs
available_slots

load jsonb

updated_at
```

Esse estado também poderá existir no NATS KV.

A tabela é projeção operacional, não audit log.

---

# 61. agent_capabilities

Caso precisemos consultar capabilities relacionalmente:

```text
execution.agent_capabilities
```

Campos:

```text
agent_id
capability
version
```

Unique:

```text
(agent_id, capability)
```

---

# 62. asset_agent_assignments

Determina execução preferencial/permitida.

```text
execution.asset_agent_assignments
```

Campos:

```text
id
organization_id

asset_id

agent_group_id nullable
agent_id nullable

priority

created_at
```

Pode indicar:

```text
asset → agent group
```

ou exceção:

```text
asset → specific agent
```

---

# 63. jobs

Representa intenção de negócio.

```text
execution.jobs
```

Campos:

```text
id
organization_id

asset_id nullable

job_type

priority
risk_class

status

requested_by_user_id nullable
requested_by_service_account_id nullable

source

parameters jsonb

scheduled_for nullable

deadline_at nullable

correlation_id

parent_job_id nullable

workflow_run_id nullable

created_at
started_at nullable
completed_at nullable
```

---

# 64. Job Status

```text
queued
dispatching
running
succeeded
failed
cancelled
timed_out
reconciliation_required
```

---

# 65. Job Source

```text
user
scheduler
api
event
workflow
system
```

---

# 66. job_attempts

Cada tentativa lógica.

```text
execution.job_attempts
```

Campos:

```text
id
job_id

attempt_number

state

started_at
finished_at

failure_code nullable

execution_certainty nullable

retryable nullable

created_at
```

Unique:

```text
(job_id, attempt_number)
```

---

# 67. job_dispatches

Representa envio para Agent.

```text
execution.job_dispatches
```

Campos:

```text
id
job_attempt_id

agent_id
master_id nullable

state

lease_id
lease_expires_at

fencing_token bigint

version bigint

dispatched_at
accepted_at nullable
started_at nullable
finished_at nullable

created_at
```

---

# 68. job_dispatches Indexes

```text
(agent_id, state)

(state, lease_expires_at)

(job_attempt_id)

(lease_id)
```

---

# 69. Fencing Token

Incrementado por job/recurso.

Não utilizar timestamp.

Deverá vir de contador transacional.

---

# 70. job_events

Event stream operacional.

```text
execution.job_events
```

Campos:

```text
occurred_at timestamptz
id uuid

organization_id
job_id
attempt_id nullable
dispatch_id nullable

event_type

sequence bigint nullable

payload jsonb

created_at
```

Essa tabela é candidata forte a particionamento mensal.

---

# 71. job_event_deduplication

Event IDs devem ser únicos.

Em tabela particionada por data, exclusividade global pode ficar inconveniente.

Podemos manter:

```text
execution.processed_events
```

Campos:

```text
event_id PK
processed_at
```

com retenção limitada.

---

# 72. execution_resource_locks

Para impedir operações conflitantes.

```text
execution.resource_locks
```

Campos:

```text
id

organization_id

resource_type
resource_id

lock_mode

job_id
dispatch_id

fencing_token

acquired_at
expires_at
```

Resource:

```text
asset
interface
site
agent
```

---

# 73. execution_authorizations

Para operações críticas assinadas.

```text
execution.execution_authorizations
```

Campos:

```text
id
organization_id

job_id

authorization_hash

signature
signing_key_id

valid_from
valid_until

approved_by

created_at
```

Enterprise.

---

# 74. Agent Local Jobs

A persistência SQLite do Agent não será espelhada linha por linha no PostgreSQL.

PostgreSQL mantém estado global.

Agent mantém:

```text
accepted job cache
local outbox
spool
```

independentemente.

---

# 75. Configuration Domain

Schema:

```text
configuration
```

---

# 76. artifacts

Metadados de qualquer objeto grande.

```text
configuration.artifacts
```

Campos:

```text
id
organization_id

artifact_type

storage_provider
storage_bucket
storage_key

content_hash_sha256

uncompressed_size
stored_size

compression
encryption_scheme

encryption_key_reference nullable

media_type nullable

status

created_by_job_id nullable

created_at
verified_at nullable
deleted_at nullable
```

---

# 77. Artifact State

```text
pending
uploading
verified
failed
quarantined
deleted
```

---

# 78. Artifact Deduplication

Default:

```text
tenant-scoped deduplication
```

Unique candidato:

```text
(organization_id, artifact_type, content_hash_sha256)
```

Não deduplicar automaticamente entre tenants.

Motivo:

deduplicação cross-tenant pode criar:

- leakage por timing;
- complexidade jurídica;
- conflito com criptografia por tenant.

---

# 79. config_objects

Representa conteúdo lógico de uma configuração.

```text
configuration.config_objects
```

Campos:

```text
id
organization_id

raw_artifact_id
sanitized_artifact_id nullable

content_hash
normalized_hash nullable

format

created_at
```

---

# 80. config_versions

Versão histórica da configuração.

```text
configuration.config_versions
```

Campos:

```text
id
organization_id
asset_id

config_object_id

previous_version_id nullable

sequence_number bigint

source

device_model_version_id nullable

agent_id nullable
job_id nullable

collected_at

device_observed_at nullable

is_changed
is_significant_change

raw_hash
normalized_hash nullable

change_count nullable

collection_duration_ms nullable

metadata jsonb

created_at
```

Unique:

```text
(asset_id, sequence_number)
```

---

# 81. Imutabilidade de config_versions

Após inserção/finalização:

```text
UPDATE proibido
DELETE restrito
```

Mudanças de retenção devem atuar no ciclo de vida do artefato de forma controlada.

Idealmente trigger opcional:

```text
prevent_config_version_update()
```

---

# 82. config_version_chain

Pode ser inferido por:

```text
previous_version_id
```

O ledger criptográfico precisa adicionalmente:

```text
configuration.config_ledger_entries
```

---

# 83. config_ledger_entries

```text
id
organization_id
asset_id
config_version_id

previous_entry_hash nullable
entry_hash

signature nullable
signing_key_id nullable

created_at
```

Unique:

```text
config_version_id
```

---

# 84. asset_configuration_state

Projeção rápida.

```text
configuration.asset_configuration_state
```

Campos:

```text
asset_id PK
organization_id

current_version_id
previous_version_id nullable

last_success_at
last_attempt_at

last_status

change_detected_at nullable

backup_health

updated_at
```

Evita consultas complexas para dashboards.

---

# 85. config_changes

Representa diferença entre duas versões.

```text
configuration.config_changes
```

Campos:

```text
id
organization_id
asset_id

from_version_id
to_version_id

detected_at

change_type

severity
risk_score nullable

changed_lines
added_lines
removed_lines

is_authorized nullable

probable_actor_id nullable

summary nullable

semantic_summary jsonb nullable

diff_artifact_id nullable

created_at
```

Unique:

```text
(from_version_id, to_version_id)
```

---

# 86. config_change_items

Semantic Diff.

```text
configuration.config_change_items
```

Campos:

```text
id
config_change_id

category
object_type
object_key

operation

old_value jsonb nullable
new_value jsonb nullable

severity

security_relevant boolean

line_start nullable
line_end nullable

metadata jsonb
```

Exemplo:

```text
category = vlan
object_type = interface
object_key = Gi0/1
operation = changed
```

---

# 87. config_change_correlations

Correlações externas.

```text
configuration.config_change_correlations
```

Campos:

```text
id
config_change_id

correlation_type

external_system nullable
external_id nullable

actor nullable

confidence numeric(5,4)

evidence jsonb

created_at
```

Tipos:

```text
tacacs
radius
jira
servicenow
syslog
automation
user
```

---

# 88. Config Search

Raw configuration não será indexada diretamente no PostgreSQL.

Criar projeções sanitizadas.

```text
configuration.config_search_documents
```

Campos:

```text
id
organization_id
asset_id
config_version_id

search_text tsvector
metadata jsonb

created_at
```

Opcional dependendo do modo de segurança.

Escala maior poderá migrar para OpenSearch.

---

# 89. Runtime State

```text
configuration.state_snapshots
```

Campos:

```text
id
organization_id
asset_id

snapshot_type

artifact_id nullable
parsed_data jsonb nullable

device_model_version_id nullable

collected_at
expires_at nullable

job_id nullable
```

Tipos:

```text
interfaces
routing
bgp
inventory
environment
vlan
lldp
```

---

# 90. Current Asset Facts

Para fatos consultados frequentemente:

```text
inventory.asset_facts
```

Campos:

```text
id
organization_id
asset_id

key
value jsonb

source

observed_at
expires_at nullable
```

Unique:

```text
(asset_id, key)
```

---

# 91. Security Domain

Schema:

```text
security
```

---

# 92. evaluations

Cada execução de compliance.

```text
security.evaluations
```

Campos:

```text
id
organization_id

asset_id
config_version_id nullable

policy_pack_version_id

job_id nullable

status

started_at
completed_at

rules_total
rules_passed
rules_failed
rules_skipped

score nullable

created_at
```

---

# 93. evaluation_results

Resultado por regra.

```text
security.evaluation_results
```

Campos:

```text
id
evaluation_id
policy_rule_id

status

severity

evidence jsonb nullable

message nullable

created_at
```

Status:

```text
pass
fail
skip
error
not_applicable
```

---

# 94. findings

Finding representa problema persistente no tempo.

```text
security.findings
```

Campos:

```text
id
organization_id

asset_id
policy_rule_id nullable

finding_key

category
severity

status

title
description

first_seen_at
last_seen_at
resolved_at nullable

current_evaluation_result_id nullable

risk_score nullable

metadata jsonb

created_at
updated_at
```

---

# 95. Finding Key

Deve permitir deduplicação lógica.

Exemplo:

```text
asset_id
+
rule
+
object identity
```

Hash possível:

```text
SHA256(asset + rule + normalized resource)
```

Unique:

```text
(organization_id, finding_key)
```

para findings abertos conforme regra de implementação.

---

# 96. Finding Status

```text
open
acknowledged
accepted_risk
remediated
false_positive
suppressed
```

---

# 97. finding_occurrences

Histórico.

```text
security.finding_occurrences
```

Campos:

```text
id
finding_id
evaluation_result_id nullable
config_version_id nullable

observed_at

evidence jsonb
```

---

# 98. finding_exceptions

```text
security.finding_exceptions
```

Campos:

```text
id
organization_id

finding_id nullable
policy_rule_id nullable

target_type
target_id

reason

approved_by

valid_from
expires_at nullable

created_at
revoked_at nullable
```

---

# 99. security_scores

Projeção histórica.

```text
security.security_scores
```

Campos:

```text
id
organization_id
asset_id

score

configuration_score
vulnerability_score
lifecycle_score
compliance_score

calculation_version

calculated_at
```

---

# 100. vulnerability_catalog

Global.

```text
security.vulnerability_catalog
```

Campos:

```text
id

cve_id

published_at
modified_at

cvss_score nullable
severity

description

metadata jsonb
```

Unique:

```text
cve_id
```

---

# 101. vulnerability_sources

```text
security.vulnerability_sources
```

Exemplos:

```text
NVD
CISA KEV
Vendor Advisory
```

---

# 102. vulnerabilities_assets

Correlação asset ↔ CVE.

```text
security.asset_vulnerabilities
```

Campos:

```text
id
organization_id
asset_id
vulnerability_id

status

confidence

matched_by

first_seen_at
last_seen_at

resolved_at nullable

metadata jsonb
```

---

# 103. lifecycle_products

Global/vendor data.

```text
security.lifecycle_products
```

Campos:

```text
id

vendor_id
asset_model_id nullable

product_name
version_expression nullable

end_of_sale nullable
end_of_support nullable
end_of_security_support nullable

source

metadata jsonb
```

---

# 104. asset_lifecycle_matches

```text
security.asset_lifecycle_matches
```

Campos:

```text
id
organization_id
asset_id
lifecycle_product_id

confidence

matched_at
```

---

# 105. Secret Detection

```text
security.secret_exposures
```

Campos:

```text
id
organization_id

asset_id
config_version_id

secret_type

severity

line_number nullable

fingerprint

status

first_seen_at
last_seen_at

created_at
```

Nunca armazenar o segredo detectado.

Somente:

```text
fingerprint
location
classification
```

---

# 106. Change Management / Automation

Schema:

```text
automation
```

---

# 107. change_requests

```text
automation.change_requests
```

Campos:

```text
id
organization_id

number
title
description

status

risk_level

requested_by

maintenance_start nullable
maintenance_end nullable

external_ticket_type nullable
external_ticket_id nullable

rollback_plan text nullable

created_at
updated_at
submitted_at nullable
approved_at nullable
completed_at nullable
```

Unique:

```text
(organization_id, number)
```

---

# 108. Change Request Status

```text
draft
pending_approval
approved
scheduled
executing
verifying
succeeded
failed
rolled_back
cancelled
```

---

# 109. change_request_assets

```text
automation.change_request_assets
```

Campos:

```text
change_request_id
asset_id
```

---

# 110. change_approvals

```text
automation.change_approvals
```

Campos:

```text
id
change_request_id

approver_user_id

decision

comment

decided_at

created_at
```

Decision:

```text
approved
rejected
```

---

# 111. workflow_definitions

```text
automation.workflow_definitions
```

Campos:

```text
id
organization_id

name
description

version

definition jsonb

status

created_at
updated_at
```

---

# 112. workflow_versions

Preferível separar identidade da versão.

```text
automation.workflow_versions
```

Campos:

```text
id
workflow_definition_id

version

definition jsonb

content_hash

published_at nullable

created_at
```

---

# 113. workflow_runs

```text
automation.workflow_runs
```

Campos:

```text
id
organization_id

workflow_version_id

change_request_id nullable

status

requested_by

started_at
completed_at nullable

context jsonb

created_at
```

---

# 114. workflow_steps

```text
automation.workflow_steps
```

Campos:

```text
id
workflow_run_id

step_key

sequence

type

status

job_id nullable

started_at
completed_at nullable

input jsonb
output jsonb nullable
```

---

# 115. scheduled_tasks

```text
automation.scheduled_tasks
```

Campos:

```text
id
organization_id

name

task_type

schedule_expression
timezone

target_definition jsonb
parameters jsonb

enabled

next_run_at
last_run_at nullable

created_at
updated_at
```

---

# 116. Credential Domain

Recomendo schema:

```text
security
```

ou:

```text
iam
```

Prefiro:

```text
security.credential_profiles
```

por sensibilidade.

---

# 117. credential_profiles

```text
security.credential_profiles
```

Campos:

```text
id
organization_id

name
description

credential_type
provider_type

provider_id nullable

secret_reference

username_hint nullable

metadata jsonb

status

created_at
updated_at
deleted_at
```

Nunca:

```text
password
private_key
secret
```

em plaintext.

---

# 118. credential_providers

```text
security.credential_providers
```

Campos:

```text
id
organization_id nullable

name

provider_type

configuration jsonb

secret_configuration_reference nullable

status

created_at
updated_at
```

Provider:

```text
tarantula
hashicorp_vault
aws_secrets_manager
azure_key_vault
cyberark
local_agent
```

---

# 119. asset_credential_profiles

```text
security.asset_credential_profiles
```

Campos:

```text
id
organization_id
asset_id
credential_profile_id

purpose
priority

created_at
```

Purpose:

```text
management
enable
api
snmp
```

---

# 120. credential_access_events

Audit especializado.

```text
security.credential_access_events
```

Campos:

```text
id
organization_id

credential_profile_id

agent_id nullable
job_id nullable
asset_id nullable

action

result

occurred_at
```

Nunca registrar conteúdo da credencial.

---

# 121. Topology Domain

Pode inicialmente permanecer em:

```text
inventory
```

---

# 122. network_links

```text
inventory.network_links
```

Campos:

```text
id
organization_id

source_asset_id
source_interface_id nullable

target_asset_id
target_interface_id nullable

link_type

source_protocol

confidence

first_seen_at
last_seen_at

metadata jsonb
```

Protocol:

```text
lldp
cdp
manual
inferred
```

---

# 123. vrfs

```text
inventory.vrfs
```

Campos:

```text
id
organization_id
asset_id

name
route_distinguisher nullable

metadata
```

---

# 124. vlans

```text
inventory.vlans
```

Campos:

```text
id
organization_id
asset_id nullable
site_id nullable

vlan_id integer
name

metadata
```

---

# 125. bgp_peers

```text
inventory.bgp_peers
```

Campos:

```text
id
organization_id
asset_id

vrf_id nullable

neighbor_address inet

local_as bigint
remote_as bigint

state

first_seen_at
last_seen_at

metadata
```

Esses dados podem ser projeções de Runtime State.

---

# 126. Integration Domain

Schema:

```text
integration
```

---

# 127. integrations

```text
integration.integrations
```

Campos:

```text
id
organization_id

name
type

status

configuration jsonb

secret_reference nullable

created_at
updated_at
```

Tipos:

```text
netbox
jira
servicenow
slack
teams
syslog
gitlab
github
webhook
vault
```

---

# 128. webhook_endpoints

```text
integration.webhook_endpoints
```

Campos:

```text
id
organization_id

name
url

event_filter jsonb

secret_reference

enabled

created_at
updated_at
```

---

# 129. webhook_deliveries

```text
integration.webhook_deliveries
```

Campos:

```text
id
organization_id
webhook_endpoint_id

event_type
event_id

status

attempt_count

last_http_status nullable

next_attempt_at nullable
completed_at nullable

created_at
```

Payload completo não precisa permanecer indefinidamente.

---

# 130. notification_rules

```text
integration.notification_rules
```

Campos:

```text
id
organization_id

name

event_type

conditions jsonb

severity_filter nullable

enabled

created_at
updated_at
```

---

# 131. notification_rule_targets

```text
integration.notification_rule_targets
```

Campos:

```text
id
notification_rule_id

channel_type
integration_id nullable

configuration jsonb
```

---

# 132. notifications

```text
integration.notifications
```

Campos:

```text
id
organization_id

event_type
event_id

severity

title
body

status

created_at
sent_at nullable
```

---

# 133. Reporting Domain

Schema:

```text
reporting
```

---

# 134. report_definitions

```text
reporting.report_definitions
```

Campos:

```text
id
organization_id nullable

key
name
description

report_type

parameters_schema jsonb

template_artifact_id nullable

created_at
updated_at
```

---

# 135. report_runs

```text
reporting.report_runs
```

Campos:

```text
id
organization_id

report_definition_id

requested_by

status

parameters jsonb

artifact_id nullable

started_at
completed_at nullable

created_at
```

---

# 136. evidence_packs

```text
reporting.evidence_packs
```

Campos:

```text
id
organization_id

name

framework nullable

period_start
period_end

artifact_id

content_hash
signature nullable

created_at
```

---

# 137. Audit Domain

Schema:

```text
audit
```

---

# 138. audit_events

Tabela crítica e append-only.

```text
audit.audit_events
```

Campos:

```text
occurred_at timestamptz
id uuid

organization_id nullable

actor_type
actor_id nullable

action

target_type
target_id nullable

source_type
source_address inet nullable

result

severity

trace_id nullable
correlation_id nullable

metadata jsonb

integrity_hash nullable
previous_hash nullable
```

---

# 139. Audit Actor Types

```text
user
service_account
agent
master
system
integration
```

---

# 140. Audit Result

```text
success
failure
denied
partial
```

---

# 141. Audit Partitioning

Recomendado desde o início:

```text
RANGE (occurred_at)
```

mensal.

Exemplo:

```text
audit_events_2026_09
audit_events_2026_10
```

Benefícios:

- retenção;
- arquivamento;
- desempenho;
- manutenção.

---

# 142. Audit Immutability

Application role:

```text
INSERT
SELECT
```

Não:

```text
UPDATE
DELETE
```

Retenção/purge será feita por role administrativa dedicada.

---

# 143. Audit Hash Chain

Enterprise poderá calcular:

```text
previous_hash
integrity_hash
```

por stream/tenant.

Não recomendo uma única cadeia global porque criaria serialização desnecessária.

Pode usar:

```text
organization + day
```

ou shards.

---

# 144. System Domain

Schema:

```text
system
```

---

# 145. outbox_events

Transactional Outbox.

```text
system.outbox_events
```

Campos:

```text
id

aggregate_type
aggregate_id

event_type

organization_id nullable

payload jsonb

created_at

published_at nullable

attempt_count

last_error nullable
```

Índice:

```text
WHERE published_at IS NULL
```

---

# 146. inbox_events

Deduplicação de eventos externos.

```text
system.inbox_events
```

Campos:

```text
event_id PK

source

received_at
processed_at nullable

status
```

Com retenção limitada.

---

# 147. feature_flags

```text
system.feature_flags
```

Campos:

```text
id

key

default_enabled

configuration jsonb

created_at
updated_at
```

---

# 148. organization_feature_flags

```text
system.organization_feature_flags
```

Campos:

```text
organization_id
feature_flag_id

enabled

configuration jsonb
```

---

# 149. Licensing Domain

Schema:

```text
licensing
```

---

# 150. subscriptions

```text
licensing.subscriptions
```

Campos:

```text
id
organization_id

edition

status

starts_at
expires_at nullable

asset_limit nullable
agent_limit nullable

features jsonb

created_at
updated_at
```

Para self-hosted offline, pode representar licença assinada.

---

# 151. licenses

```text
licensing.licenses
```

Campos:

```text
id
organization_id

license_id

license_payload jsonb
signature

issued_at
expires_at nullable

validated_at
```

Nunca depender apenas de banco para integridade da licença.

Payload deve ser assinado.

---

# 152. Current-State Projection Pattern

Para entidades históricas, separar:

```text
history
```

de:

```text
current projection
```

Exemplo:

```text
config_versions
        +
asset_configuration_state
```

Outro:

```text
agent_sessions
        +
agent_presence
```

Outro:

```text
security_scores
        +
asset current score projection
```

Isso mantém histórico sem penalizar dashboards.

---

# 153. Projeção de Saúde do Asset

Criar:

```text
inventory.asset_health
```

Campos:

```text
asset_id PK
organization_id

reachability_status
backup_status
compliance_status
security_status

backup_score
compliance_score
security_score
overall_score

last_backup_at
last_seen_at

updated_at
```

É projeção reconstruível.

---

# 154. Multi-Tenancy

Regra fundamental:

Toda tabela tenant-owned deve possuir:

```text
organization_id
```

mesmo que possa ser inferido pela FK.

Exemplo:

```text
asset_interfaces
```

terá:

```text
organization_id
asset_id
```

Mesmo `asset_id` já apontando para organização.

Motivos:

- RLS;
- filtros;
- índices;
- proteção contra bugs;
- particionamento futuro;
- queries de tenant mais simples.

---

# 155. Tenant Referential Integrity

Onde viável, utilizar FK composta lógica.

Exemplo:

```text
assets:
UNIQUE (organization_id, id)

asset_interfaces:
FOREIGN KEY (organization_id, asset_id)
REFERENCES assets(organization_id, id)
```

Isso impede um registro apontar acidentalmente para objeto de outro tenant.

É uma defesa importante.

---

# 156. Row Level Security

Enterprise ou mesmo Core pode habilitar:

```text
ALTER TABLE ... ENABLE ROW LEVEL SECURITY;
```

Policy:

```sql
USING (
    organization_id =
    current_setting('tarantula.organization_id')::uuid
)
```

Por request:

```text
SET LOCAL tarantula.organization_id = '...';
```

---

# 157. RLS Não Substitui Authorization

RLS protege isolamento tenant.

Não substitui:

```text
RBAC
ABAC
Laravel Policies
```

São camadas diferentes.

---

# 158. Background Workers e RLS

Workers precisam definir tenant explicitamente antes de acessar dados.

Nunca utilizar conexão administrativa bypass-RLS por conveniência.

Roles privilegiadas devem ser extremamente limitadas.

---

# 159. PostgreSQL Roles

Sugestão:

```text
tarantula_migrator
tarantula_web
tarantula_worker
tarantula_master
tarantula_reporting
tarantula_audit_writer
```

---

# 160. tarantula_web

Permissões apenas necessárias ao Control Plane.

---

# 161. tarantula_master

Acesso principalmente a:

```text
execution.*
configuration.artifacts
system.outbox/inbox quando necessário
```

Não deve possuir acesso amplo a:

```text
password authentication
billing
SSO configuration
```

---

# 162. tarantula_audit_writer

Idealmente:

```text
INSERT audit.audit_events
```

sem:

```text
UPDATE
DELETE
```

---

# 163. Cascades

Evitar:

```text
ON DELETE CASCADE
```

em entidades históricas importantes.

Especialmente:

```text
assets
config_versions
audit_events
jobs
findings
```

---

# 164. Delete Asset

Fluxo:

```text
assets.deleted_at = now()
administrative_state = decommissioned
```

Histórico permanece.

---

# 165. GDPR/LGPD-style User Deletion

Logs históricos podem precisar manter evidência de ação.

Em vez de remover evento:

```text
actor_id nullable
actor_display_snapshot
```

Pode ser anonimizado segundo política.

---

# 166. Retention Policies

Criar:

```text
system.retention_policies
```

Campos:

```text
id
organization_id

resource_type

hot_days nullable
warm_days nullable
archive_days nullable
delete_days nullable

keep_significant_changes boolean

configuration jsonb

created_at
updated_at
```

---

# 167. Artifact Lifecycle

```text
verified
 ↓
hot
 ↓
archive
 ↓
delete
```

PostgreSQL mantém metadados até o momento adequado.

Object Storage lifecycle pode auxiliar.

---

# 168. Referential Deletion of Artifact

Antes de apagar objeto verificar referências em:

```text
config_objects
state_snapshots
reports
model_versions
policy_versions
session recordings
```

Melhor implementar:

```text
artifact reference counter
```

ou serviço de garbage collection.

---

# 169. Artifact References

Uma abordagem genérica:

```text
configuration.artifact_references
```

Campos:

```text
artifact_id
reference_type
reference_id
```

Porém referências polimórficas perdem FK real.

Minha recomendação:

manter FKs explícitas nas entidades principais e realizar garbage collection com query/repository conhecido.

---

# 170. Storage Hashes

Usar:

```text
SHA-256
```

armazenado preferencialmente:

```text
bytea
```

em vez de hex string quando utilizado massivamente.

Na UI converter para hexadecimal.

---

# 171. IP Addresses

Usar tipos PostgreSQL:

```text
inet
cidr
macaddr
```

Não:

```text
varchar(45)
```

---

# 172. Numeric ASN

BGP ASN:

```text
bigint
```

ou integer sem sinal representado adequadamente.

PostgreSQL não possui unsigned nativo.

`bigint` é simples e seguro.

---

# 173. Search

Ativos:

```text
GIN / trigram
```

para hostname/display_name conforme necessidade.

Config search:

```text
tsvector
```

somente para projeção sanitizada.

---

# 174. pg_trgm

Útil para:

```text
router-core-recife
```

fuzzy search.

Pode indexar:

```text
hostname
display_name
serial_number
```

---

# 175. Index Strategy

Regra:

quase todo índice tenant-owned começa com:

```text
organization_id
```

Exemplo:

```sql
CREATE INDEX idx_assets_org_site
ON inventory.assets (
    organization_id,
    site_id
)
WHERE deleted_at IS NULL;
```

---

# 176. Config Timeline Index

```sql
CREATE INDEX idx_config_versions_asset_time
ON configuration.config_versions (
    asset_id,
    collected_at DESC
);
```

---

# 177. Findings Index

```sql
CREATE INDEX idx_findings_open
ON security.findings (
    organization_id,
    severity,
    last_seen_at DESC
)
WHERE status IN (
    'open',
    'acknowledged'
);
```

---

# 178. Jobs Queue Index

```sql
CREATE INDEX idx_jobs_queue
ON execution.jobs (
    priority,
    scheduled_for,
    created_at
)
WHERE status = 'queued';
```

---

# 179. Agent Presence Index

```sql
CREATE INDEX idx_agent_presence_master
ON execution.agent_presence(master_id);
```

---

# 180. BRIN

Para grandes tabelas temporalmente ordenadas:

```text
audit_events
job_events
security_scores
finding_occurrences
```

BRIN pode complementar particionamento.

---

# 181. Tables Candidate for Partitioning Day One

Recomendação:

```text
audit.audit_events
execution.job_events
```

---

# 182. Tables Candidate for Later Partitioning

```text
configuration.config_versions
configuration.state_snapshots
security.evaluation_results
security.finding_occurrences
```

Não particionar prematuramente sem necessidade.

---

# 183. Por Que Não Particionar config_versions Agora

Apesar de poder crescer enormemente, particionamento aumenta complexidade de:

- PK;
- FK;
- unique constraints;
- ORM;
- migrations.

Como payload reside fora do PostgreSQL, uma única tabela bem indexada pode suportar volume considerável.

Planejar particionamento, mas ativar após benchmark.

---

# 184. Optimistic Locking

Entidades administrativas mutáveis poderão possuir:

```text
version bigint
```

Exemplo:

```text
assets
change_requests
policy_assignments
```

Update:

```sql
UPDATE ...
SET version = version + 1
WHERE id = ?
AND version = ?;
```

Evita lost updates.

---

# 185. Jobs Não Usam Eloquent como Fonte Única de Concorrência

Dispatch/claim deverá utilizar SQL transacional explícito:

```text
SELECT ... FOR UPDATE SKIP LOCKED
```

ou Compare-and-Swap.

---

# 186. Scheduler Query

Exemplo conceitual:

```sql
SELECT id
FROM execution.jobs
WHERE
    status = 'queued'
    AND scheduled_for <= now()
ORDER BY
    priority,
    scheduled_for,
    created_at
FOR UPDATE SKIP LOCKED
LIMIT 100;
```

---

# 187. Transactional Outbox

Criação do Job:

```sql
BEGIN;

INSERT INTO execution.jobs (...);

INSERT INTO system.outbox_events (
    aggregate_type,
    aggregate_id,
    event_type,
    payload
);

COMMIT;
```

Publisher:

```text
outbox
→ NATS
```

---

# 188. Não Usar NATS como Banco Primário

NATS mantém transporte e estado operacional de streams.

Fonte transacional:

```text
PostgreSQL
```

Fonte de objetos:

```text
Object Storage
```

---

# 189. Data Ownership

Definir owner lógico por domínio.

```text
IAM
owns:
users
roles
permissions

Inventory
owns:
assets
sites
interfaces

Execution
owns:
jobs
agents
sessions

Configuration
owns:
config_versions
config_changes
artifacts

Security
owns:
policies
findings
vulnerabilities
```

---

# 190. Cross-Domain Writes

Evitar um módulo alterando tabelas de outro diretamente quando possível.

Exemplo:

Security Engine não deve:

```text
UPDATE inventory.assets ...
```

Ele publica resultado.

Um projection handler atualiza:

```text
asset_health
```

---

# 191. Domain Events

Exemplos:

```text
AssetCreated
AssetStatusChanged

AgentConnected
AgentDisconnected

JobCompleted
JobFailed

ConfigurationCollected
ConfigurationChanged

FindingOpened
FindingResolved

ChangeRequestApproved
```

---

# 192. ERD — IAM

```mermaid
erDiagram
    USERS ||--o{ ORGANIZATION_USERS : joins
    ORGANIZATIONS ||--o{ ORGANIZATION_USERS : has
    ORGANIZATION_USERS ||--o{ ORGANIZATION_USER_ROLES : receives
    ROLES ||--o{ ORGANIZATION_USER_ROLES : assigned
    ROLES ||--o{ ROLE_PERMISSIONS : includes
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : granted

    USERS ||--o{ AUTHENTICATION_IDENTITIES : authenticates
    ORGANIZATIONS ||--o{ SERVICE_ACCOUNTS : owns
    SERVICE_ACCOUNTS ||--o{ API_TOKENS : uses
```

---

# 193. ERD — Inventory

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ SITES : owns
    SITES ||--o{ LOCATIONS : contains
    SITES ||--o{ ASSETS : contains

    VENDORS ||--o{ PLATFORMS : provides
    VENDORS ||--o{ ASSET_MODELS : manufactures

    PLATFORMS ||--o{ ASSETS : runs
    ASSET_MODELS ||--o{ ASSETS : identifies

    ASSETS ||--o{ ASSET_ADDRESSES : has
    ASSETS ||--o{ ASSET_INTERFACES : has
    ASSET_INTERFACES ||--o{ INTERFACE_ADDRESSES : has

    ASSETS ||--o{ ASSET_INVENTORY_ITEMS : contains

    ASSETS ||--o{ ASSET_TAGS : tagged
    TAGS ||--o{ ASSET_TAGS : classifies
```

---

# 194. ERD — Execution

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ AGENT_GROUPS : owns

    AGENT_GROUPS ||--o{ AGENTS : contains

    AGENTS ||--o{ AGENT_SESSIONS : establishes
    MASTERS ||--o{ AGENT_SESSIONS : serves

    ASSETS ||--o{ JOBS : target

    JOBS ||--o{ JOB_ATTEMPTS : retries
    JOB_ATTEMPTS ||--o{ JOB_DISPATCHES : dispatches

    AGENTS ||--o{ JOB_DISPATCHES : executes
    MASTERS ||--o{ JOB_DISPATCHES : routes

    JOBS ||--o{ JOB_EVENTS : generates
```

---

# 195. ERD — Configuration

```mermaid
erDiagram
    ASSETS ||--o{ CONFIG_VERSIONS : has

    CONFIG_OBJECTS ||--o{ CONFIG_VERSIONS : referenced_by

    ARTIFACTS ||--o{ CONFIG_OBJECTS : stores

    CONFIG_VERSIONS ||--o{ CONFIG_CHANGES : before
    CONFIG_VERSIONS ||--o{ CONFIG_CHANGES : after

    CONFIG_CHANGES ||--o{ CONFIG_CHANGE_ITEMS : contains

    CONFIG_VERSIONS ||--|| CONFIG_LEDGER_ENTRIES : ledger
```

---

# 196. ERD — Security

```mermaid
erDiagram
    POLICY_PACKS ||--o{ POLICY_PACK_VERSIONS : versions
    POLICY_PACK_VERSIONS ||--o{ POLICY_RULES : contains

    ASSETS ||--o{ EVALUATIONS : evaluated
    EVALUATIONS ||--o{ EVALUATION_RESULTS : produces

    POLICY_RULES ||--o{ EVALUATION_RESULTS : evaluates

    ASSETS ||--o{ FINDINGS : has
    POLICY_RULES ||--o{ FINDINGS : creates

    FINDINGS ||--o{ FINDING_OCCURRENCES : observed

    ASSETS ||--o{ ASSET_VULNERABILITIES : exposed
    VULNERABILITY_CATALOG ||--o{ ASSET_VULNERABILITIES : affects
```

---

# 197. ERD — Change / Automation

```mermaid
erDiagram
    CHANGE_REQUESTS ||--o{ CHANGE_REQUEST_ASSETS : affects
    ASSETS ||--o{ CHANGE_REQUEST_ASSETS : targeted

    CHANGE_REQUESTS ||--o{ CHANGE_APPROVALS : approvals

    WORKFLOW_DEFINITIONS ||--o{ WORKFLOW_VERSIONS : versions
    WORKFLOW_VERSIONS ||--o{ WORKFLOW_RUNS : executes

    WORKFLOW_RUNS ||--o{ WORKFLOW_STEPS : contains

    WORKFLOW_STEPS ||--o| JOBS : dispatches
```

---

# 198. Core DDL — assets

Exemplo aproximado:

```sql
CREATE TABLE inventory.assets (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,

    site_id uuid NULL,
    location_id uuid NULL,

    vendor_id uuid NULL,
    platform_id uuid NULL,
    asset_model_id uuid NULL,

    hostname varchar(255) NOT NULL,
    display_name varchar(255),

    management_address inet,
    management_port integer,

    serial_number varchar(255),
    asset_tag varchar(255),

    os_version varchar(255),
    firmware_version varchar(255),

    role varchar(100),

    administrative_state varchar(32) NOT NULL,
    operational_state varchar(32) NOT NULL,

    criticality varchar(32) NOT NULL DEFAULT 'medium',

    environment varchar(64),

    source varchar(64),

    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,

    first_seen_at timestamptz,
    last_seen_at timestamptz,

    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz
);
```

---

# 199. Core DDL — config_versions

```sql
CREATE TABLE configuration.config_versions (
    id uuid PRIMARY KEY,

    organization_id uuid NOT NULL,
    asset_id uuid NOT NULL,

    config_object_id uuid NOT NULL,

    previous_version_id uuid,

    sequence_number bigint NOT NULL,

    source varchar(32) NOT NULL,

    device_model_version_id uuid,

    agent_id uuid,
    job_id uuid,

    collected_at timestamptz NOT NULL,

    device_observed_at timestamptz,

    is_changed boolean NOT NULL,
    is_significant_change boolean NOT NULL,

    raw_hash bytea NOT NULL,
    normalized_hash bytea,

    change_count integer,

    collection_duration_ms bigint,

    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,

    created_at timestamptz NOT NULL,

    UNIQUE(asset_id, sequence_number)
);
```

---

# 200. Core DDL — jobs

```sql
CREATE TABLE execution.jobs (
    id uuid PRIMARY KEY,

    organization_id uuid NOT NULL,
    asset_id uuid,

    job_type varchar(64) NOT NULL,

    priority smallint NOT NULL,
    risk_class varchar(32) NOT NULL,

    status varchar(32) NOT NULL,

    requested_by_user_id uuid,
    requested_by_service_account_id uuid,

    source varchar(32) NOT NULL,

    parameters jsonb NOT NULL DEFAULT '{}'::jsonb,

    scheduled_for timestamptz,
    deadline_at timestamptz,

    correlation_id uuid NOT NULL,

    parent_job_id uuid,
    workflow_run_id uuid,

    created_at timestamptz NOT NULL,
    started_at timestamptz,
    completed_at timestamptz
);
```

---

# 201. Core DDL — job_dispatches

```sql
CREATE TABLE execution.job_dispatches (
    id uuid PRIMARY KEY,

    job_attempt_id uuid NOT NULL,

    agent_id uuid NOT NULL,
    master_id uuid,

    state varchar(32) NOT NULL,

    lease_id uuid NOT NULL,
    lease_expires_at timestamptz NOT NULL,

    fencing_token bigint NOT NULL,

    version bigint NOT NULL DEFAULT 0,

    dispatched_at timestamptz NOT NULL,

    accepted_at timestamptz,
    started_at timestamptz,
    finished_at timestamptz,

    created_at timestamptz NOT NULL
);
```

---

# 202. Core DDL — findings

```sql
CREATE TABLE security.findings (
    id uuid PRIMARY KEY,

    organization_id uuid NOT NULL,

    asset_id uuid NOT NULL,

    policy_rule_id uuid,

    finding_key bytea NOT NULL,

    category varchar(64) NOT NULL,
    severity varchar(32) NOT NULL,

    status varchar(32) NOT NULL,

    title text NOT NULL,
    description text,

    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    resolved_at timestamptz,

    current_evaluation_result_id uuid,

    risk_score numeric(6,2),

    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,

    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
```

---

# 203. Strong Tenant FK Pattern

Exemplo:

```sql
ALTER TABLE inventory.assets
ADD CONSTRAINT uq_assets_org_id
UNIQUE (organization_id, id);
```

Depois:

```sql
ALTER TABLE inventory.asset_interfaces
ADD CONSTRAINT fk_interface_asset_tenant
FOREIGN KEY (
    organization_id,
    asset_id
)
REFERENCES inventory.assets (
    organization_id,
    id
);
```

Esse padrão deve ser usado nas tabelas tenant-owned críticas.

---

# 204. Integrity Checks

Exemplos:

```text
completed_at >= started_at

maintenance_end > maintenance_start

expires_at > created_at

risk_score BETWEEN 0 AND 100

confidence BETWEEN 0 AND 1

prefix_length BETWEEN 0 AND 128

management_port BETWEEN 1 AND 65535
```

---

# 205. Severity

Padronizar:

```text
info
low
medium
high
critical
```

Usado em:

```text
findings
changes
notifications
audit
vulnerabilities
```

---

# 206. Soft Delete Strategy

Soft delete:

```text
organizations
users
sites
assets
credential_profiles
agents
integrations
```

Imutável/histórico:

```text
audit_events
config_versions
job_events
finding_occurrences
agent_sessions
```

---

# 207. Atualização de Asset Facts

Discovery pode observar:

```text
OS Version = 17.9.3
```

Update deve preservar histórico importante.

Valores fundamentais podem gerar:

```text
asset_fact_events
```

ou `asset_state_events`.

Não precisamos versionar cada atualização trivial como uma cópia completa do Asset.

---

# 208. Source of Truth

Assets terão:

```text
source
```

Exemplos:

```text
manual
discovery
netbox
api
import
```

E opcional:

```text
source_external_id
```

para sincronização.

---

# 209. external_resource_mappings

Melhor generalizar:

```text
integration.external_resource_mappings
```

Campos:

```text
id
organization_id

integration_id

entity_type
entity_id

external_id
external_url nullable

last_synced_at

metadata
```

---

# 210. Import Jobs

Importação CSV/API deve gerar:

```text
Job
```

ou processo de import dedicado.

Nunca realizar milhares de inserts dentro de request Web síncrono.

---

# 211. Report Queries

Reporting pesado não deve concorrer indefinidamente com operações críticas.

Futuro:

```text
Read Replica
```

para:

- dashboards pesados;
- relatórios;
- analytics.

---

# 212. Replica Safety

Nunca executar operações transacionais ou authorization-sensitive dependentes de consistência imediata em replica assíncrona.

---

# 213. Materialized Views

Possíveis:

```text
mv_asset_backup_health
mv_security_summary
mv_compliance_summary
mv_vendor_distribution
```

Mas projections incrementais via events podem ser melhores para dashboards realtime.

---

# 214. Dashboard Projection Tables

Minha preferência:

```text
asset_health
asset_configuration_state
agent_presence
```

mais agregados por:

```text
organization
site
```

atualizados assíncronamente.

---

# 215. Dashboard Summary

Tabela opcional:

```text
reporting.organization_health_summary
```

Campos:

```text
organization_id PK

assets_total
assets_reachable
assets_unreachable

backup_healthy
backup_failed

critical_findings
high_findings

unauthorized_changes

agents_ready
agents_disconnected

compliance_score

updated_at
```

Reconstruível.

---

# 216. Synchronous versus Asynchronous Data

Síncrono/transacional:

```text
user creation
asset update
change approval
job creation
credential assignment
```

Assíncrono:

```text
dashboard aggregates
search index
security score
notifications
reports
cross-system integrations
```

---

# 217. Eventual Consistency

UI deverá reconhecer que algumas projeções são eventualmente consistentes.

Exemplo:

```text
Job = succeeded
```

pode aparecer milissegundos antes de:

```text
Dashboard backup count +1
```

Isso é aceitável.

---

# 218. Asset Merge

Discovery pode criar duplicatas.

Criar futuramente:

```text
inventory.asset_merge_events
```

Campos:

```text
source_asset_id
target_asset_id

merged_by
merged_at

reason
```

Nunca simplesmente apagar histórico do asset duplicado.

---

# 219. Asset Aliases

```text
inventory.asset_aliases
```

Campos:

```text
id
asset_id
alias_type
value
```

Exemplos:

```text
old_hostname
dns_name
inventory_id
netbox_id
```

---

# 220. Discovery

```text
inventory.discovery_profiles
```

Campos:

```text
id
organization_id

name

target_definition jsonb

credential_profile_ids jsonb

protocols jsonb

agent_group_id

schedule_id nullable

enabled
```

---

# 221. Discovery Runs

```text
inventory.discovery_runs
```

Campos:

```text
id
organization_id

discovery_profile_id

job_id

status

started_at
completed_at

summary jsonb
```

---

# 222. Discovery Candidates

```text
inventory.discovery_candidates
```

Campos:

```text
id
organization_id

discovery_run_id

address inet

detected_vendor_id nullable
detected_platform_id nullable

confidence

fingerprint jsonb

status

matched_asset_id nullable
```

Status:

```text
new
matched
ignored
enrolled
```

---

# 223. Syslog/Event Correlation

Para Change Intelligence:

```text
integration.external_events
```

Campos:

```text
id
organization_id

source_type

asset_id nullable

external_timestamp

received_at

event_type

actor nullable

message_sanitized

structured_data jsonb

fingerprint
```

Retention curta.

Não transformar Tarantula em SIEM.

---

# 224. TACACS/RADIUS Accounting

Pode utilizar:

```text
integration.aaa_accounting_events
```

Campos:

```text
id
organization_id

asset_id nullable

username
session_id nullable

event_type

command nullable

source_address inet nullable

occurred_at

metadata jsonb
```

Essa tabela deverá ter política de retenção configurável.

---

# 225. Correlation Query

Change Engine poderá buscar:

```text
config_change.detected_at ± 5 min
```

por:

```text
asset_id
```

e cruzar:

```text
aaa_accounting_events
external_events
change_requests
workflow_runs
```

---

# 226. Config Ledger versus Audit Ledger

São diferentes.

```text
Config Ledger
```

protege integridade da história de configurações.

```text
Audit Ledger
```

protege integridade da trilha de ações humanas/sistêmicas.

Podem utilizar mecanismos semelhantes mas cadeias distintas.

---

# 227. Database Backup

O próprio banco do Tarantula precisa de:

```text
PITR
WAL archiving
encrypted backups
restore testing
```

Não basta proteger configurações de equipamentos e esquecer a base do Tarantula.

---

# 228. Object Storage Consistency

Ao criar versão:

```text
upload artifact
↓
verify artifact
↓
transaction DB
↓
create config_object
↓
create config_version
```

Nunca criar `config_version` apontando para upload ainda não confirmado.

---

# 229. Artifact Orphan Handling

Pode ocorrer:

```text
upload succeeds
DB transaction fails
```

Resultado:

```text
orphan artifact
```

Resolver por garbage collector.

---

# 230. Garbage Collection

Job periódico:

```text
find artifacts older than grace period
without valid references
↓
delete object
↓
mark artifact deleted
```

Grace:

```text
24h
```

ou maior.

---

# 231. Configuration Transaction

Fluxo recomendado:

```text
Artifact upload + verify

BEGIN

find/create config_object

lock asset_configuration_state

determine sequence_number

insert config_version

insert ledger_entry

update asset_configuration_state

insert outbox event

COMMIT
```

---

# 232. Config Sequence Number

Não utilizar:

```text
SELECT MAX(sequence)+1
```

sem lock.

Usar:

```text
asset_configuration_state.next_sequence
```

ou row lock.

---

# 233. Config Version Race

Dois Agents não deveriam normalmente coletar simultaneamente o mesmo Asset, mas banco deve suportar isso corretamente.

Lock:

```text
asset configuration state
```

por asset.

---

# 234. Change Detection

Se:

```text
normalized_hash(previous)
==
normalized_hash(current)
```

então:

```text
is_changed = false
```

Pode ainda registrar coleta.

Política poderá optar por não manter toda coleta idêntica como version row.

---

# 235. Snapshot versus Version

Recomendo:

```text
collection_attempt
```

não equivaler necessariamente a:

```text
config_version
```

Podemos usar:

```text
configuration.config_collections
```

---

# 236. config_collections

Campos:

```text
id
organization_id
asset_id

job_id
agent_id

collected_at

status

content_hash nullable

config_version_id nullable

duration_ms

error_code nullable
```

Isso permite registrar:

```text
backup realizado, sem mudança
```

sem precisar criar versão nova.

---

# 237. Modelo Recomendado

```text
ConfigCollection
      │
      ├── unchanged ──► no new version
      │
      └── changed ────► ConfigVersion
```

Melhor para escala.

---

# 238. Backup Health

Calculado de:

```text
config_collections
```

não apenas `config_versions`.

Pois asset pode estar fazendo backups perfeitamente há meses sem alteração.

---

# 239. Adição Importante ao ERD

Portanto, `config_collections` deve fazer parte do Core.

```mermaid
erDiagram
    ASSETS ||--o{ CONFIG_COLLECTIONS : collected
    JOBS ||--o{ CONFIG_COLLECTIONS : performs

    CONFIG_COLLECTIONS ||--o| CONFIG_VERSIONS : creates

    CONFIG_OBJECTS ||--o{ CONFIG_VERSIONS : content
```

---

# 240. Configuration Retention

Normalmente preservar:

```text
significant changes
```

e reduzir:

```text
repeated unchanged collections
```

Collections podem ter retenção menor.

Versions, muito maior.

---

# 241. Security Evaluation Retention

Resultados completos podem ser muito volumosos.

Guardar:

```text
findings
```

por longo prazo.

`evaluation_results` podem ter retenção configurável após consolidação.

---

# 242. Historical Reporting

Antes de remover evaluation results, preservar:

```text
evaluation summary
score
findings occurrence
```

---

# 243. Statistics

PostgreSQL planner pode precisar de statistics maiores para colunas seletivas como:

```text
organization_id
asset_id
status
```

Configurar após profiling, não preventivamente em todas.

---

# 244. VACUUM Strategy

Tabelas de alta alteração:

```text
jobs
job_dispatches
agent_presence
outbox_events
```

merecem monitoramento de autovacuum.

Tabelas append-only são mais simples.

---

# 245. Hot Tables

Prováveis:

```text
agent_presence
jobs
job_dispatches
outbox_events
asset_health
```

Manter rows pequenas.

Não inserir JSON enorme nessas tabelas.

---

# 246. Cold Tables

```text
audit_events
config_versions
finding_occurrences
agent_sessions
```

Principalmente append/read.

---

# 247. Payload Size

Evitar JSONB acima de poucos centenas de KB no banco.

Payloads grandes:

```text
Artifact
```

---

# 248. PII

Dados pessoais relevantes:

```text
users
audit actor metadata
AAA username
IP source
```

Definir classificação de dados.

---

# 249. Data Classification

Sugestão:

```text
PUBLIC
INTERNAL
CONFIDENTIAL
SECRET
```

Exemplos:

```text
Device Model metadata:
PUBLIC

Asset inventory:
CONFIDENTIAL

Raw configurations:
SECRET

Credentials:
SECRET

Audit:
CONFIDENTIAL
```

---

# 250. Read Models

Laravel/Inertia não deverá fazer queries gigantes joins em tempo real para cada dashboard.

Criar read models específicos.

Exemplo:

```text
AssetListProjection
```

pode corresponder a query/view:

```text
assets
+
asset_health
+
asset_configuration_state
```

---

# 251. Asset List Query

Deve ser capaz de retornar rapidamente:

```text
hostname
management IP
vendor
model
site
status
backup status
security score
last change
```

sem executar subqueries por Asset.

---

# 252. N+1 Prevention

Essencial no Laravel.

Views e API Resources devem utilizar:

```text
eager loading
projections
batch queries
```

Não:

```text
one query per asset
```

---

# 253. Repository Boundaries

Laravel:

```text
AssetRepository
ConfigurationRepository
FindingRepository
JobRepository
```

Mas evitar repository genérico CRUD inútil.

Repositories devem encapsular queries de domínio relevantes.

---

# 254. Rust SQL

Master poderá usar:

```text
sqlx
```

com queries explícitas.

Não é necessário compartilhar ORM Laravel com Rust.

Contrato compartilhado é:

```text
database schema
+
events
+
protocol
```

---

# 255. Migration Ownership

Uma única fonte deve ser responsável por schema migrations.

Recomendação:

```text
Laravel migrations
```

para banco principal.

Rust Master:

```text
does not migrate production schema
```

durante startup.

Isso evita race em clusters.

---

# 256. Schema Version

Criar:

```text
system.schema_metadata
```

ou utilizar mecanismo de migrations Laravel.

Master pode verificar compatibility version no startup.

---

# 257. Expand / Contract Migration

Para zero-downtime:

### Release N

Adicionar nova coluna/tabela.

### Release N+1

Aplicação escreve velho + novo.

### Release N+2

Aplicação usa novo.

### Release N+3

Remover legado.

Nunca:

```text
rename/drop critical column
```

na mesma release que altera consumidores distribuídos.

---

# 258. Agent Compatibility Não Depende do DB

Agent nunca acessará PostgreSQL.

Portanto alterações de banco não quebram diretamente Agents.

Isso é uma excelente propriedade arquitetural.

---

# 259. Database Connection Pool

Web:

pool PHP/application apropriado.

Master:

pool `sqlx`.

Workers:

pools separados se necessário.

Não permitir milhares de Agents virarem milhares de DB connections.

Agents não conectam no DB.

---

# 260. PgBouncer

Provável componente recomendado em instalações grandes.

Especialmente:

```text
Web workers
queue workers
Masters
reporting
```

---

# 261. Query Timeout

Configurar `statement_timeout` apropriado por role.

Web request:

curto.

Reporting:

maior.

Migration:

separado.

---

# 262. Lock Timeout

Evitar request esperando indefinidamente:

```text
lock_timeout
```

especialmente em migrations e operações interativas.

---

# 263. Database Observability

Monitorar:

```text
connections
transactions
query latency
slow queries
deadlocks
locks
cache hit ratio
table/index size
autovacuum
WAL
replication lag
```

---

# 264. High Availability

Aplicação não deve depender de hostname fixo de primary.

Usar endpoint gerenciado:

```text
PostgreSQL HA endpoint
```

ou proxy apropriado.

---

# 265. Read Replica

Futuro:

```text
Primary
 │
 └── Replica
       ├── Reporting
       └── Analytics
```

---

# 266. RPO / RTO

Meta inicial sugerida Enterprise:

```text
RPO < 5 min
RTO < 30 min
```

Instalações críticas poderão exigir:

```text
RPO near-zero
```

com replicação síncrona adequada.

Esses valores precisam ser formalizados no SLO/SLA futuro.

---

# 267. Principais Entidades Core

O primeiro milestone não necessita implementar todas as tabelas do SDD.

Core obrigatório:

```text
organizations
users
organization_users
roles
permissions

sites
vendors
platforms
asset_models
assets
asset_addresses
asset_interfaces
tags
asset_tags

device_models
device_model_versions

masters
agent_groups
agents
agent_certificates
enrollment_tokens
agent_sessions
agent_presence

jobs
job_attempts
job_dispatches
job_events

artifacts
config_objects
config_collections
config_versions
asset_configuration_state
config_changes
config_change_items

credential_providers
credential_profiles
asset_credential_profiles

policy_packs
policy_pack_versions
policy_rules
policy_assignments
evaluations
evaluation_results
findings
finding_occurrences

audit_events
outbox_events
inbox_events
```

---

# 268. Phase 2 Tables

```text
asset_inventory_items
custom fields

discovery profiles/runs/candidates

config ledger

vulnerability catalog
asset vulnerabilities
lifecycle

change requests
approvals

workflow definitions/runs

external events
AAA accounting

reports
evidence packs
```

---

# 269. Enterprise Tables

```text
execution authorizations
SAML/OIDC enterprise config
SCIM metadata
ABAC policies
evidence packs
license entitlements
Secure Edge metadata
session recordings
HSM/KMS mappings
```

---

# 270. Anti-Patterns a Evitar

Não criar:

```text
assets.config TEXT
```

Config deve ir para Object Storage.

Não criar:

```text
assets.password
```

Credenciais devem ser externalizadas.

Não criar:

```text
jobs.result LONGTEXT
```

Resultado grande é Artifact.

Não criar:

```text
asset_status varchar
```

como único histórico.

Não criar uma tabela universal:

```text
key_value_store
```

para todo domínio.

---

# 271. Outro Anti-Pattern: Generic Entity Table

Evitar:

```text
entities
entity_attributes
entity_relationships
```

para representar tudo.

Isso destruiria:

- integridade;
- performance;
- legibilidade;
- ORM;
- migrations.

Graficamente o domínio parece flexível, operacionalmente vira um EAV difícil de manter.

---

# 272. Graph Database

Não adicionar Neo4j inicialmente.

Topologia inicial cabe em PostgreSQL:

```text
network_links
assets
interfaces
BGP peers
VRFs
```

Caso consultas de graph profundas se tornem críticas, criar projeção externa.

PostgreSQL continua fonte principal.

---

# 273. Event Sourcing

Tarantula não precisa ser event-sourced integralmente.

Usaremos:

```text
relational state
+
domain events
+
append-only histories
```

Event Sourcing completo elevaria demasiadamente a complexidade.

---

# 274. CQRS

Também não precisamos de CQRS rígido.

Teremos:

```text
transactional write model
+
selected read projections
```

somente onde houver benefício claro.

---

# 275. Modelo Conceitual Final

```text
                    ORGANIZATION
                         │
          ┌──────────────┼───────────────┐
          │              │               │
        USERS          SITES           POLICIES
                         │
                         ▼
                       ASSETS
                         │
          ┌──────────────┼──────────────────┐
          │              │                  │
      INVENTORY       EXECUTION        SECURITY
          │              │                  │
      Interfaces       Jobs             Findings
      Hardware          │               CVEs
      Facts             ▼               Compliance
                     Agents
                        │
                        ▼
                     Devices
                        │
                        ▼
                 Config Collection
                        │
              ┌─────────┴──────────┐
              │                    │
          unchanged              changed
                                   │
                                   ▼
                            Config Version
                                   │
                                   ▼
                            Config Change
                                   │
                                   ▼
                         Compliance Evaluation
                                   │
                                   ▼
                               Findings
```

---

# 276. Fluxo Relacional — Backup Sem Mudança

```text
Job
 ↓
JobAttempt
 ↓
JobDispatch
 ↓
Agent
 ↓
Artifact upload
 ↓
ConfigCollection
 ↓
Hash == previous
 ↓
No new ConfigVersion
 ↓
asset_configuration_state.last_success_at
 ↓
Job succeeded
```

---

# 277. Fluxo Relacional — Backup Com Mudança

```text
Job
 ↓
JobAttempt
 ↓
JobDispatch
 ↓
Agent
 ↓
Artifact
 ↓
ConfigCollection
 ↓
ConfigObject
 ↓
ConfigVersion
 ↓
ConfigLedgerEntry
 ↓
ConfigChange
 ↓
ConfigChangeItems
 ↓
Policy Evaluation
 ↓
Findings
 ↓
asset_configuration_state
 ↓
asset_health
```

---

# 278. Fluxo Relacional — Mudança Controlada

```text
ChangeRequest
 ↓
ChangeRequestAssets
 ↓
Approvals
 ↓
WorkflowRun
 ↓
WorkflowSteps
 ↓
Jobs
 ↓
Dispatches
 ↓
Agent execution
 ↓
Post-change ConfigCollection
 ↓
ConfigVersion
 ↓
ConfigChange
 ↓
Correlation:
authorized = true
```

---

# 279. Fluxo Relacional — Mudança Não Autorizada

```text
New ConfigVersion
 ↓
ConfigChange
 ↓
No matching ChangeRequest
 ↓
AAA correlation
 ↓
probable actor
 ↓
is_authorized = false
 ↓
Security/Event notification
 ↓
Audit
```

---

# 280. Critérios de Aceite — Integridade

Antes de considerar o modelo Core pronto:

```text
✓ Toda entidade tenant-owned possui organization_id

✓ Cross-tenant references são impedidas

✓ ConfigVersion é imutável

✓ AuditEvent é append-only

✓ Password/secret nunca reside em tabela comum

✓ Artifact possui hash verificável

✓ Job e Dispatch possuem entidades separadas

✓ Duplicate dispatch pode ser detectado

✓ Config collection e Config version são conceitos separados

✓ Findings possuem identidade persistente entre avaliações
```

---

# 281. Critérios de Aceite — Performance

```text
✓ Asset list não executa N+1

✓ Config timeline usa índice asset/time

✓ Jobs queued possuem partial index

✓ Open findings possuem partial index

✓ Audit e Job Events são particionáveis

✓ Dashboard usa projections

✓ Large payloads não ficam no PostgreSQL
```

---

# 282. Critérios de Aceite — Segurança

```text
✓ Tenant isolation

✓ RLS-ready

✓ DB roles separados

✓ Credential refs, não secrets

✓ Audit writer sem DELETE

✓ Agent não conecta diretamente ao DB

✓ Master possui grants mínimos

✓ Raw config está fora do banco

✓ Config search usa conteúdo sanitizado
```

---

# 283. Critérios de Aceite — Evolução

```text
✓ UUID distribuído

✓ Domain schemas

✓ Versioned Device Models

✓ Versioned Policies

✓ API entities não dependem de IDs sequenciais

✓ Migrations expand/contract possíveis

✓ Projections reconstruíveis

✓ Object Storage desacoplado
```

---

# 284. Decisões Arquiteturais Fechadas

**DB-ADR-001**  
PostgreSQL será a fonte transacional principal.

**DB-ADR-002**  
Objetos grandes ficarão fora do PostgreSQL.

**DB-ADR-003**  
IDs principais serão UUIDv7.

**DB-ADR-004**  
Toda tabela tenant-owned possuirá `organization_id`.

**DB-ADR-005**  
Cross-tenant FK protection será aplicada onde viável.

**DB-ADR-006**  
RLS será suportado desde o design inicial.

**DB-ADR-007**  
Configurações serão imutáveis após criação.

**DB-ADR-008**  
Collections e Versions serão entidades diferentes.

**DB-ADR-009**  
Audit será append-only.

**DB-ADR-010**  
Jobs, Attempts e Dispatches serão entidades separadas.

**DB-ADR-011**  
Projection tables poderão existir para current state.

**DB-ADR-012**  
JSONB será complementar, não substituto do modelo relacional.

**DB-ADR-013**  
Audit Events e Job Events serão os primeiros candidatos a particionamento.

**DB-ADR-014**  
ConfigVersion inicialmente não será particionada.

**DB-ADR-015**  
Laravel será owner das migrations do banco principal.

---

# 285. Estrutura Recomendada de Migrations

```text
database/migrations/

0000_system/
0001_iam/
0002_inventory/
0003_models/
0004_execution/
0005_configuration/
0006_security/
0007_automation/
0008_integration/
0009_reporting/
0010_audit/
0011_licensing/
```

Ou timestamps Laravel mantendo prefixos semânticos.

---

# 286. Laravel Models

Exemplo de organização:

```text
app/Modules/

Identity/
  Models/
    Organization.php
    User.php
    Role.php

Assets/
  Models/
    Site.php
    Asset.php
    AssetInterface.php

Execution/
  Models/
    Agent.php
    Job.php
    JobAttempt.php
    JobDispatch.php

Configurations/
  Models/
    Artifact.php
    ConfigCollection.php
    ConfigVersion.php
    ConfigChange.php

Security/
  Models/
    PolicyRule.php
    Evaluation.php
    Finding.php
```

---

# 287. Aggregate Boundaries

Sugestão inicial:

```text
Organization

Asset
  AssetAddresses
  Interfaces
  Tags

Agent
  Certificates
  Sessions

Job
  Attempts
  Dispatches

Configuration
  Collection
  Version
  Change

Policy
  Versions
  Rules

Finding

ChangeRequest

Workflow
```

Não transformar todas as FKs em Aggregate Root.

---

# 288. Banco Não Deve Ser a API

Master e Web não devem compartilhar lógica simplesmente porque acessam as mesmas tabelas.

Boundaries continuam existindo.

Banco representa persistência.

Domínio representa comportamento.

---

# 289. Resultado Final

O modelo proposto suporta a evolução:

```text
10 assets
↓
1.000 assets
↓
10.000 assets
↓
100.000+ assets
```

sem alterar os conceitos principais.

A estrutura fundamental será:

```text
IAM
 │
Inventory
 │
Assets
 │
Execution Fabric
 │
Collections
 │
Configuration Versions
 │
Changes
 │
Compliance / Security
 │
Automation
 │
Audit
```

O aspecto mais importante é manter separados conceitos que parecem semelhantes, mas possuem semânticas diferentes:

```text
Collection != Version

Job != Attempt != Dispatch

Agent != Session

Asset State != Asset State Event

Policy != Policy Version

Finding != Evaluation Result

Artifact != Configuration

Change != Change Request

Current State != Historical State
```

Essa separação evita grande parte dos problemas arquiteturais que surgiriam posteriormente no Tarantula e fornece uma base adequada para um produto de longo prazo, auditável e escalável.