# Tarantula
## Master/Agent Architecture & gRPC Protocol
### System Design Document — SDD-002 v0.1

**Status:** Draft arquitetural implementável  
**Dependência:** SDD-001 — System Design Geral  
**Componentes:** Tarantula Master / Tarantula Agent / Execution Plane  
**Stack principal:** Rust + Tokio + Tonic + Prost + rustls + NATS JetStream  
**Protocolos:** gRPC/HTTP2 + Protocol Buffers + mTLS  
**Modelo de entrega:** At-least-once + Idempotency + Leases + Fencing  
**Data da revisão:** Setembro de 2026

---

# 1. Objetivo

Este documento especifica detalhadamente a arquitetura distribuída formada por:

```text
Tarantula Control Plane
        │
        │ jobs/events
        ▼
     NATS
        │
        ▼
┌───────────────────────┐
│ Tarantula Master      │
│ Execution Coordinator │
└───────────┬───────────┘
            │
            │ gRPC + mTLS
            │ outbound initiated
            │ by Agent
            ▼
┌───────────────────────┐
│ Tarantula Agent       │
│ Edge Executor         │
└───────────┬───────────┘
            │
            ├── SSH
            ├── HTTPS/API
            ├── NETCONF
            ├── RESTCONF
            ├── gNMI
            ├── SCP/SFTP
            └── Telnet (optional)
                    │
                    ▼
              Network Assets
```

O documento define:

- fronteiras de responsabilidade;
- runtime interno;
- modelo de conexão;
- enrollment;
- identidade;
- mTLS;
- contratos gRPC;
- mensagens Protobuf;
- sessões;
- heartbeats;
- jobs;
- leases;
- retries;
- idempotência;
- artefatos;
- credenciais;
- alta disponibilidade;
- failover;
- backpressure;
- observabilidade;
- segurança;
- upgrades;
- compatibilidade de protocolo;
- critérios de aceite.

---

# 2. Decisões Arquiteturais Principais

## MA-ADR-001 — Agent inicia toda conexão

Nenhuma conexão Master → Agent será necessária.

```text
Agent ──────────────► Master
      outbound TCP/443
```

Isso permite operação através de:

- NAT;
- firewalls;
- CGNAT;
- redes privadas;
- filiais;
- DMZs;
- ambientes industriais;
- cloud VPCs.

---

## MA-ADR-002 — gRPC bidirectional streaming

O canal principal será:

```text
rpc Connect(stream AgentMessage)
    returns (stream MasterMessage);
```

Uma única conexão iniciada pelo Agent permite comunicação nos dois sentidos.

---

## MA-ADR-003 — Tonic será a implementação gRPC inicial

Apesar de existir atualmente um novo projeto oficial `grpc-rust`, sua release de 2026 ainda está em preview e não é recomendada para produção; o suporte server-side dessa implementação oficial também ainda está em evolução. Para Tarantula, a recomendação inicial é usar Tonic, atualmente em sua linha 0.14.x, que já fornece client/server, streaming e integração com rustls.

---

## MA-ADR-004 — mTLS obrigatório no Control Plane ↔ Agent

Depois do enrollment:

```text
Agent Certificate
        +
Master Certificate
        +
Tarantula CA
        ↓
     Mutual TLS
```

Tonic suporta configuração server-side com CA de clientes e client-side com CA, SNI e identidade do cliente por meio de sua integração rustls.

---

## MA-ADR-005 — At-least-once, nunca exatamente uma vez

Não tentaremos implementar semanticamente:

```text
Exactly Once
```

O sistema será baseado em:

```text
At-least-once delivery
+
Idempotency
+
Deduplication
+
Lease
+
Fencing Token
```

Isso é particularmente importante porque uma operação pode ter sido realizada no dispositivo mesmo que o Agent perca a conexão antes de reportar o resultado.

---

# 3. Regra Fundamental para Operações de Escrita

Considere:

```text
Agent → Router
configure terminal
no router ospf 10
```

Logo após o equipamento aceitar:

```text
network failure
```

Master não sabe se o comando foi executado.

A resposta correta NÃO é:

```text
retry()
```

A resposta será:

```text
RECONCILIATION_REQUIRED
```

Será necessário:

```text
reconnect
↓
collect state/config
↓
verify desired operation
↓
determine actual state
↓
continue / rollback / human review
```

Essa regra será aplicada a:

- config push;
- restore;
- reload;
- firmware;
- remediation;
- comandos mutáveis;
- workflows de automação.

---

# 4. Separação dos Planos

A arquitetura terá quatro planos lógicos.

```text
┌────────────────────────────────────┐
│ Control Plane                      │
│ Laravel / PostgreSQL               │
│ Business state / UI / Policies     │
└────────────────┬───────────────────┘
                 │
                 ▼
┌────────────────────────────────────┐
│ Coordination Plane                 │
│ NATS JetStream                     │
│ Jobs / Events / Routing            │
└────────────────┬───────────────────┘
                 │
                 ▼
┌────────────────────────────────────┐
│ Execution Plane                    │
│ Tarantula Master                   │
│ Sessions / Dispatch / Leases       │
└────────────────┬───────────────────┘
                 │
                 ▼
┌────────────────────────────────────┐
│ Edge Execution Plane               │
│ Tarantula Agent                    │
│ Device connectivity / execution    │
└────────────────────────────────────┘
```

---

# 5. Responsabilidade do Master

O Master é um **execution coordinator**.

Ele não deverá possuir lógica de apresentação, business UI ou regras administrativas do Control Plane.

Responsabilidades:

```text
Master
├── Agent Session Management
├── Authentication
├── Capability Negotiation
├── Job Dispatch
├── Job Lease Management
├── Agent Placement
├── Backpressure
├── Artifact Ingress
├── Credential Brokerage
├── Model Distribution
├── Policy Distribution
├── Telemetry Ingress
├── Agent Update Coordination
├── Interactive Session Coordination
└── Execution Events
```

---

# 6. Responsabilidade do Agent

O Agent é o único componente autorizado a acessar diretamente os equipamentos.

```text
Agent
├── Master Connector
├── Session Manager
├── Local Job Store
├── Job Executor
├── Device Connection Manager
├── Driver Engine
├── Credential Resolver
├── Config Collector
├── State Collector
├── Compliance Runtime
├── Artifact Manager
├── Secure Spool
├── Resource Controller
├── Interactive Tunnel
├── Telemetry
└── Update Manager
```

---

# 7. Regra de Segurança

O Master **não deverá abrir SSH diretamente para ativos**.

Mesmo que o Master esteja na mesma rede:

```text
Master ─X─► Router
```

A execução sempre ocorrerá através de um Agent.

Inclusive será possível instalar:

```text
Web
Master
Agent
```

na mesma máquina para instalações pequenas.

Conceitualmente, porém, continuam sendo componentes diferentes.

---

# 8. Arquitetura Interna do Master

```text
┌────────────────────────────────────────────┐
│               TARANTULA MASTER             │
│                                            │
│ ┌────────────────────────────────────────┐ │
│ │ gRPC Gateway                           │ │
│ └─────────────────┬──────────────────────┘ │
│                   │                        │
│ ┌─────────────────▼──────────────────────┐ │
│ │ Session Registry                       │ │
│ │ Agent Connections / Epoch / Presence   │ │
│ └─────────────────┬──────────────────────┘ │
│                   │                        │
│ ┌─────────────────▼──────────────────────┐ │
│ │ Dispatcher                             │ │
│ └───────────┬────────────────────────────┘ │
│             │                              │
│ ┌───────────▼──────────┐                   │
│ │ Placement Engine     │                   │
│ └───────────┬──────────┘                   │
│             │                              │
│ ┌───────────▼──────────┐                   │
│ │ Lease Manager        │                   │
│ └───────────┬──────────┘                   │
│             │                              │
│ ┌───────────▼──────────┐                   │
│ │ Backpressure Manager │                   │
│ └──────────────────────┘                   │
│                                            │
│ ┌──────────────────────┐                   │
│ │ Artifact Gateway     │                   │
│ ├──────────────────────┤                   │
│ │ Credential Broker    │                   │
│ ├──────────────────────┤                   │
│ │ Model Distributor    │                   │
│ ├──────────────────────┤                   │
│ │ Telemetry            │                   │
│ └──────────────────────┘                   │
└──────┬───────────────────────────────┬─────┘
       │                               │
       ▼                               ▼
 PostgreSQL                         NATS
```

---

# 9. Master Crates

Sugestão:

```text
crates/
├── tarantula-master
├── tarantula-protocol
├── tarantula-session
├── tarantula-dispatcher
├── tarantula-execution-store
├── tarantula-artifact
├── tarantula-credentials
├── tarantula-models
├── tarantula-crypto
├── tarantula-telemetry
└── tarantula-common
```

---

# 10. Arquitetura Interna do Agent

```text
┌─────────────────────────────────────────────┐
│               TARANTULA AGENT               │
│                                             │
│ ┌─────────────────────────────────────────┐ │
│ │ Master Connector                        │ │
│ │ gRPC / mTLS / reconnect                 │ │
│ └───────────────────┬─────────────────────┘ │
│                     │                       │
│ ┌───────────────────▼─────────────────────┐ │
│ │ Control Message Router                  │ │
│ └─────────┬─────────────┬─────────────────┘ │
│           │             │                   │
│           ▼             ▼                   │
│      Job Manager    Config Manager          │
│           │                                 │
│           ▼                                 │
│      Job Executor                           │
│           │                                 │
│     ┌─────┴─────┐                           │
│     ▼           ▼                           │
│ Credential    Driver                        │
│ Resolver      Runtime                       │
│                 │                           │
│                 ▼                           │
│          Transport Layer                    │
│      SSH/API/NETCONF/...                    │
│                 │                           │
│                 ▼                           │
│            Network Device                   │
│                                             │
│ ┌─────────────────────────────────────────┐ │
│ │ Local Secure Store                      │ │
│ │ SQLite / spool / outbox / cache         │ │
│ └─────────────────────────────────────────┘ │
└─────────────────────────────────────────────┘
```

---

# 11. Agent Crates

```text
crates/
├── tarantula-agent
├── tarantula-agent-store
├── tarantula-protocol
├── tarantula-driver
├── tarantula-transport
├── tarantula-transport-ssh
├── tarantula-transport-http
├── tarantula-transport-netconf
├── tarantula-policy
├── tarantula-secrets
├── tarantula-artifact
├── tarantula-telemetry
└── tarantula-common
```

---

# 12. Async Runtime

Runtime recomendado:

```text
Tokio
```

Cada tipo de workload deverá possuir limites independentes.

Não utilizar indiscriminadamente:

```rust
tokio::spawn(...)
```

sem controle de concorrência.

Estrutura:

```text
Global Executor
 ├── Device Session Semaphore
 ├── Artifact Semaphore
 ├── Compliance Semaphore
 └── Interactive Session Semaphore
```

---

# 13. Connection Limits

Exemplo inicial:

```yaml
execution:
  concurrent_jobs: 20

connections:
  ssh: 20
  https: 50
  netconf: 10

artifacts:
  concurrent_uploads: 5

interactive:
  concurrent_sessions: 5
```

Valores serão configuráveis.

---

# 14. Comunicação Externa

Canais lógicos:

```text
Agent
 │
 ├── ControlStream
 │
 ├── ArtifactService
 │
 ├── IdentityService
 │
 ├── CredentialService
 │
 └── InteractiveTunnel
 │
 ▼
Master
```

Todos iniciados pelo Agent.

---

# 15. Control Stream

Será o coração do protocolo.

```protobuf
rpc Connect(stream AgentMessage)
    returns (stream MasterMessage);
```

Responsável por:

- hello;
- session establishment;
- heartbeats;
- job dispatch;
- job acknowledgements;
- job progress;
- job completion;
- cancellation;
- capabilities;
- model notifications;
- configuration notifications;
- upgrade requests;
- control signals.

Não deverá carregar payloads grandes.

---

# 16. Por Que Não Enviar Configurações Grandes pelo ControlStream

Isso poderia criar:

```text
10 MB configuration upload
         │
         ▼
control stream blocked
         │
         ▼
heartbeat delayed
         │
         ▼
jobs delayed
```

Portanto:

```text
ControlStream = control

ArtifactService = data
```

---

# 17. Protocol Package

Namespaces:

```protobuf
package tarantula.protocol.v1;
```

Arquivos:

```text
proto/
├── common.proto
├── agent_control.proto
├── enrollment.proto
├── identity.proto
├── artifact.proto
├── credentials.proto
├── interactive.proto
├── jobs.proto
├── telemetry.proto
└── errors.proto
```

---

# 18. Estrutura de common.proto

```protobuf
syntax = "proto3";

package tarantula.protocol.v1;

import "google/protobuf/timestamp.proto";
import "google/protobuf/duration.proto";

message ProtocolVersion {
  uint32 major = 1;
  uint32 minor = 2;
}

message AgentIdentity {
  string agent_id = 1;
  string organization_id = 2;
  string site_id = 3;
}

message MessageMetadata {
  string message_id = 1;
  uint64 sequence = 2;

  google.protobuf.Timestamp sent_at = 3;

  string trace_id = 4;
  string correlation_id = 5;

  uint64 session_epoch = 6;
}

message SoftwareVersion {
  string version = 1;
  string commit = 2;
  string build = 3;
}

message Feature {
  string name = 1;
  uint32 version = 2;
}
```

---

# 19. IDs

Recomendação:

```text
UUIDv7
```

para:

- agent;
- job;
- dispatch;
- artifact;
- session;
- execution;
- credential lease.

Eventos poderão utilizar:

```text
UUIDv7
ou
ULID
```

Nunca utilizar número sequencial global em protocolo público.

---

# 20. Agent Control Service

```protobuf
syntax = "proto3";

package tarantula.protocol.v1;

service AgentControlService {
  rpc Connect(stream AgentMessage)
      returns (stream MasterMessage);
}
```

---

# 21. AgentMessage

```protobuf
message AgentMessage {
  MessageMetadata metadata = 1;

  oneof payload {
    AgentHello hello = 10;

    AgentHeartbeat heartbeat = 11;

    AgentCapacity capacity = 12;

    JobAccepted job_accepted = 20;
    JobStarted job_started = 21;
    JobProgress job_progress = 22;
    JobCompleted job_completed = 23;
    JobFailed job_failed = 24;

    AgentEvent event = 30;
    EventReplay replay = 31;

    ModelState model_state = 40;

    UpdateStatus update_status = 50;
  }

  reserved 100 to 199;
}
```

---

# 22. MasterMessage

```protobuf
message MasterMessage {
  MessageMetadata metadata = 1;

  oneof payload {
    MasterHello hello = 10;

    JobAssignment job_assignment = 20;
    CancelJob cancel_job = 21;

    EventAck event_ack = 30;

    ConfigUpdate config_update = 40;
    ModelUpdate model_update = 41;

    RotateCertificate rotate_certificate = 50;

    UpgradeAgent upgrade_agent = 51;

    DrainAgent drain_agent = 52;

    OpenInteractiveTunnel open_tunnel = 60;
  }

  reserved 100 to 199;
}
```

---

# 23. Primeiro Pacote Obrigatório

A primeira mensagem de toda nova conexão deverá ser:

```text
AgentHello
```

Qualquer outro pacote causa:

```text
FAILED_PRECONDITION
```

e encerramento da stream.

---

# 24. AgentHello

```protobuf
message AgentHello {
  AgentIdentity identity = 1;

  ProtocolVersion protocol = 2;
  SoftwareVersion software = 3;

  string hostname = 4;

  string os = 5;
  string arch = 6;

  repeated Feature features = 7;

  AgentResources resources = 8;

  string boot_id = 9;

  string instance_id = 10;

  uint64 last_known_session_epoch = 11;
}
```

---

# 25. boot_id versus instance_id

`agent_id`:

identidade permanente registrada.

`instance_id`:

identifica a instalação/binário local.

`boot_id`:

muda a cada boot/process lifecycle relevante.

Isso permitirá distinguir:

```text
Agent restarted
```

de:

```text
Agent cloned
```

ou:

```text
same certificate being used elsewhere
```

---

# 26. MasterHello

```protobuf
message MasterHello {
  string master_id = 1;

  string session_id = 2;

  uint64 session_epoch = 3;

  ProtocolVersion negotiated_protocol = 4;

  google.protobuf.Duration heartbeat_interval = 5;

  google.protobuf.Duration heartbeat_timeout = 6;

  uint32 max_inflight_jobs = 7;

  uint64 max_artifact_size = 8;

  repeated Feature enabled_features = 9;

  SoftwareVersion minimum_agent_version = 10;
  SoftwareVersion recommended_agent_version = 11;
}
```

---

# 27. Session Epoch

Toda nova sessão recebe um:

```text
session_epoch
```

monotonicamente crescente por Agent.

Exemplo:

```text
agent-123

session epoch 100
session epoch 101
session epoch 102
```

Se uma sessão antiga ainda existir:

```text
epoch 101
```

e uma nova assumir:

```text
epoch 102
```

a sessão anterior torna-se **fenced**.

Nenhum comando enviado pelo contexto antigo deverá ser aceito.

---

# 28. Duplicate Agent Detection

Caso duas instalações utilizem a mesma identidade:

```text
Agent A ─┐
         ├── same certificate
Agent B ─┘
```

gerar:

```text
SECURITY_EVENT:
DUPLICATE_AGENT_IDENTITY
```

O Master deverá:

1. criar nova epoch;
2. fazer fencing da sessão anterior;
3. registrar evento de segurança;
4. opcionalmente colocar o Agent em `QUARANTINED`.

---

# 29. Estados do Agent

```text
UNREGISTERED
    │
    ▼
ENROLLING
    │
    ▼
REGISTERED
    │
    ▼
CONNECTING
    │
    ▼
CONNECTED
    │
    ▼
READY
```

Estados adicionais:

```text
DEGRADED
DRAINING
QUARANTINED
DISCONNECTED
REVOKED
UPGRADING
```

---

# 30. Estados da Sessão

```text
CONNECTING
    ↓
TLS_AUTHENTICATED
    ↓
HELLO_RECEIVED
    ↓
NEGOTIATED
    ↓
ACTIVE
    ↓
DRAINING
    ↓
CLOSED
```

---

# 31. Enrollment

Enrollment não usará username/password.

Administrador gera:

```text
Enrollment Token
```

Exemplo CLI:

```bash
tarantula-agent enroll \
  --server https://tarantula.example.com \
  --token TARENR_xxxxxxxxxxxxx
```

---

# 32. Enrollment Token

Deve possuir:

```text
256 bits entropy
single use
TTL
organization scope
optional site scope
optional agent name
optional IP restrictions
```

No servidor, armazenar apenas:

```text
SHA-256(token)
```

Nunca o token em claro.

---

# 33. Enrollment Flow

```text
Administrator
     │
     ▼
Generate Enrollment Token
     │
     ▼
Install Agent
     │
     ▼
Agent generates private key locally
     │
     ▼
Agent creates CSR
     │
     ▼
Bootstrap TLS
     │
     ▼
EnrollmentService
     │
     ├── validate token
     ├── validate CSR
     ├── create Agent
     └── delegate signing to CA
     │
     ▼
Agent Certificate
CA chain
Master endpoints
Agent ID
```

---

# 34. CA Private Key

A CA privada **não deverá residir no Master**.

Arquitetura:

```text
Master Enrollment Facade
        │
        ▼
   CA Provider
```

Providers:

```text
Tarantula internal PKI service
HashiCorp Vault PKI
Cloud KMS/Private CA
Enterprise PKI
```

O Master apenas envia CSR para assinatura.

---

# 35. Enrollment Service

```protobuf
service EnrollmentService {
  rpc Enroll(EnrollRequest)
      returns (EnrollResponse);
}
```

---

# 36. EnrollRequest

```protobuf
message EnrollRequest {
  string enrollment_token = 1;

  bytes certificate_signing_request = 2;

  string hostname = 3;

  string os = 4;
  string arch = 5;

  SoftwareVersion software = 6;

  bytes nonce = 7;
}
```

---

# 37. EnrollResponse

```protobuf
message EnrollResponse {
  AgentIdentity identity = 1;

  bytes certificate = 2;
  repeated bytes ca_chain = 3;

  repeated MasterEndpoint masters = 4;

  google.protobuf.Timestamp certificate_expires_at = 5;

  ProtocolVersion protocol = 6;
}
```

---

# 38. Enrollment Listener

Recomendamos separar logicamente:

```text
Bootstrap Endpoint
```

e:

```text
Agent Control Endpoint
```

Bootstrap:

```text
TLS server authentication
Enrollment only
rate limited
```

Control:

```text
strict mTLS
```

Evita colocar endpoints anônimos no mesmo listener mTLS utilizado para execução.

---

# 39. Certificados

Identidade recomendada:

```text
X.509 URI SAN

tarantula://organization/<org-id>/agent/<agent-id>
```

Master valida:

```text
certificate identity
==
AgentHello.identity
```

Mismatch:

```text
UNAUTHENTICATED
```

---

# 40. Algoritmo de Chave

Perfil padrão recomendado:

```text
ECDSA P-256
```

Possíveis:

```text
Ed25519
RSA
```

rustls suporta autenticação com ECDSA, Ed25519 e RSA.

Para clientes com requisitos FIPS, definir perfil criptográfico específico.

---

# 41. Certificate Lifecycle

Valor inicial recomendado:

```text
Certificate lifetime: 7 days
Renewal: 2/3 lifetime
```

Configurável, por exemplo:

```text
24h
7d
30d
```

Quanto menor o lifetime, menor o impacto de uma credencial roubada.

---

# 42. Renovação

```protobuf
service AgentIdentityService {
  rpc RenewCertificate(RenewCertificateRequest)
      returns (RenewCertificateResponse);
}
```

Esse RPC exige o certificado atual ainda válido.

---

# 43. Revogação

O sistema deverá poder:

```text
revoke Agent
```

imediatamente.

Master manterá cache de:

```text
agent_id → identity_state
```

Estados:

```text
ACTIVE
SUSPENDED
QUARANTINED
REVOKED
```

Certificado válido não significa necessariamente Agent autorizado.

---

# 44. Conexão Principal

Fluxo:

```text
Agent
 │
 │ TCP
 ▼
Master
 │
 │ TLS handshake
 ▼
mTLS verified
 │
 ▼
gRPC Connect
 │
 ▼
AgentHello
 │
 ▼
identity validation
 │
 ▼
protocol negotiation
 │
 ▼
MasterHello
 │
 ▼
ACTIVE SESSION
```

---

# 45. Heartbeat

Configuração inicial recomendada:

```text
heartbeat = 15 seconds
timeout = 45 seconds
```

Heartbeat:

```protobuf
message AgentHeartbeat {
  google.protobuf.Timestamp timestamp = 1;

  AgentLoad load = 2;

  uint32 active_jobs = 3;

  uint32 active_device_sessions = 4;

  uint64 spool_bytes = 5;

  bool draining = 6;
}
```

---

# 46. AgentLoad

```protobuf
message AgentLoad {
  double cpu_percent = 1;

  uint64 memory_used_bytes = 2;
  uint64 memory_total_bytes = 3;

  uint64 disk_free_bytes = 4;

  double load_1m = 5;
  double load_5m = 6;
}
```

---

# 47. Presence

O Master mantém:

```text
agent_id
master_id
session_id
epoch
connected_at
last_heartbeat
capacity
```

Localmente em memória.

A projeção distribuída poderá ser publicada em:

```text
NATS JetStream KV
```

O cliente `async-nats` atual possui suporte a JetStream, consumers persistentes e KV stores.

---

# 48. Presence Key

Exemplo:

```text
agents/<agent-id>/presence
```

Conteúdo:

```json
{
  "master_id": "master-02",
  "session_id": "...",
  "epoch": 83,
  "last_seen": "...",
  "state": "ready"
}
```

TTL curto.

---

# 49. Master Failover

Cenário:

```text
Agent
  │
  ▼
Master A
  │
  X crash
```

Agent detecta disconnect.

```text
Agent
 ↓
reconnect backoff
 ↓
Master B
 ↓
new session
 ↓
new epoch
```

---

# 50. Reconnect Policy

Recomendação:

```text
1 second
2 seconds
4 seconds
8 seconds
16 seconds
32 seconds
60 seconds max
```

Sempre aplicar:

```text
full jitter
```

Exemplo:

```text
delay = random(0, min(cap, base * 2^attempt))
```

Isso evita milhares de Agents reconectando simultaneamente.

---

# 51. Reset do Backoff

Após sessão estável por:

```text
5 minutes
```

voltar para:

```text
attempt = 0
```

---

# 52. Master Endpoint Discovery

Agent poderá receber múltiplos endpoints:

```yaml
masters:
  - master-a.example.com:443
  - master-b.example.com:443
  - master-c.example.com:443
```

Ou:

```text
execution.example.com
```

atrás de Load Balancer.

---

# 53. Load Balancer

Preferência para Control Endpoint:

```text
L4 TCP Load Balancer
```

Assim:

```text
TLS terminates on Master
```

e o Master recebe diretamente o certificado mTLS do Agent.

Evitar terminar mTLS em intermediário sem necessidade.

---

# 54. Sticky Session

Não é necessário sticky cookie.

Uma conexão HTTP/2 persistente naturalmente permanece vinculada ao Master enquanto estiver aberta.

Ao reconectar, poderá atingir outro Master.

---

# 55. Job Architecture

Entidades:

```text
Job
└── JobAttempt
     └── Dispatch
          └── Execution
```

---

# 56. Job versus Dispatch

`Job`:

intenção de negócio.

Exemplo:

```text
Backup Router-01
```

`Dispatch`:

uma tentativa de enviar esse Job para um Agent.

Um Job poderá possuir:

```text
Dispatch 1 → timeout
Dispatch 2 → success
```

---

# 57. JobAssignment

```protobuf
message JobAssignment {
  string job_id = 1;

  string dispatch_id = 2;

  uint32 attempt = 3;

  JobType type = 4;

  AssetTarget target = 5;

  string device_model_id = 6;

  string device_model_version = 7;

  string credential_profile_id = 8;

  JobLease lease = 9;

  JobParameters parameters = 10;

  JobPolicy policy = 11;
}
```

---

# 58. JobType

```protobuf
enum JobType {
  JOB_TYPE_UNSPECIFIED = 0;

  BACKUP_CONFIG = 1;
  COLLECT_INVENTORY = 2;
  COLLECT_STATE = 3;

  COMPLIANCE_SCAN = 10;

  EXEC_COMMAND = 20;
  PUSH_CONFIG = 21;
  RESTORE_CONFIG = 22;

  DISCOVERY = 30;

  FIRMWARE_UPGRADE = 40;
}
```

---

# 59. AssetTarget

```protobuf
message AssetTarget {
  string asset_id = 1;

  string address = 2;

  uint32 port = 3;

  string transport = 4;
}
```

Importante:

dados enviados ao Agent são um snapshot necessário para execução.

O Agent não deverá depender de consultar toda a base administrativa.

---

# 60. JobLease

```protobuf
message JobLease {
  string lease_id = 1;

  google.protobuf.Timestamp expires_at = 2;

  uint64 fencing_token = 3;
}
```

---

# 61. Fencing Token

Cada nova tentativa mutável recebe token crescente.

Exemplo:

```text
Job 123

attempt 1 → fencing=15
attempt 2 → fencing=16
```

Se attempt 1 tentar reportar/continuar depois:

```text
15 < 16
```

será considerada obsoleta.

---

# 62. Job Accepted

Agent deve persistir Job localmente **antes** de enviar:

```protobuf
JobAccepted
```

Fluxo:

```text
Master sends Job
       ↓
Agent validates
       ↓
persist local SQLite
       ↓
fsync/transaction
       ↓
JobAccepted
```

Assim um crash imediatamente após ACK não perde o Job.

---

# 63. Job Lifecycle

```text
QUEUED
  ↓
DISPATCHING
  ↓
DISPATCHED
  ↓
ACCEPTED
  ↓
RUNNING
  ↓
SUCCEEDED
```

Falhas:

```text
FAILED
TIMED_OUT
CANCELLED
RECONCILIATION_REQUIRED
```

Estados especiais:

```text
WAITING_FOR_CREDENTIAL
WAITING_FOR_ARTIFACT
WAITING_FOR_APPROVAL
```

---

# 64. JobAccepted

```protobuf
message JobAccepted {
  string job_id = 1;
  string dispatch_id = 2;

  google.protobuf.Timestamp accepted_at = 3;
}
```

---

# 65. JobStarted

```protobuf
message JobStarted {
  string job_id = 1;
  string dispatch_id = 2;

  google.protobuf.Timestamp started_at = 3;
}
```

---

# 66. JobProgress

```protobuf
message JobProgress {
  string job_id = 1;
  string dispatch_id = 2;

  uint32 percent = 3;

  string stage = 4;

  string message = 5;

  uint64 sequence = 6;
}
```

Não usar `message` para dados sensíveis.

---

# 67. JobCompleted

```protobuf
message JobCompleted {
  string job_id = 1;
  string dispatch_id = 2;

  google.protobuf.Timestamp completed_at = 3;

  repeated ArtifactReference artifacts = 4;

  JobResult result = 5;
}
```

---

# 68. JobFailed

```protobuf
message JobFailed {
  string job_id = 1;
  string dispatch_id = 2;

  FailureCode code = 3;

  string safe_message = 4;

  bool retryable = 5;

  ExecutionCertainty certainty = 6;
}
```

---

# 69. Execution Certainty

Campo extremamente importante.

```protobuf
enum ExecutionCertainty {
  EXECUTION_CERTAINTY_UNSPECIFIED = 0;

  NOT_EXECUTED = 1;

  EXECUTED = 2;

  UNKNOWN = 3;
}
```

Exemplo:

```text
SSH connection failed before authentication
certainty = NOT_EXECUTED
```

Pode fazer retry.

Mas:

```text
commands sent
connection lost before response
certainty = UNKNOWN
```

Para operação mutável:

```text
RECONCILIATION_REQUIRED
```

---

# 70. Failure Codes

```protobuf
enum FailureCode {
  FAILURE_UNSPECIFIED = 0;

  DNS_ERROR = 1;
  CONNECTION_REFUSED = 2;
  CONNECTION_TIMEOUT = 3;

  SSH_HOST_KEY_CHANGED = 10;
  AUTHENTICATION_FAILED = 11;
  PRIVILEGE_ESCALATION_FAILED = 12;

  DEVICE_TIMEOUT = 20;
  COMMAND_REJECTED = 21;
  PROMPT_NOT_RECOGNIZED = 22;

  MODEL_ERROR = 30;
  PARSER_ERROR = 31;

  CREDENTIAL_UNAVAILABLE = 40;

  ARTIFACT_ERROR = 50;

  CANCELLED = 60;

  INTERNAL_ERROR = 100;
}
```

---

# 71. Retry Classification

Exemplo:

```text
DNS_ERROR
→ retry

CONNECTION_TIMEOUT
→ retry

AUTHENTICATION_FAILED
→ no immediate retry

SSH_HOST_KEY_CHANGED
→ BLOCK + security alert

MODEL_ERROR
→ quarantine model/job

COMMAND_REJECTED
→ no retry

UNKNOWN MUTATING RESULT
→ reconciliation
```

---

# 72. Authentication Lockout Protection

Nunca:

```text
AUTH_FAILED
retry
retry
retry
retry
```

Isso pode bloquear contas AAA.

Default:

```text
Authentication failure
↓
Credential Profile cooldown
↓
alert
```

---

# 73. Job Idempotency

Agent manterá:

```text
dispatch_id
```

como idempotency key.

Se receber novamente:

```text
dispatch_id = abc
```

e já existir:

```text
DO NOT EXECUTE AGAIN
```

Responder com estado conhecido.

---

# 74. Duplicate Delivery

Fluxo válido:

```text
Master
  ↓ Job ABC
Agent
  ↓ accepted
network disconnect
Master did not receive ACK
  ↓
Job ABC redelivered
```

Agent consulta local store:

```text
ABC exists
```

e responde:

```text
already accepted / running / completed
```

Sem repetir execução.

---

# 75. Durable Agent Outbox

Eventos importantes serão persistidos localmente antes de transmissão.

```text
Agent SQLite

outbox
├── event_id
├── type
├── payload
├── created_at
├── attempt
└── acknowledged_at
```

Eventos:

```text
JobAccepted
JobStarted
JobCompleted
JobFailed
ConfigCollected
CriticalLocalEvent
```

---

# 76. Event ACK

Master envia:

```protobuf
message EventAck {
  string event_id = 1;
}
```

Somente após ACK o Agent poderá remover o evento do outbox segundo política de retenção.

---

# 77. Heartbeat Não É Durable

Não existe motivo para replay de:

```text
heartbeat de 10 minutos atrás
```

Portanto:

```text
heartbeat = ephemeral
```

Job result:

```text
durable
```

---

# 78. Agent Local Database

Recomendação:

```text
SQLite
```

Estrutura aproximada:

```text
jobs
job_events
outbox
artifacts
model_cache
policy_cache
master_state
certificate_metadata
settings
```

---

# 79. WAL

Usar:

```text
SQLite WAL mode
```

com transações curtas.

Nunca manter transação SQLite aberta durante uma sessão SSH.

---

# 80. Secure Spool

Payloads sensíveis do spool deverão ser cifrados.

```text
Agent Local Master Key
        ↓
Encrypted payload
```

Onde possível, master key protegida por:

```text
TPM
OS keyring
system credential store
```

Fallback:

```text
root-owned file
0600
```

com alerta sobre nível de proteção.

---

# 81. Artefatos

Configurações, logs de execução e outros arquivos serão objetos.

Tipos:

```protobuf
enum ArtifactType {
  ARTIFACT_UNSPECIFIED = 0;

  RAW_CONFIGURATION = 1;
  SANITIZED_CONFIGURATION = 2;

  COMMAND_OUTPUT = 3;
  INVENTORY_SNAPSHOT = 4;
  STATE_SNAPSHOT = 5;

  MODEL_PACK = 10;
  POLICY_PACK = 11;

  FIRMWARE_IMAGE = 20;
}
```

---

# 82. Artifact Service

```protobuf
service ArtifactService {
  rpc Upload(stream ArtifactUploadMessage)
      returns (ArtifactReceipt);

  rpc Download(ArtifactRequest)
      returns (stream ArtifactChunk);
}
```

---

# 83. Upload Protocol

Primeiro frame:

```protobuf
message ArtifactUploadStart {
  string artifact_id = 1;

  ArtifactType type = 2;

  uint64 uncompressed_size = 3;

  string sha256 = 4;

  Compression compression = 5;

  string job_id = 6;
}
```

Frames seguintes:

```protobuf
message ArtifactChunk {
  string artifact_id = 1;

  uint64 offset = 2;

  bytes data = 3;
}
```

---

# 84. Artifact Completion

Master deverá validar:

```text
expected size
actual size

expected SHA-256
actual SHA-256
```

Mismatch:

```text
DATA_LOSS
```

e artefato rejeitado.

---

# 85. Chunk Size

Valor inicial:

```text
256 KiB
```

Configurável após benchmarks.

Evitar mensagens gRPC gigantes.

---

# 86. Compressão

Configurações normalmente possuem excelente compressibilidade.

Recomendação:

```text
zstd
```

antes do upload.

Metadata informa:

```text
compression = ZSTD
```

Não depender exclusivamente de compressão transparente do gRPC.

---

# 87. Direct-to-Object-Storage

Modo avançado:

```text
Master
  ↓
signed upload authorization
  ↓
Agent ─────────► S3
```

Vantagens:

- reduz bandwidth no Master;
- melhora escala.

Desvantagens:

- Agent precisa alcançar Object Storage;
- aumenta superfície de rede.

Portanto:

```text
default:
Agent → Master → Object Storage
```

Opcional:

```text
direct upload
```

---

# 88. Credenciais

Job carrega:

```text
credential_profile_id
```

Nunca:

```text
username
password
private_key
```

diretamente no `JobAssignment`.

---

# 89. Credential Resolution Modes

```text
CENTRAL
DIRECT_EXTERNAL
LOCAL_EDGE
```

### CENTRAL

Master atua como broker.

### DIRECT_EXTERNAL

Agent obtém credencial diretamente do Vault.

### LOCAL_EDGE

Credencial existe somente no site do Agent.

---

# 90. Credential Service

```protobuf
service CredentialService {
  rpc Acquire(CredentialRequest)
      returns (CredentialLease);

  rpc Release(CredentialRelease)
      returns (CredentialReleaseResult);
}
```

---

# 91. Credential Request

```protobuf
message CredentialRequest {
  string job_id = 1;

  string credential_profile_id = 2;

  string asset_id = 3;

  string purpose = 4;
}
```

---

# 92. Credential Lease

```protobuf
message CredentialLease {
  string lease_id = 1;

  CredentialMode mode = 2;

  google.protobuf.Timestamp expires_at = 3;

  oneof grant {
    CredentialBundle credential = 10;
    ExternalSecretGrant external = 11;
    LocalSecretReference local = 12;
  }
}
```

---

# 93. Credential Memory Handling

No Agent, utilizar abstrações que evitem exposição acidental via `Debug` e realizem zeroização.

O crate `secrecy` fornece wrappers para acesso explícito ao segredo e utiliza `zeroize` para apagar memória no `drop`; `zeroize` foi desenhado para evitar que a remoção seja simplesmente otimizada pelo compilador.

Padrão:

```rust
SecretString
```

ou wrapper equivalente.

Nunca:

```rust
#[derive(Debug)]
struct Credentials {
    password: String,
}
```

---

# 94. Logging de Credenciais

Logs deverão possuir redaction centralizado.

Proibidos:

```text
password=
secret=
community=
token=
private_key=
```

Além de prevenção estrutural, testes automatizados deverão procurar vazamento de fixtures secretas.

---

# 95. SSH Transport

Candidato principal:

```text
russh
```

O projeto fornece implementação SSH assíncrona baseada em Tokio/futures e permite controle explícito da verificação da chave do servidor.

---

# 96. SSH Host Key Verification

Nunca aceitar automaticamente qualquer chave.

Modos:

```text
STRICT
LEARN
INSECURE
```

### STRICT

Fingerprint esperado deve corresponder.

### LEARN

Primeira chave aprovada/registrada vira baseline.

Mudança futura:

```text
CRITICAL SECURITY EVENT
```

### INSECURE

Somente mediante configuração explícita e alerta permanente.

O `russh::client::Handler` exige tratamento de `check_server_key` e seu comportamento padrão é rejeitar a chave, o que é um bom fundamento para nossa implementação segura.

---

# 97. Host Key Changed

Evento:

```text
SSH_HOST_KEY_CHANGED
```

Não tentar password authentication depois disso.

Isso evita:

```text
MITM
↓
Agent submits credentials
```

---

# 98. Device Connection Manager

Interface:

```rust
trait Transport {
    async fn connect(
        &self,
        target: &Target,
        credential: &Credential,
    ) -> Result<Box<dyn Session>, TransportError>;
}
```

Session:

```rust
trait Session {
    async fn exec(
        &mut self,
        command: &str,
    ) -> Result<CommandOutput, TransportError>;

    async fn close(&mut self)
        -> Result<(), TransportError>;
}
```

---

# 99. Drivers Não Acessam Rede Diretamente

Driver:

```text
desired action
```

Transport:

```text
network communication
```

Exemplo:

```text
Cisco IOS Driver
        │
        │ execute("show running-config")
        ▼
Transport abstraction
        │
        ▼
SSH implementation
```

Isso aumenta testabilidade.

---

# 100. Job Executor

Pipeline:

```text
Receive Job
    ↓
Validate Job
    ↓
Persist
    ↓
Acquire Capacity
    ↓
Resolve Model
    ↓
Resolve Credential
    ↓
Connect
    ↓
Execute Workflow
    ↓
Produce Artifact
    ↓
Upload
    ↓
Report Result
    ↓
Zeroize Secrets
    ↓
Cleanup
```

---

# 101. Cancellation

Master poderá enviar:

```protobuf
message CancelJob {
  string job_id = 1;
  string dispatch_id = 2;

  string reason = 3;
}
```

Cancelamento será:

```text
cooperative
```

Não necessariamente imediato.

---

# 102. Safe Cancellation Points

Exemplo:

```text
Connect
✓ cancel safe

show running-config
✓ cancel after current command

firmware write
✗ unsafe

reload
✗ potentially unsafe
```

Drivers deverão declarar safe points.

---

# 103. Drain Agent

Para manutenção:

```text
Master → Agent:
DRAIN
```

Agent:

```text
stop accepting new jobs
finish current safe jobs
report DRAINED
```

Permite upgrades seguros.

---

# 104. Agent Capacity

Agent reportará capacidade dinamicamente.

```protobuf
message AgentCapacity {
  uint32 max_jobs = 1;

  uint32 running_jobs = 2;

  uint32 available_slots = 3;

  bool accepting_jobs = 4;
}
```

---

# 105. Placement Engine

Seleção de Agent considera:

```text
Asset site
Agent site
Agent labels
Capabilities
Device protocol
Agent state
Available capacity
Administrative policy
```

---

# 106. Agent Labels

Exemplo:

```yaml
labels:
  region: br-ne
  site: recife-dc
  zone: management
  capability.snmp: "true"
  security.level: high
```

---

# 107. Agent Groups

Um Site pode ter:

```text
Agent A
Agent B
Agent C
```

Assets serão associados a:

```text
Agent Group
```

e não necessariamente a um Agent único.

Isso permite failover.

---

# 108. Placement Strategy

Exemplo:

```text
asset
 ↓
site
 ↓
eligible agent group
 ↓
READY agents
 ↓
capability filter
 ↓
capacity filter
 ↓
least-loaded / weighted random
```

---

# 109. Agent Affinity

Opcional:

```text
prefer same Agent
```

para melhorar:

- cache de model;
- network locality;
- observabilidade.

Nunca tornar essa affinity obrigatória sem necessidade.

---

# 110. Backpressure

gRPC já utiliza mecanismos de flow control no streaming para evitar que o receptor seja sobrecarregado, mas Tarantula deverá adicionar limites no nível da aplicação.

Camadas:

```text
NATS Consumer Limit
      ↓
Master Dispatcher Limit
      ↓
Per-Agent Queue Limit
      ↓
Agent Job Limit
      ↓
Protocol Connection Limit
      ↓
Device Rate Limit
```

---

# 111. Master Per-Agent Queue

Exemplo:

```text
256 pending control messages
```

Nunca queue ilimitada.

Quando cheia:

```text
RESOURCE_EXHAUSTED
```

ou suspender dispatch.

---

# 112. Per-Site Rate Limiting

Exemplo:

```yaml
sites:
  branch-office:
    new_connections_per_second: 5
    concurrent_sessions: 20
```

Protege links pequenos.

---

# 113. Per-Device Rate Limiting

Nunca executar simultaneamente:

```text
backup
inventory
compliance
restore
```

no mesmo equipamento indiscriminadamente.

Resource key:

```text
asset:<asset-id>
```

Jobs mutáveis recebem exclusão exclusiva.

---

# 114. Locking

Tipos:

```text
READ
WRITE
```

Exemplo:

```text
backup = READ
inventory = READ
restore = WRITE
push-config = WRITE
firmware = WRITE
```

Dependendo do equipamento, mesmo jobs de leitura poderão precisar serialização.

Driver pode declarar:

```yaml
execution:
  parallel_sessions: false
```

---

# 115. Job Lease Renewal

Jobs longos precisam renovar lease.

Exemplo:

```text
lease = 60 seconds
renew every = 20 seconds
```

Renewal pode ocorrer implicitamente via progress/heartbeat ou mensagem dedicada.

---

# 116. Lease Expiration — Read-Only

Para Job read-only:

```text
lease expires
↓
Agent unavailable
↓
job becomes retryable
```

---

# 117. Lease Expiration — Mutating

Para write job:

```text
lease expires
```

não significa:

```text
safe to retry
```

Resultado:

```text
VERIFY_EXECUTION_STATE
```

antes de redispatch.

---

# 118. Deadlines

Todo RPC unary deverá definir deadline.

gRPC recomenda deadlines para evitar operações esperando indefinidamente e melhorar utilização de recursos em sistemas distribuídos.

Exemplo:

```text
Enroll              15s
RenewCertificate    15s
AcquireCredential    10s
Artifact Start       15s
Health                3s
```

Streams long-lived não terão deadline global curto.

---

# 119. Job Timeouts

Timeout de Job é independente de deadline gRPC.

Exemplo:

```yaml
timeouts:
  connect: 10s
  authenticate: 15s
  command: 30s
  job: 5m
```

Drivers poderão substituir defaults.

---

# 120. Keepalive

Duas camadas:

```text
Application Heartbeat
HTTP/2 Keepalive
```

Sugestão inicial:

```text
Application heartbeat = 15s
Application timeout   = 45s

HTTP/2 keepalive      ≈ 60s
```

Valores deverão ser testados com proxies/LBs reais.

---

# 121. gRPC Health

Master deverá implementar o protocolo padrão de gRPC Health Checking.

`tonic-health` fornece implementação compatível com o serviço `grpc.health.v1.Health`.

Estados:

```text
SERVING
NOT_SERVING
```

---

# 122. Health versus Readiness

Separar:

```text
liveness
readiness
```

Master pode estar vivo, mas não pronto se:

```text
PostgreSQL unavailable
NATS unavailable
certificate store unavailable
```

---

# 123. Reflection

Tonic possui suporte a gRPC Server Reflection.

Recomendação:

```text
Development:
reflection enabled

Production:
disabled by default
```

Ou restrito à interface administrativa interna.

---

# 124. Middleware

Interceptors serão usados para tarefas simples relacionadas a metadata/autorização.

Tonic recomenda Tower middleware quando é necessário comportamento mais abrangente, especialmente quando se deseja atuar também sobre respostas.

Stack sugerida:

```text
Connection
 ↓
TLS
 ↓
Identity middleware
 ↓
Trace middleware
 ↓
Rate limit
 ↓
Authorization
 ↓
Service handler
```

---

# 125. Correlation IDs

Toda operação terá:

```text
trace_id
correlation_id
job_id
dispatch_id
agent_id
asset_id
```

Logs Master e Agent poderão ser correlacionados.

---

# 126. gRPC Error Mapping

Padrão:

```text
INVALID_ARGUMENT
invalid request

UNAUTHENTICATED
certificate / authentication problem

PERMISSION_DENIED
authenticated but not authorized

NOT_FOUND
unknown resource

ALREADY_EXISTS
duplicate registration

FAILED_PRECONDITION
protocol/state incompatible

ABORTED
lease/CAS conflict

RESOURCE_EXHAUSTED
rate/capacity limit

DEADLINE_EXCEEDED
timeout

UNAVAILABLE
temporary dependency failure

DATA_LOSS
artifact checksum failure

INTERNAL
unexpected server failure
```

---

# 127. Application Errors

Não depender apenas do status gRPC.

Job failures utilizarão:

```text
FailureCode
```

Status gRPC representa falha de protocolo/transporte.

Job result representa falha operacional.

---

# 128. Protocol Versioning

Toda conexão anuncia:

```text
major
minor
```

Exemplo:

```text
Agent: 1.4
Master: 1.7

Negotiated:
1.4-compatible
```

---

# 129. Version Rules

Major:

```text
breaking protocol change
```

Minor:

```text
backward-compatible addition
```

---

# 130. Protobuf Compatibility Rules

Obrigatórias:

```text
Never reuse field numbers.
```

Ao remover:

```protobuf
reserved 7;
reserved "old_field";
```

Novos campos serão opcionais semanticamente.

Não alterar significado de campo existente.

Não alterar enum existente reutilizando valor numérico.

---

# 131. Capability Negotiation

Versão não será suficiente.

Agent anuncia:

```text
features:
  artifact.v2
  semantic-diff-input.v1
  local-vault.v1
  interactive.v1
  wasm-driver.v1
```

Master responde recursos habilitados.

---

# 132. Example Negotiation

```text
Agent:
protocol 1.7
features:
  backup.v1
  compliance.v2
  local-vault.v1

Master:
protocol 1.8
features:
  backup.v1
  compliance.v3
```

Resultado:

```text
backup.v1
compliance.v2
```

---

# 133. Minimum Agent Version

Master poderá informar:

```text
minimum_agent_version
recommended_agent_version
```

Estados:

```text
SUPPORTED
OUTDATED
DEPRECATED
BLOCKED
```

---

# 134. Model Synchronization

Agent mantém cache de:

```text
Device Models
Policy Packs
Parser Packs
```

Cada pacote:

```text
id
version
sha256
signature
```

---

# 135. Model Manifest

Master envia:

```protobuf
message ModelUpdate {
  string model_id = 1;
  string version = 2;

  string sha256 = 3;

  bytes signature = 4;

  string artifact_id = 5;
}
```

Agent:

```text
download
↓
hash verify
↓
signature verify
↓
schema validation
↓
test basic compatibility
↓
atomic install
```

---

# 136. Atomic Model Update

Nunca sobrescrever pacote em uso.

```text
models/
  cisco-ios/
    1.4.0/
    1.5.0/
```

Job referencia versão específica:

```text
cisco-ios@1.4.0
```

Assim atualização não muda Job em andamento.

---

# 137. Signed Model Packs

Official model:

```text
SHA-256
+
EdDSA/ECDSA signature
```

Agent possui public signing key do registry.

Pacote adulterado:

```text
reject
+
security event
```

---

# 138. Config Distribution

Master poderá enviar configuração operacional do Agent:

```protobuf
message ConfigUpdate {
  uint64 revision = 1;

  AgentRuntimeConfig config = 2;

  string sha256 = 3;
}
```

Agent só aplica:

```text
revision > current_revision
```

---

# 139. Configuration Rollback

Agent mantém:

```text
current
previous
```

Se nova configuração impedir funcionamento:

```text
automatic local rollback
```

quando possível.

---

# 140. Agent Upgrade

Fluxo:

```text
UpgradeAgent
     ↓
download artifact
     ↓
verify signature
     ↓
drain
     ↓
stage binary
     ↓
atomic swap
     ↓
restart
     ↓
health
     ↓
commit
```

Falha:

```text
rollback
```

---

# 141. UpgradeAgent

```protobuf
message UpgradeAgent {
  string version = 1;

  string artifact_id = 2;

  string sha256 = 3;

  bytes signature = 4;

  string channel = 5;
}
```

---

# 142. Release Channels

```text
stable
beta
canary
```

Agent Group poderá estar associado a um channel.

---

# 143. Rolling Upgrade

Exemplo:

```text
5% Agents
 ↓
health window
 ↓
25%
 ↓
health window
 ↓
50%
 ↓
100%
```

Rollback automático se taxa de erro subir acima do threshold.

---

# 144. Interactive Sessions

Terminal Web não deverá utilizar o ControlStream para grandes quantidades de dados interativos.

Usaremos túnel separado.

Fluxo:

```text
Web
 │
 ▼
Master
 │ ControlStream:
 │ OpenInteractiveTunnel
 ▼
Agent
 │
 │ Agent initiates new gRPC stream
 ▼
Master InteractiveTunnelService
```

---

# 145. Interactive Service

```protobuf
service InteractiveTunnelService {
  rpc Tunnel(stream AgentTunnelFrame)
      returns (stream MasterTunnelFrame);
}
```

---

# 146. Tunnel Frames

```text
OPEN
OPENED
DATA
RESIZE
PING
PONG
EOF
CLOSE
ERROR
```

---

# 147. Session ID

Toda terminal session possuirá:

```text
interactive_session_id
```

vinculado a:

```text
user_id
asset_id
agent_id
approval_id
audit_id
```

---

# 148. Command Guard

Agent deverá receber política previamente compilada:

```text
ALLOW
DENY
REQUIRE_APPROVAL
```

Mesmo que Web/Master seja comprometido parcialmente, Agent poderá aplicar guardrails locais.

---

# 149. Defense in Depth para Automação

Agent deve verificar:

```text
Job type permitted?
Asset permitted?
Model permitted?
Current lease valid?
Fencing token valid?
Maintenance window valid?
Approval reference valid?
Command policy valid?
```

antes de write.

---

# 150. Signed Execution Authorization

Funcionalidade Enterprise recomendada.

Para Jobs críticos, Control Plane gera:

```text
Execution Authorization
```

assinado.

Contém:

```text
job_id
asset_id
operation hash
approved_by
valid_from
valid_until
```

Agent valida assinatura antes de executar.

Isso reduz confiança implícita no Master.

---

# 151. Secure Edge Mode

Modo Enterprise:

```text
Master
   │
   │ Job metadata
   ▼
Agent
   │
   ├── Local Vault
   ├── Local raw configs
   └── Local policies
```

Master recebe somente:

```text
hash
score
findings
sanitized diff
execution status
```

---

# 152. HA Master Cluster

```text
                L4 Load Balancer
                       │
       ┌───────────────┼───────────────┐
       ▼               ▼               ▼
   Master A        Master B        Master C
       │               │               │
       └───────────────┼───────────────┘
                       ▼
                  NATS Cluster
                       │
                       ▼
                  PostgreSQL
```

Masters são:

```text
stateless-ish
```

Sessão TCP/gRPC é local, mas todo estado necessário para recuperação é externo ou reconstruível.

---

# 153. Session Registry

Cada Master mantém localmente:

```rust
HashMap<AgentId, AgentSession>
```

Conceitualmente.

Nunca será fonte definitiva após crash.

Presence distribuída permite reconstrução.

---

# 154. Master ID

Cada processo Master terá:

```text
master_id
```

e:

```text
instance_id
boot_id
```

Assim podemos detectar restart.

---

# 155. Job Routing Entre Masters

Suponha:

```text
Agent 123 conectado ao Master B
```

Presence:

```text
agent-123 → master-b
```

Dispatcher descobre isso e publica:

```text
tarantula.master.master-b.dispatch
```

Master B recebe e envia pela stream.

---

# 156. NATS Subjects

Sugestão:

```text
tarantula.execution.job.ready

tarantula.master.<master_id>.dispatch

tarantula.event.job.accepted
tarantula.event.job.started
tarantula.event.job.completed
tarantula.event.job.failed

tarantula.event.agent.connected
tarantula.event.agent.disconnected

tarantula.event.security.agent
```

---

# 157. JetStream Consumers

Utilizar durable consumers para eventos que não podem ser perdidos.

A configuração atual de consumers JetStream permite controle de `ack_policy`, `ack_wait`, `max_deliver`, `max_ack_pending` e backoff, recursos úteis para o Execution Plane.

---

# 158. Transactional Outbox — Web

Ao criar Job:

```text
BEGIN

INSERT jobs
INSERT outbox_events

COMMIT
```

Publisher posteriormente:

```text
outbox
 ↓
NATS
```

Nunca:

```text
INSERT job
↓
publish NATS
```

sem coordenação, pois existe janela de inconsistência.

---

# 159. Master Inbox

Da mesma forma, eventos críticos recebidos pelo Master poderão utilizar padrão Inbox.

```text
event_id unique
```

Duplicatas serão descartadas.

---

# 160. PostgreSQL Execution Tables

```text
jobs
job_attempts
job_dispatches
job_events
agent_sessions
agent_presence_history
artifacts
```

Master terá role SQL restrita.

Exemplo:

```text
tarantula_execution
```

Não possuir acesso desnecessário a:

```text
users
billing
SSO secrets
```

---

# 161. CAS para Claim

Antes de dispatch:

```sql
UPDATE job_dispatches
SET
    state = 'DISPATCHING',
    master_id = $master,
    version = version + 1
WHERE
    id = $dispatch
    AND state = 'QUEUED'
    AND version = $expected;
```

Rows affected:

```text
1 → claimed
0 → another Master won
```

---

# 162. Split-Brain Protection

Três mecanismos:

```text
Database CAS
+
Session Epoch
+
Job Fencing Token
```

Nenhum mecanismo isolado será considerado suficiente.

---

# 163. Agent Network Partition

Cenário:

```text
Agent loses Master connection
but still has device connectivity
```

Read-only job em andamento:

pode terminar e armazenar resultado localmente.

Write job:

deverá seguir política específica.

Recomendação default:

```text
abort at next safe checkpoint
```

Se alteração já entrou em estágio não interrompível:

```text
finish safe transaction
+
record locally
+
RECONCILIATION_REQUIRED
```

---

# 164. Offline Collection

Opcional:

Agent poderá executar certos Jobs agendados localmente mesmo sem Master.

Primeira versão:

```text
disabled
```

Futuro:

```text
Edge Schedule
```

para ambientes intermittently connected.

---

# 165. Offline Spool

Se Master indisponível:

```text
configuration
inventory
job result
```

serão armazenados localmente.

Quando conexão retornar:

```text
Replay Outbox
```

---

# 166. Spool Quota

Obrigatória.

Exemplo:

```yaml
spool:
  max_bytes: 5GB
  critical_reserve: 500MB
```

Ao aproximar-se do limite:

```text
stop low-priority collection
```

Nunca preencher todo filesystem silenciosamente.

---

# 167. Disk Pressure States

```text
NORMAL
PRESSURE
CRITICAL
READ_ONLY
```

Reportar no heartbeat.

---

# 168. Resource Protection

Agent deve possuir:

```text
CPU limit
Memory limit
Open file limit
Connection limit
Spool limit
```

e degradação controlada.

---

# 169. Priority

```protobuf
enum JobPriority {
  PRIORITY_UNSPECIFIED = 0;

  EMERGENCY = 10;
  INTERACTIVE = 20;
  EVENT_DRIVEN = 30;
  SCHEDULED = 40;
  MAINTENANCE = 50;
}
```

---

# 170. Fair Scheduling

Não permitir que:

```text
Site A com 40.000 devices
```

bloqueie:

```text
Site B com 20 devices
```

Aplicar fair queueing por:

```text
organization
site
priority
```

---

# 171. Observabilidade Master

Metrics:

```text
master_agent_sessions

master_agent_connect_total

master_agent_disconnect_total

master_dispatch_total

master_dispatch_latency_seconds

master_job_accept_latency_seconds

master_message_queue_depth

master_artifact_upload_bytes

master_grpc_errors_total
```

---

# 172. Observabilidade Agent

```text
agent_master_connected

agent_reconnect_total

agent_jobs_running

agent_jobs_completed_total

agent_jobs_failed_total

agent_device_sessions

agent_spool_bytes

agent_outbox_events

agent_artifact_upload_bytes
```

---

# 173. Trace Context

`trace_id` seguirá uma operação desde:

```text
Web
↓
Job
↓
NATS
↓
Master
↓
Agent
↓
Device
```

Quando possível, utilizar contexto OpenTelemetry/W3C internamente.

---

# 174. Logs

Formato:

```json
{
  "timestamp": "...",
  "level": "INFO",
  "component": "agent",
  "agent_id": "...",
  "job_id": "...",
  "asset_id": "...",
  "trace_id": "...",
  "event": "device_connected"
}
```

---

# 175. Campos Proibidos em Logs

```text
password
credential
private_key
raw_config
community
token
authorization header
certificate private key
```

---

# 176. Metrics Cardinality

Não usar:

```text
asset_id
job_id
```

como label Prometheus em métricas globais.

Criaria cardinalidade excessiva.

Usar esses IDs nos logs/traces.

---

# 177. Security Boundaries

```text
Internet / WAN
      │
      ▼
mTLS Master Boundary
      │
      ▼
Agent Identity
      │
      ▼
Local Execution Boundary
      │
      ▼
Credential Boundary
      │
      ▼
Device Management Network
```

---

# 178. Master Exposure

Publicamente acessível somente o necessário:

```text
443/tcp gRPC
```

Admin endpoints devem estar:

```text
private/internal
```

---

# 179. Agent Exposure

Por padrão:

```text
0 inbound ports
```

O Agent não precisa aceitar conexões externas.

---

# 180. Agent Process User

Executar como:

```text
tarantula-agent
```

Não como:

```text
root
```

salvo recurso específico que realmente exija privilégio.

---

# 181. Linux Hardening

Systemd:

```text
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
RestrictNamespaces=true
```

A lista final precisa considerar acesso necessário a TPM/cert stores.

---

# 182. Container Hardening

Agent container:

```text
read-only root filesystem
non-root
drop capabilities
seccomp
AppArmor/SELinux
```

Volume persistente somente para:

```text
state
models
spool
```

---

# 183. Master Hardening

Master também:

```text
non-root
read-only root filesystem
minimal image
no shell if possible
signed image
SBOM
```

---

# 184. Protocol Input Validation

Nunca confiar em Agent apenas porque mTLS passou.

Master validará:

```text
message size
enum
UUID
timestamps
organization
session epoch
sequence
lease
ownership
```

Da mesma forma, Agent validará mensagens do Master.

---

# 185. Size Limits

Exemplo inicial:

```text
Control message:
1 MiB max

Artifact chunk:
256 KiB

Model manifest:
1 MiB

Job parameters:
256 KiB
```

Payload maior deve virar Artifact.

---

# 186. Sequence Numbers

Cada direção do ControlStream terá sequência monotônica.

```text
Agent:
1
2
3
4

Master:
1
2
3
```

Auxilia:

- debugging;
- detection de comportamento incorreto;
- replay diagnostics.

Não substitui `event_id`.

---

# 187. Clock Skew

Nunca confiar exclusivamente no relógio do Agent para decisões de segurança.

Master timestamp é canônico para:

```text
received_at
```

Agent timestamp é preservado como:

```text
observed_at
```

---

# 188. NTP Drift Detection

Heartbeat poderá carregar clock info.

Se diferença:

```text
> threshold
```

gerar:

```text
AGENT_CLOCK_SKEW
```

Importante para auditoria e certificados.

---

# 189. Graceful Shutdown — Master

Fluxo:

```text
SIGTERM
 ↓
set readiness false
 ↓
stop accepting new Agents
 ↓
mark draining
 ↓
stop new dispatch
 ↓
notify Agents if desired
 ↓
allow short grace period
 ↓
close streams
```

Agent reconecta em outro Master.

---

# 190. Graceful Shutdown — Agent

```text
SIGTERM
 ↓
stop accepting jobs
 ↓
mark draining
 ↓
finish safe Jobs
 ↓
persist state
 ↓
flush durable outbox when possible
 ↓
close stream
```

---

# 191. Testing do Protocolo

Obrigatórios:

```text
unit tests
serialization tests
backward compatibility tests
fuzz tests
integration tests
network fault tests
HA tests
```

---

# 192. Proto Compatibility CI

CI deve comparar:

```text
proto current
vs
proto previous release
```

e falhar se:

```text
field number reused
field removed improperly
enum incompatible
RPC removed
type incompatible
```

Ferramenta candidata:

```text
Buf
```

para lint e breaking-change detection.

---

# 193. Fault Injection Tests

Testar:

```text
disconnect before JobAccepted

disconnect after JobAccepted

disconnect during artifact

disconnect after write command

Master crash

Agent crash

NATS unavailable

PostgreSQL unavailable

Object Storage unavailable

credential provider unavailable
```

---

# 194. Network Simulation

Testar:

```text
100ms latency
500ms latency

1% packet loss
5% packet loss

connection reset

proxy idle timeout

bandwidth limitation
```

---

# 195. HA Test

Cenário obrigatório:

```text
10.000 simulated Agents
        │
        ▼
    Master A
```

Derrubar Master A.

Esperado:

```text
jittered reconnect
↓
Masters B/C
↓
no thundering herd
↓
no duplicate mutating execution
```

---

# 196. Agent Simulation Framework

Criar:

```text
tarantula-agent-simulator
```

Capaz de simular:

```text
1
100
1.000
10.000
```

Agents sem equipamentos reais.

Comportamentos configuráveis:

```text
heartbeat
job latency
artifact upload
errors
disconnect
slow client
```

---

# 197. Slow Consumer Tests

Simular Agent:

```text
reads 1 message / 10 seconds
```

Master não pode:

```text
OOM
```

Fila bounded + flow control deverão limitar impacto.

---

# 198. Scale Target — Master

Meta arquitetural inicial por instância, a validar por benchmark:

```text
5.000–10.000 idle/mostly-idle Agent streams
```

e milhares de Agents distribuídos por cluster.

Não publicar isso como SLA até benchmark real.

---

# 199. Scale Target — Control Events

Projetar desde o início para:

```text
hundreds to thousands events/sec
```

sem exigir microsserviços adicionais.

---

# 200. Memory Budget

Sessão Agent não deverá alocar megabytes permanentemente.

Ideal:

```text
few KB / tens of KB
```

por sessão ociosa.

Fila bounded é essencial.

---

# 201. gRPC Flow Control

Tonic expõe parâmetros relacionados a HTTP/2 stream e connection windows; não devemos alterá-los prematuramente sem benchmarks.

Inicialmente:

```text
use safe defaults
+
application backpressure
```

Otimizar somente após profiling.

---

# 202. Master Runtime

Tasks principais:

```text
grpc_acceptor

session_manager

nats_job_consumer

dispatch_router

lease_reaper

presence_publisher

artifact_workers

telemetry_exporter

health_manager
```

Todas devem possuir:

```text
supervision
cancellation
metrics
```

---

# 203. Agent Runtime

```text
master_connector

control_reader

control_writer

job_supervisor

artifact_uploader

credential_manager

device_session_manager

outbox_replayer

spool_manager

health_reporter

update_manager
```

---

# 204. Internal Message Passing

Rust internal channels:

```text
tokio::mpsc
watch
broadcast
oneshot
```

Sempre bounded onde houver produção potencialmente ilimitada.

---

# 205. CancellationToken

Utilizar mecanismo central de cancellation para shutdown e Jobs.

Exemplo conceitual:

```rust
CancellationToken
```

Job child tokens derivados do token global.

---

# 206. Panic Policy

Uma falha em Driver não deverá derrubar o Agent inteiro.

Boundary:

```text
Job Task
```

deverá capturar erros.

Panic inesperado:

```text
record INTERNAL_ERROR
```

Porém não usar `catch_unwind` como substituto de código seguro em todo lugar.

---

# 207. Model Runtime Isolation

Drivers declarativos não poderão executar:

```text
arbitrary shell
filesystem
network
```

sem capability explícita.

Plugins WASM futuramente receberão capabilities limitadas.

---

# 208. Interactive Isolation

Interactive session jamais compartilhará credencial ou buffer com outro usuário/session.

Cada sessão terá:

```text
own execution context
own audit context
own timeout
```

---

# 209. Session Recording

Enterprise:

```text
input
output
resize
timestamps
```

armazenados como artefato auditável.

Secrets digitados deverão poder ser mascarados conforme policy.

---

# 210. Security Event Examples

```text
AGENT_CERTIFICATE_REJECTED

AGENT_IDENTITY_DUPLICATED

AGENT_CLOCK_SKEW

AGENT_PROTOCOL_DOWNGRADE

AGENT_MODEL_SIGNATURE_INVALID

AGENT_UPDATE_SIGNATURE_INVALID

SSH_HOST_KEY_CHANGED

CREDENTIAL_ACCESS_DENIED

UNAUTHORIZED_WRITE_JOB

FENCING_TOKEN_REJECTED
```

---

# 211. Protocol Downgrade Protection

Master poderá definir:

```text
minimum_protocol
```

Se Agent oferecer versão abaixo:

```text
FAILED_PRECONDITION
```

e não negociar silenciosamente para protocolo vulnerável.

---

# 212. Quarantine

Master pode enviar:

```text
QUARANTINE
```

ou Control Plane marcar Agent.

Nesse estado:

permitido:

```text
heartbeat
certificate renewal if authorized
upgrade
diagnostics
```

bloqueado:

```text
new device jobs
credentials
interactive access
```

---

# 213. Drain versus Quarantine

```text
DRAIN
= operational maintenance

QUARANTINE
= security restriction
```

São conceitos diferentes.

---

# 214. Audit Events

Master deverá produzir audit events para:

```text
Agent enrollment
Agent revocation
Agent connected
Agent quarantined
Credential acquired
Write Job dispatched
Write Job accepted
Write Job completed
Interactive session opened
```

Heartbeat normal não precisa entrar no audit trail.

---

# 215. Master ↔ Control Plane Integration

Control Plane não chamará Agent.

Fluxo obrigatório:

```text
Laravel
 ↓
Job DB
 ↓
Transactional Outbox
 ↓
NATS
 ↓
Master
 ↓
Agent
```

Resultado:

```text
Agent
 ↓
Master
 ↓
NATS
 ↓
Control Plane consumer
 ↓
PostgreSQL / realtime UI
```

---

# 216. Não Criar Dependência Web ↔ Agent

Proibido arquiteturalmente:

```text
Laravel HTTP Request
   waits
      ↓
Master
      ↓
Agent
      ↓
Router
```

Operações serão assíncronas.

API responde:

```http
202 Accepted
```

com:

```json
{
  "job_id": "...",
  "status": "queued"
}
```

---

# 217. Exceção: Interactive Terminal

Terminal é naturalmente realtime.

Ainda assim:

```text
WebSocket Browser ↔ Web/Master Gateway
```

é separado do request/response tradicional.

---

# 218. Protocol Repository

Sugestão:

```text
proto/
├── buf.yaml
├── buf.gen.yaml
├── tarantula/
│   └── protocol/
│       └── v1/
│           ├── common.proto
│           ├── jobs.proto
│           ├── agent_control.proto
│           ├── artifact.proto
│           ├── enrollment.proto
│           ├── identity.proto
│           ├── credentials.proto
│           └── interactive.proto
└── tests/
```

---

# 219. Generated Code

O crate:

```text
tarantula-protocol
```

será responsável pelos bindings.

Nenhum crate deverá copiar manualmente structs equivalentes às mensagens wire sem motivo.

---

# 220. Cargo Workspace

```text
tarantula/
├── Cargo.toml
├── crates/
│   ├── tarantula-protocol/
│   ├── tarantula-master/
│   ├── tarantula-agent/
│   ├── tarantula-driver/
│   ├── tarantula-transport/
│   ├── tarantula-execution/
│   ├── tarantula-artifact/
│   ├── tarantula-secrets/
│   ├── tarantula-telemetry/
│   └── tarantula-common/
└── proto/
```

---

# 221. Dependências Rust Iniciais

Candidatas:

```toml
tokio
tonic
prost
prost-types

rustls

async-nats

serde
serde_json
serde_yaml

sqlx

uuid

tracing

secrecy
zeroize

thiserror
anyhow

bytes
futures
tokio-stream

russh

zstd
sha2
```

Fixar versões somente no momento da criação do workspace e através de processo controlado de atualização.

---

# 222. Erros de Domínio

Evitar:

```rust
anyhow::Error
```

atravessando APIs públicas internas importantes.

Usar:

```rust
enum JobError
enum TransportError
enum ProtocolError
enum CredentialError
```

`anyhow` é adequado principalmente nas boundaries de application/bootstrap.

---

# 223. Master Error Example

```rust
#[derive(Debug, thiserror::Error)]
pub enum DispatchError {
    #[error("agent is not connected")]
    AgentUnavailable,

    #[error("agent has no capacity")]
    AgentAtCapacity,

    #[error("lease conflict")]
    LeaseConflict,

    #[error("protocol version is incompatible")]
    IncompatibleProtocol,
}
```

---

# 224. Agent Transport Error

```rust
pub enum TransportError {
    Dns,
    ConnectTimeout,
    ConnectionRefused,

    HostKeyMismatch,

    AuthenticationFailed,

    CommandTimeout,

    ConnectionLost {
        execution_certainty: ExecutionCertainty,
    },
}
```

---

# 225. Security Rule para Debug

Nunca implementar:

```rust
Debug
```

em structs contendo segredos sem redaction explícito.

---

# 226. Master Configuration Example

```yaml
master:
  id: auto

grpc:
  listen: "0.0.0.0:443"

  tls:
    certificate: /etc/tarantula/master.crt
    private_key: /etc/tarantula/master.key
    client_ca: /etc/tarantula/agent-ca.crt

sessions:
  heartbeat_interval: 15s
  heartbeat_timeout: 45s

dispatch:
  max_pending_per_agent: 256

artifacts:
  chunk_size: 262144
  max_size: 100MB

nats:
  servers:
    - nats://nats-1:4222
    - nats://nats-2:4222
    - nats://nats-3:4222

database:
  url_env: TARANTULA_DATABASE_URL
```

---

# 227. Agent Configuration Example

```yaml
agent:
  id: "019..."
  name: recife-agent-01

masters:
  - https://master.example.com:443

tls:
  certificate: /var/lib/tarantula/agent.crt
  private_key: /var/lib/tarantula/agent.key
  ca: /var/lib/tarantula/ca.crt

execution:
  concurrent_jobs: 20

connections:
  ssh: 20
  netconf: 10
  https: 50

spool:
  path: /var/lib/tarantula/spool
  max_bytes: 5368709120

models:
  path: /var/lib/tarantula/models
```

---

# 228. Bootstrap Command

Experiência desejada:

```bash
curl -fsSL https://tarantula.example.com/install-agent.sh | \
  sudo bash -s -- \
    --token "TARENR_xxxxx"
```

Entretanto, para ambientes de segurança elevada também fornecer instalação verificável sem `curl | bash`.

Exemplo:

```bash
tarantula-agent enroll \
  --endpoint https://enroll.example.com \
  --token-file /run/secrets/enrollment-token
```

---

# 229. Agent Diagnostics

CLI:

```bash
tarantula-agent status
```

Exemplo:

```text
Agent ID:          019...
Status:            READY
Master:            master-02
Protocol:          1.4
Session Epoch:     884
Connected Since:   3h 18m

Jobs Running:      3 / 20
Device Sessions:   3
Spool:             128 MB / 5 GB

Certificate:       valid
Expires:           4d 12h

Models:            48
Last Heartbeat:    4s
```

---

# 230. Doctor

```bash
tarantula-agent doctor
```

Testes:

```text
Filesystem
DNS
Master reachability
TLS
Certificate
Clock
Spool
Model signatures
Local Vault
```

Não testar credenciais de dispositivo sem solicitação explícita.

---

# 231. Master Diagnostics

```bash
tarantula-master status
```

Exemplo:

```text
Master:             master-02
State:              SERVING

Agents:             4,382
Jobs Dispatching:   118

NATS:               healthy
PostgreSQL:         healthy
Object Storage:     healthy

Protocol:
1.x
```

---

# 232. SLO Interno — Connection

Metas iniciais:

```text
Agent authentication:
p95 < 500ms
```

na mesma região/rede razoável.

---

# 233. SLO Interno — Dispatch

Job já elegível e Agent idle:

```text
job ready
→
Agent receives

p95 < 1 second
```

sob carga nominal.

---

# 234. SLO Interno — Presence

Após perda inesperada:

```text
Agent marked disconnected
< 60 seconds
```

com heartbeat default.

---

# 235. Security Acceptance Criteria

Antes de considerar Master/Agent production-ready:

```text
✓ strict mTLS
✓ Agent identity in certificate
✓ CA private key outside Master
✓ enrollment token one-time
✓ certificate rotation
✓ revocation
✓ no secrets in JobAssignment
✓ host-key verification
✓ secret redaction
✓ signed model packs
✓ signed Agent updates
✓ bounded queues
✓ write-job fencing
✓ write-job ambiguity detection
```

---

# 236. Reliability Acceptance Criteria

```text
✓ Agent restart does not lose accepted Job

✓ Master restart does not lose queued Job

✓ duplicate Job delivery does not duplicate execution

✓ duplicate Agent session creates fencing

✓ read-only Job can safely retry

✓ ambiguous write Job cannot auto-retry

✓ artifact verifies checksum

✓ result survives network outage

✓ spool replays after reconnect
```

---

# 237. HA Acceptance Criteria

```text
✓ Master can be killed without administrative recovery

✓ Agent reconnects automatically

✓ reconnect uses jitter

✓ no Job runs twice due to failover

✓ session epoch invalidates stale session

✓ NATS redelivery is idempotent

✓ presence migrates to new Master
```

---

# 238. Performance Acceptance Criteria

Primeiro benchmark:

```text
10,000 simulated Agents
```

medindo:

```text
connection establishment
idle memory
heartbeat throughput
reconnect storm
job dispatch
artifact throughput
Master CPU
Master memory
```

---

# 239. Security Test — Stolen Agent Certificate

Simular:

```text
real Agent online
+
attacker using copied certificate
```

Esperado:

```text
duplicate identity event

old/new session fencing

operator notification

quarantine option
```

---

# 240. Security Test — Malicious Agent

Enviar:

```text
oversized messages
invalid protobuf values
fake organization IDs
fake Job IDs
old session epoch
invalid artifact hash
event replay
```

Master não deve:

```text
panic
OOM
cross tenant boundary
```

---

# 241. Security Test — Compromised Master

Agent deve ainda impedir, quando policy configurada:

```text
unauthorized write
invalid execution authorization
invalid model signature
invalid upgrade signature
expired Job
invalid fencing token
```

Isso é importante para defesa em profundidade.

---

# 242. Security Test — Malicious Device

Equipamento poderá enviar:

```text
huge banner
malformed terminal output
escape sequences
infinite output
weird prompt
```

Driver/Transport deverão aplicar:

```text
size limits
timeouts
parser limits
```

---

# 243. Proibição de Unlimited Read

Nunca:

```rust
read_to_end()
```

sem limite em dados provenientes do dispositivo.

Um equipamento comprometido não pode causar OOM no Agent.

---

# 244. Output Limits

Driver definirá:

```yaml
limits:
  command_output: 20MB
  configuration: 100MB
  line_length: 1MB
```

Valores globais também existirão.

---

# 245. Job Risk Class

Adicionar classificação:

```protobuf
enum JobRisk {
  JOB_RISK_UNSPECIFIED = 0;

  READ_ONLY = 1;
  LOW_WRITE = 2;
  HIGH_WRITE = 3;
  DESTRUCTIVE = 4;
}
```

Agent poderá possuir policy:

```text
allow READ_ONLY
allow LOW_WRITE
require signed authorization HIGH_WRITE
deny DESTRUCTIVE
```

---

# 246. Execução Segura como Princípio

O Master não envia simplesmente:

```text
"rode estes comandos"
```

Ele envia:

```text
who
what
where
why
under which approval
within which window
with which lease
with which fencing token
using which model version
```

Essa informação torna a execução auditável.

---

# 247. Evolução para Zero-Trust Execution Authorization

Estado futuro desejado:

```text
Control Plane
   │
   │ signs intent
   ▼
Master
   │
   │ routes intent
   ▼
Agent
   │
   │ validates intent independently
   ▼
Device
```

Nesse modelo o Master atua principalmente como roteador/coordenador e não consegue fabricar livremente uma operação administrativa privilegiada.

---

# 248. Resumo do Protocolo

```text
BOOTSTRAP
Agent
  └── EnrollmentService.Enroll()

IDENTITY
Agent
  └── AgentIdentityService.RenewCertificate()

CONTROL
Agent
  └── AgentControlService.Connect()
        bidi streaming

ARTIFACTS
Agent
  ├── ArtifactService.Upload()
  └── ArtifactService.Download()

CREDENTIALS
Agent
  ├── CredentialService.Acquire()
  └── CredentialService.Release()

INTERACTIVE
Agent
  └── InteractiveTunnelService.Tunnel()
        bidi streaming
```

Todas as conexões pós-enrollment:

```text
mTLS
```

---

# 249. Arquitetura Final de Comunicação

```text
                          TARANTULA CONTROL PLANE
                                     │
                          Transactional Outbox
                                     │
                                     ▼
                              NATS JetStream
                                     │
                 ┌───────────────────┼───────────────────┐
                 │                   │                   │
                 ▼                   ▼                   ▼
             Master A           Master B           Master C
                 ▲                   ▲                   ▲
                 │                   │                   │
            gRPC/mTLS           gRPC/mTLS           gRPC/mTLS
                 │                   │                   │
            outbound            outbound            outbound
                 │                   │                   │
          ┌──────┴──────┐     ┌──────┴──────┐     ┌──────┴──────┐
          │   Agents    │     │   Agents    │     │   Agents    │
          └──────┬──────┘     └──────┬──────┘     └──────┬──────┘
                 │                   │                   │
       ──────────┴───────────────────┴───────────────────┴──────────
                                NETWORK ASSETS
```

---

# 250. Arquitetura Final de um Job

```text
User
 │
 ▼
Laravel
 │
 │ create transaction
 ▼
Job + Outbox
 │
 ▼
NATS
 │
 ▼
Dispatcher
 │
 ▼
Placement Engine
 │
 ▼
Master owning Agent session
 │
 │ JobAssignment
 ▼
Agent
 │
 ├─ persist
 │
 ├─ JobAccepted
 │
 ├─ resolve credential
 │
 ├─ load exact model
 │
 ├─ connect device
 │
 ├─ execute
 │
 ├─ build artifact
 │
 ├─ upload artifact
 │
 └─ JobCompleted
 │
 ▼
Master
 │
 ▼
NATS
 │
 ▼
Control Plane
 │
 ▼
Realtime UI
```

---

# 251. Arquitetura Final de Failover

```text
                Master A
                   │
Agent ─────────────┘
 │
 │ Master A fails
 X
 │
 │ reconnect + jitter
 ▼
Master B
 │
 │ session epoch + 1
 ▼
Session established
 │
 ▼
Agent replay durable outbox
 │
 ▼
Job reconciliation
```

---

# 252. Arquitetura Final de Segurança

```text
Enrollment Token
       │
       ▼
Local Key Generation
       │
       ▼
CSR
       │
       ▼
CA Provider
       │
       ▼
Short-lived Agent Certificate
       │
       ▼
Strict mTLS
       │
       ▼
Agent Identity Validation
       │
       ▼
Protocol Negotiation
       │
       ▼
Session Epoch
       │
       ▼
Job Lease
       │
       ▼
Fencing Token
       │
       ▼
Local Agent Policy
       │
       ▼
Device Execution
```

---

# 253. Decisões que Considero Fechadas

Para o restante do design do Tarantula, recomendo considerar como baseline:

```text
Master/Agent:
Rust

Async:
Tokio

gRPC:
Tonic

Serialization:
Protobuf / Prost

TLS:
rustls

Message backbone:
NATS JetStream

Master-Agent:
persistent bidirectional stream

Connection direction:
Agent → Master

Authentication:
mTLS

PKI:
short-lived certificates

CA key:
outside Master

Job delivery:
at-least-once

Duplicate protection:
idempotency

Distributed execution:
leases + fencing

Agent persistence:
SQLite

Artifacts:
dedicated gRPC streaming / optional direct S3

Credentials:
references + short-lived resolution

SSH:
transport abstraction, russh candidate

Control:
bounded queues

Write ambiguity:
RECONCILIATION_REQUIRED

Protocol evolution:
major/minor + capabilities

HA:
multi-Master active/active
```

---

# 254. Decisões Deliberadamente Adiadas

Estas não bloqueiam a implementação inicial:

```text
final PKI provider
FIPS profile implementation
direct-to-S3 default/optional
offline edge scheduling
WASM plugins
signed execution authorization
Secure Edge full mode
interactive terminal recording
Agent TPM mandatory support
```

A arquitetura já deixa espaço explícito para todas.

---

# 255. Ordem Recomendada de Implementação

### Milestone MA-01 — Protocol Foundation

```text
tarantula-protocol
protobuf
Buf
code generation
version negotiation
```

### MA-02 — Secure Session

```text
Tonic server
Tonic Agent client
mTLS
AgentHello
MasterHello
heartbeat
reconnect
```

### MA-03 — Agent Persistence

```text
SQLite
Jobs
Outbox
Replay
```

### MA-04 — Job Dispatch

```text
NATS
JobAssignment
JobAccepted
JobStarted
JobCompleted
leases
fencing
```

### MA-05 — Device Runtime

```text
Transport trait
SSH
Credentials
Driver engine
```

### MA-06 — Artifacts

```text
streaming upload
SHA-256
zstd
Object Storage
```

### MA-07 — HA

```text
multiple Masters
presence
Agent failover
session epoch
```

### MA-08 — Security Hardening

```text
enrollment
certificate rotation
revocation
signed models
rate limits
quarantine
```

### MA-09 — Advanced Execution

```text
write Jobs
reconciliation
Command Guard
interactive tunnel
```

---

# 256. Resultado Arquitetural

O Execution Plane do Tarantula não deve ser concebido simplesmente como:

```text
server sends SSH command to proxy
```

Ele deverá funcionar como um sistema distribuído de execução confiável:

```text
Intent
  ↓
Durable Job
  ↓
Placement
  ↓
Lease
  ↓
Fencing
  ↓
Authenticated Agent Session
  ↓
Local Persistence
  ↓
Credential Resolution
  ↓
Versioned Driver
  ↓
Controlled Device Execution
  ↓
Verifiable Artifact
  ↓
Durable Result
  ↓
Audit
```

Essa arquitetura permite que Tarantula evolua desde uma instalação pequena com um único Agent até ambientes com milhares de sites e dezenas de milhares de equipamentos sem alterar seus princípios fundamentais.

O ponto mais importante é que **Agent não é um simples coletor**.

Ele constitui uma fronteira segura de execução na rede do cliente.

E o **Master não é um simples proxy**.

Ele constitui o coordenador distribuído responsável por sessões, capacidade, roteamento, leases, fencing e consistência operacional.

Juntos, Master e Agent formam o **Tarantula Execution Fabric**.