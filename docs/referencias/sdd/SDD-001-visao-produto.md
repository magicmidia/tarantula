# Tarantula
## Network Asset Configuration, Change & Security Management Platform
### System Design Document — v0.1

**Status:** Draft arquitetural inicial  
**Classificação:** Arquitetura de Produto  
**Arquitetura alvo:** Open-Core / Enterprise / Self-Hosted / Cloud-ready  
**Stack principal:** Laravel 13 + Inertia 3 + Vue 3 + TypeScript + FlyonUI / Rust  
**Domínio:** Network Configuration Management, Network Security Posture Management, Change Management e Network Automation

---

# 1. Visão do Produto

Tarantula é uma plataforma para **inventariar, acessar, proteger, versionar, comparar, auditar e analisar configurações e estados de ativos de infraestrutura de rede**.

A plataforma deverá suportar inicialmente:

- Routers.
- Switches.
- Wireless Access Points.
- Wireless Controllers.
- Firewalls.
- Load Balancers.
- SD-WAN appliances.
- VPN concentrators.
- OLTs.
- Gateways.
- Network appliances.
- Outros equipamentos acessíveis por SSH, Telnet, HTTPS/API, NETCONF, RESTCONF, gNMI, SCP, SFTP ou protocolos específicos.

O objetivo não é criar apenas um sistema de backup de configuração.

O Tarantula deverá ser uma plataforma de:

**Network Configuration Management + Change Intelligence + Security Compliance + Cyber Resilience + Network Automation.**

A combinação desses domínios será um dos principais diferenciais do produto.

Oxidized permanece uma excelente referência para arquitetura extensível de drivers, coleta e versionamento, inclusive com suporte atual a centenas de tipos de equipamentos e arquivos YAML para simulação de dispositivos.

Concorrentes comerciais modernos já adicionaram compliance, restore, AAA, gerenciamento de mudanças, automação, CVEs e análise de risco. Portanto, simplesmente reproduzir backup/diff não seria suficiente para diferenciar Tarantula.

---

# 2. Objetivos Estratégicos

Tarantula deverá oferecer:

1. **Fonte confiável da configuração histórica da rede.**
2. **Detecção imediata de alterações.**
3. **Identificação de quem, quando, onde e potencialmente por que uma alteração ocorreu.**
4. **Avaliação contínua de segurança e boas práticas.**
5. **Auditoria e compliance baseada em Policy-as-Code.**
6. **Recuperação rápida após erro, incidente ou substituição de equipamento.**
7. **Execução distribuída em redes segmentadas ou remotas.**
8. **AAA empresarial completo.**
9. **Automação controlada e auditável.**
10. **API-first integration.**
11. **Observabilidade integral da própria plataforma.**
12. **Experiência de usuário moderna para ambientes que podem conter dezenas de milhares de dispositivos.**
13. **Modelo open-core que incentive comunidade sem inviabilizar monetização Enterprise.**

---

# 3. Princípios Arquiteturais

## 3.1 Segurança por padrão

Nenhuma comunicação entre componentes será considerada confiável apenas pela localização na rede.

Princípios:

- Zero Trust entre Web, Master e Agents.
- mTLS entre componentes.
- Least Privilege.
- Credenciais nunca incluídas diretamente em jobs.
- Encryption at rest.
- Encryption in transit.
- Credential isolation.
- Audit trail imutável.
- Secrets redaction.
- Strong MFA.
- RBAC e posteriormente ABAC.
- Aprovação explícita para operações destrutivas.

---

## 3.2 Modular Monolith antes de Microservices

O Web Server Laravel será inicialmente um **Modular Monolith**.

Isso reduz:

- complexidade operacional;
- distributed transactions;
- debugging;
- custos de infraestrutura;
- overhead cognitivo do time.

Os boundaries internos deverão, entretanto, ser rigorosos.

Exemplo:

```text
Identity
Organizations
Assets
Configurations
Changes
Compliance
Security
Automation
Reports
Notifications
Integrations
Agents
Audit
Licensing
```

Cada módulo deverá possuir seus próprios:

- Models;
- Services;
- Actions;
- Policies;
- Events;
- Jobs;
- DTOs;
- API Resources;
- Tests.

Caso determinado domínio posteriormente necessite tornar-se serviço independente, o boundary já estará estabelecido.

---

# 4. Arquitetura Geral

```text
                          ┌──────────────────────────────┐
                          │          USERS               │
                          │ Browser / API / CLI / SSO    │
                          └──────────────┬───────────────┘
                                         │ HTTPS
                                         ▼
┌────────────────────────────────────────────────────────────────┐
│                       TARANTULA WEB                             │
│                                                                │
│ Laravel 13 + Inertia 3 + Vue 3 + TypeScript + FlyonUI         │
│                                                                │
│ Identity / AAA                                                 │
│ Asset Management                                               │
│ Configurations                                                 │
│ Change Management                                              │
│ Compliance                                                     │
│ Security                                                       │
│ Automation                                                     │
│ Reports                                                        │
│ Integrations                                                   │
│ Audit                                                          │
│ Licensing                                                      │
└──────────────┬──────────────────────┬──────────────────────────┘
               │                      │
               │                      │
        PostgreSQL                 Object Storage
               │                  S3 / MinIO
               │                      │
               └──────────┬───────────┘
                          │
                    NATS JetStream
                          │
                   ┌──────┴──────┐
                   │             │
                   ▼             ▼
          ┌────────────────┐ ┌────────────────┐
          │ MASTER NODE A  │ │ MASTER NODE B  │
          │ Rust           │ │ Rust           │
          └───────┬────────┘ └───────┬────────┘
                  │                  │
                  └────────┬─────────┘
                           │
                  outbound mTLS/gRPC
                           │
             ┌─────────────┼──────────────┐
             ▼             ▼              ▼
       ┌──────────┐   ┌──────────┐   ┌──────────┐
       │ Agent A  │   │ Agent B  │   │ Agent C  │
       │ Site SP  │   │ Site RJ  │   │ AWS      │
       └────┬─────┘   └────┬─────┘   └────┬─────┘
            │              │              │
       ─────┴──── Network Devices ────────┴────
```

---

# 5. Responsabilidade dos Componentes

## 5.1 Web Server — Control Plane

Tecnologias:

- Laravel 13.
- PHP 8.4/8.5.
- Vue 3.
- Composition API.
- TypeScript.
- Inertia 3.
- Tailwind CSS 4.
- FlyonUI.
- Vite.

Laravel 13 atualmente oferece starter kit oficial utilizando Vue 3, TypeScript e Inertia 3, tornando essa combinação tecnicamente coerente para o projeto.

Responsabilidades:

- autenticação;
- autorização;
- gestão de usuários;
- organizações;
- tenants;
- assets;
- sites;
- credenciais/referências;
- políticas;
- workflows;
- dashboards;
- relatórios;
- APIs públicas;
- auditoria;
- gerenciamento de jobs;
- configuração dos Masters;
- configuração dos Agents;
- integrações;
- gerenciamento de licenciamento;
- gerenciamento das bibliotecas de modelos.

O Web Server **não deverá realizar SSH diretamente em equipamentos**.

Isso é responsabilidade exclusiva do Execution Plane.

---

# 6. Master Server — Execution Coordinator

Implementado em Rust.

O Master é o coordenador operacional entre Control Plane e Agents.

Responsabilidades:

- registro de Agents;
- autenticação dos Agents;
- heartbeat;
- capability discovery;
- distribuição de jobs;
- scheduling;
- rate limiting;
- retries;
- job leases;
- deduplicação;
- distribuição de Model Packs;
- agregação de resultados;
- ingestão de configurações;
- dispatch para análise;
- streaming de estados;
- gerenciamento de conexões persistentes;
- controle de concorrência global;
- circuit breaker.

Um Master não deve possuir estado crítico exclusivamente local.

Estado persistente deverá residir em:

- PostgreSQL;
- NATS JetStream;
- S3/MinIO.

Isso possibilita clustering.

---

# 7. Tarantula Agent

O Agent será escrito em Rust e deverá consumir poucos recursos.

Deverá funcionar em:

- Linux amd64.
- Linux arm64.
- Container.
- Kubernetes.
- Appliance virtual.
- Futuramente Windows quando necessário.

O Agent deverá possuir:

```text
Agent Core
├── Connection Manager
├── Job Executor
├── Driver Engine
├── Credential Resolver
├── Local Scheduler
├── Config Collector
├── Runtime State Collector
├── Compliance Executor
├── Secure Spool
├── Rate Limiter
├── Telemetry
└── Auto Update Manager
```

O Agent **sempre inicia a conexão com o Master**.

Nenhuma porta inbound precisará ser exposta nos sites remotos.

Fluxo:

```text
Agent ───── outbound TLS:443 ─────► Master
```

Isso simplifica:

- NAT.
- firewalls.
- DMZs.
- filiais.
- redes privadas.
- sites industriais.
- Zero Trust Network Access.

---

# 8. Comunicação Master ↔ Agent

Recomendação:

**gRPC bidirectional streaming sobre HTTP/2 + mTLS.**

Exemplo lógico:

```text
Agent.Connect()

Agent → Master
    Hello
    Capabilities
    Heartbeat
    JobProgress
    JobResult
    Telemetry

Master → Agent
    ExecuteJob
    CancelJob
    RefreshModels
    RotateCertificate
    UpdateAgent
```

Cada Agent possuirá identidade criptográfica única.

Certificados deverão ser:

- emitidos pelo Tarantula CA;
- rotacionáveis;
- revogáveis;
- de curta duração quando possível.

---

# 9. Event Backbone

Recomendação:

**NATS + JetStream.**

Motivos:

- operação relativamente simples;
- excelente integração com workloads distribuídos;
- persistência;
- pub/sub;
- request/reply;
- durable consumers;
- baixa latência;
- suporte Rust através de `async-nats`.

O cliente Rust assíncrono oficial suporta JetStream e recursos de persistência adequados para esse tipo de arquitetura.

Subjects possíveis:

```text
tarantula.jobs.backup
tarantula.jobs.compliance
tarantula.jobs.inventory
tarantula.jobs.command
tarantula.jobs.restore

tarantula.events.config.changed
tarantula.events.asset.online
tarantula.events.asset.offline
tarantula.events.compliance.failed
tarantula.events.agent.disconnected
tarantula.events.security.critical
```

Todo consumidor deve ser idempotente.

---

# 10. Device Driver Framework

Esta é uma das partes mais importantes do produto.

A lógica específica de fabricantes não deverá ser compilada diretamente no Agent sempre que possível.

Criar um formato declarativo chamado provisoriamente:

**Tarantula Device Model — TDM**

Estrutura:

```text
models/
  cisco/
    ios/
      model.yaml
      commands.yaml
      parsers.yaml
      secrets.yaml
      tests/
  juniper/
    junos/
  fortinet/
    fortios/
  aruba/
  mikrotik/
```

Um modelo especificará:

- fabricante;
- plataforma;
- identificação;
- protocols;
- prompts;
- login flow;
- privilege escalation;
- paging;
- timeout;
- comandos;
- backup workflow;
- state collection;
- normalization;
- secret masking;
- fact extraction;
- capabilities.

Exemplo:

```yaml
schema: tarantula.device/v1

metadata:
  vendor: cisco
  platform: ios
  name: Cisco IOS
  version: 1.2.0

transport:
  preferred:
    - ssh
  fallback:
    - telnet

session:
  prompt: '(?m)^[A-Za-z0-9._-]+[>#]\s?$'
  timeout: 20s

prepare:
  - command: terminal length 0
  - command: terminal width 511

backup:
  configuration:
    command: show running-config

inventory:
  - id: version
    command: show version

  - id: inventory
    command: show inventory

normalization:
  remove:
    - '^Building configuration'
    - '^Current configuration'

secrets:
  redact:
    - regex: 'snmp-server community\s+(\S+)'
      replacement: 'snmp-server community <REDACTED>'

capabilities:
  config_backup: true
  command_execution: true
  config_push: true
```

---

# 11. Extensibilidade Segura

Modelos declarativos deverão resolver aproximadamente 90% dos equipamentos.

Casos mais complexos poderão utilizar plugins.

Entretanto, **não devemos permitir scripts arbitrários Python/Ruby diretamente dentro de YAML**.

Isso criaria um problema sério de supply-chain.

Recomendação:

```text
Declarative YAML
       │
       ├── Regex
       ├── Parsers
       ├── Transformers
       │
       └── WASM extension
```

Plugins avançados deverão ser executados dentro de sandbox WASM com permissões explícitas.

Isso possibilita extensibilidade sem entregar execução irrestrita ao model pack.

---

# 12. Model Registry

O produto deverá possuir um registry de Device Models.

Cada Model Pack terá:

```text
ID
Version
Vendor
Platform
Supported Firmware
Capabilities
SHA-256
Publisher
Signature
Release Channel
Compatibility
```

Canais:

- stable;
- beta;
- community;
- custom.

Todos os pacotes oficiais serão assinados.

---

# 13. Model Studio

Um grande diferencial será disponibilizar um **Model Studio** pela interface Web.

O administrador poderá:

- criar modelo;
- testar regex;
- enviar comandos;
- visualizar outputs;
- configurar secrets;
- configurar parsing;
- validar prompts;
- executar simulação;
- criar testes;
- exportar YAML.

O conceito pode aproveitar a excelente ideia de simulação do Oxidized, que utiliza fixtures YAML para testar drivers sem acesso permanente ao equipamento físico.

No Tarantula, isso deverá ser expandido para um laboratório visual.

---

# 14. Pipeline de Backup

Fluxo principal:

```text
Scheduler
   ↓
Create Backup Job
   ↓
NATS
   ↓
Master
   ↓
Agent
   ↓
Credential Resolution
   ↓
Connect Device
   ↓
Detect Platform
   ↓
Run Driver
   ↓
Collect Configuration
   ↓
Normalize
   ↓
Secret Classification
   ↓
Hash
   ↓
Upload
   ↓
Compare Previous Version
   ↓
Change Classification
   ↓
Compliance Engine
   ↓
Security Engine
   ↓
Generate Events
   ↓
Notifications / Dashboard
```

---

# 15. Armazenamento das Configurações

Não recomendo utilizar Git como storage primário.

Git poderá ser uma **integration/export**, mas não o persistence engine principal.

Tarantula deverá utilizar:

### PostgreSQL

Metadados.

### Object Storage

Conteúdo das configurações:

- Amazon S3.
- MinIO.
- Ceph.
- outros S3-compatible.

Arquivos:

```text
tenant/
 asset/
   config/
      sha256.blob
```

Formato:

```text
zstd(
    encrypted(
        configuration
    )
)
```

Cada versão deverá possuir:

```text
config_version
├── id
├── asset_id
├── collected_at
├── content_hash
├── previous_hash
├── size
├── model_version
├── agent_id
├── raw_object_key
├── sanitized_object_key
├── changed
├── significant_change
└── signature
```

---

# 16. Content Addressable Storage

Se duas configurações forem idênticas, não será necessário salvar novamente o payload.

Exemplo:

```text
SHA256(config) = 45dd...

Version 101 ──────┐
Version 102 ──────┼──► objects/45/dd/45dd....zst
Version 103 ──────┘
```

Isso reduz armazenamento significativamente.

---

# 17. Backup Integrity Ledger

Funcionalidade diferencial.

Cada versão fará referência ao hash anterior:

```text
Version 1
HASH A

Version 2
HASH B = HASH(config2 + HASH A)

Version 3
HASH C = HASH(config3 + HASH B)
```

Isso cria uma cadeia verificável.

Tarantula poderá detectar:

- exclusão;
- alteração;
- substituição;
- manipulação do histórico.

Nome sugerido:

**Tarantula Config Ledger.**

Na versão Enterprise, checkpoints poderão ser assinados por KMS/HSM.

---

# 18. Configuration Diff Engine

Devemos disponibilizar diferentes formas de comparação.

### Raw Diff

Linha a linha.

### Normalized Diff

Ignora:

- timestamps;
- counters;
- session identifiers;
- uptime;
- comentários dinâmicos.

### Semantic Diff

Reconhece estruturas da configuração.

Exemplo:

```text
interface GigabitEthernet0/1

- switchport access vlan 10
+ switchport access vlan 200
```

O sistema deverá classificar:

```text
Category: VLAN
Severity: HIGH
Object: GigabitEthernet0/1
Old Value: VLAN 10
New Value: VLAN 200
```

Esse nível transforma diff textual em **Change Intelligence**.

---

# 19. Significant Change Detection

Nem toda mudança deve produzir nova revisão importante.

Exemplos de ruído:

- uptime;
- certificados temporários;
- counters;
- generated timestamps;
- ephemeral IDs.

Cada Device Model poderá definir:

```yaml
change_detection:
  ignore:
    - '^! Last configuration change'
    - '^ntp clock-period'
```

Oxidized também implementa armazenamento baseado em mudanças significativas, validando a importância desse problema em ambientes reais.

---

# 20. Change Intelligence

Uma alteração deverá gerar uma entidade própria:

```text
Change
├── asset
├── detected_at
├── previous_version
├── current_version
├── changed_sections
├── severity
├── risk_score
├── probable_actor
├── probable_source
├── ticket
├── authorized
└── related_events
```

A plataforma deverá tentar responder:

> O que mudou?

> Quem realizou?

> Quando?

> Foi autorizado?

> Qual o impacto?

> A mudança tornou o equipamento menos seguro?

---

# 21. Correlation Engine

Tarantula deverá correlacionar mudanças com:

- TACACS+ Accounting.
- RADIUS Accounting.
- Syslog.
- SNMP Trap.
- Webhooks.
- ServiceNow.
- Jira.
- Git.
- pipeline CI/CD.
- Ansible.
- Terraform.
- usuário do próprio Tarantula.

Exemplo:

```text
14:30:02 TACACS: user=jose login router01
14:32:10 SYSLOG: configuration changed
14:32:12 Tarantula backup triggered
14:32:14 diff detected
14:32:15 Jira CHG-882 active

Conclusion:
Change probably made by jose
Associated with CHG-882
Authorized = Yes
```

---

# 22. Event-Driven Backup

Além do scheduler tradicional:

```text
Syslog:
%SYS-5-CONFIG_I: Configured from console by admin
```

poderá provocar:

```text
Event
 ↓
Asset Identification
 ↓
Backup immediately
 ↓
Diff
 ↓
Compliance
 ↓
Alert
```

Assim o Tarantula poderá identificar mudanças em segundos em vez de esperar o próximo ciclo.

---

# 23. Compliance Engine

Security/compliance será declarativa em YAML.

Formato:

**Tarantula Security Policy — TSP**

Exemplo:

```yaml
schema: tarantula.policy/v1

metadata:
  id: CIS-CISCO-IOS-SSH-001
  title: SSH version 2 must be enabled
  severity: high

targets:
  vendor: cisco
  platform: ios

check:
  config:
    require:
      - regex: '^ip ssh version 2$'

remediation:
  commands:
    - ip ssh version 2

references:
  - CIS
  - INTERNAL-SECURITY-001
```

Outro exemplo:

```yaml
metadata:
  id: NO-TELNET
  title: Telnet must not be enabled
  severity: critical

check:
  config:
    forbid:
      - regex: 'transport input .*telnet'
```

---

# 24. Política como Código

Policies poderão ser:

- versionadas;
- assinadas;
- armazenadas no Tarantula;
- sincronizadas com Git;
- submetidas a pull request;
- testadas;
- publicadas.

Fluxo:

```text
Git repository
      ↓
Pull Request
      ↓
Review
      ↓
Merge
      ↓
Tarantula Policy Sync
      ↓
Policy Version 14
      ↓
Fleet Evaluation
```

Isso transforma compliance em **Policy-as-Code**.

---

# 25. Policy Packs

Pacotes oficiais poderão incluir:

```text
Tarantula Baseline
CIS-inspired
NIST-inspired
PCI DSS
ISO 27001 controls
NIS2
DORA
Vendor Best Practices
Customer Policies
```

A comercialização de Policy Packs avançados pode fazer parte do produto Premium.

---

# 26. Security Findings

Cada violação produzirá:

```text
Finding
├── rule
├── asset
├── configuration_version
├── first_seen
├── last_seen
├── severity
├── evidence
├── remediation
├── status
├── exception
└── risk_score
```

Estados:

```text
OPEN
ACKNOWLEDGED
ACCEPTED_RISK
REMEDIATED
FALSE_POSITIVE
SUPPRESSED
```

---

# 27. Security Score

Cada ativo terá:

```text
Security Score
Compliance Score
Backup Health Score
Change Risk Score
Lifecycle Risk Score
```

Composição:

```text
                Security
                   │
       ┌───────────┼─────────────┐
       ▼           ▼             ▼
 Configuration   CVEs         Lifecycle
       │           │             │
       └───────────┴─────────────┘
                   │
              Risk Score
```

Evitar um score arbitrário.

A fórmula deverá ser transparente e configurável.

---

# 28. Vulnerability Intelligence

Fase avançada:

Coletar:

- fabricante;
- modelo;
- hardware revision;
- OS;
- firmware;
- packages;
- features.

Correlacionar com:

- CVE.
- CISA KEV.
- vendor advisories.
- EOL/EOS.
- firmware advisories.

BackBox atualmente já posiciona CVE mapping, risk scoring e lifecycle intelligence como recursos relevantes de cyber resilience; portanto é uma capacidade importante para manter competitividade.

---

# 29. Network Infrastructure SBOM

Funcionalidade diferencial.

Para cada rede, Tarantula poderá gerar algo semelhante a um SBOM:

**Network Infrastructure Bill of Materials — NIBOM**

Exemplo:

```text
Device
Manufacturer
Model
Serial
Hardware Revision
OS
Firmware
Modules
SFPs
Licenses
Features
Cryptographic Capabilities
CVE Exposure
EOL
EOS
```

Isso permitirá responder rapidamente:

> Quantos equipamentos usam uma versão vulnerável?

> Quais sites possuem hardware EOL?

> Onde temos determinado modelo de SFP?

---

# 30. Asset Management

O Asset será entidade de primeira classe.

Campos essenciais:

```text
Asset
├── UUID
├── hostname
├── display_name
├── management_ip
├── vendor
├── platform
├── model
├── serial
├── os_version
├── site
├── rack
├── tenant
├── role
├── environment
├── status
├── criticality
├── tags
├── credential_profile
├── agent
└── custom_fields
```

---

# 31. Asset States

Separar estado administrativo de estado observado.

Administrativo:

```text
PLANNED
ACTIVE
MAINTENANCE
DECOMMISSIONING
DECOMMISSIONED
```

Operacional:

```text
UNKNOWN
REACHABLE
UNREACHABLE
DEGRADED
AUTH_FAILED
COLLECTION_FAILED
```

Isso evita o erro clássico de utilizar um único `status`.

---

# 32. Auto Discovery

Discovery poderá trabalhar por:

- CIDR.
- IP range.
- seed devices.
- LLDP/CDP.
- SNMP.
- API.
- NetBox.
- CSV.
- REST API.

Fluxo:

```text
192.168.0.0/22
      ↓
Agent scanner
      ↓
Port Discovery
      ↓
SSH/SNMP/API fingerprint
      ↓
Vendor Detection
      ↓
Candidate Asset
      ↓
Review / Automatic enrollment
```

Por segurança, discovery ativo será desabilitado por padrão.

---

# 33. Source of Truth Integration

Tarantula não precisa substituir obrigatoriamente NetBox.

Deve integrar-se a ele.

Possíveis modos:

```text
Tarantula master
NetBox master
Bidirectional selected fields
```

NetBox possui um ecossistema extenso de plugins para inventory, config diff, lifecycle, topology, secrets e change management; interoperabilidade será mais estratégica do que tentar substituir todo esse ecossistema.

---

# 34. Runtime State Collection

Tarantula deverá permitir coletar não apenas running config.

Exemplos:

```text
show version
show inventory
show interfaces
show vlan
show ip route
show bgp summary
show spanning-tree
show environment
```

Esses dados terão TTL e não necessariamente serão tratados como configuration version.

Entidade:

```text
StateSnapshot
```

Isso permitirá auditorias como:

> Todos os uplinks estão com MTU correta?

> Existe vizinhança BGP configurada mas inativa?

> Há fontes redundantes ausentes?

---

# 35. Escopo de Monitoring

Tarantula **não deverá tentar virar um Zabbix/LibreNMS/Prometheus no MVP**.

Deverá monitorar apenas o suficiente para contextualizar seu domínio:

- reachability;
- backup success;
- authentication;
- configuration health;
- compliance;
- Agent availability;
- basic device health.

Telemetria pesada deverá ser delegada/integrada com plataformas especializadas.

---

# 36. Safe Device Access

Tarantula poderá oferecer terminal web para acesso aos equipamentos.

Arquitetura:

```text
Browser
  ↓ WebSocket
Web Server
  ↓
Master
  ↓ mTLS
Agent
  ↓ SSH
Device
```

Nunca:

```text
Browser → Device
```

Cada sessão poderá possuir:

- RBAC;
- approval;
- command policy;
- recording;
- timeout;
- session watermark;
- audit.

Enterprise:

**Privileged Network Access Session Recording.**

---

# 37. Command Guard

Antes de executar um comando, uma policy poderá classificá-lo.

Exemplo:

```text
show ip route       SAFE
show running-config SAFE

reload               CRITICAL
write erase          BLOCKED
no router ospf       CRITICAL
```

Políticas:

```text
ALLOW
ALLOW_WITH_AUDIT
REQUIRE_APPROVAL
DENY
```

---

# 38. Automation Engine

Posteriormente o sistema deverá executar:

- commands;
- config snippets;
- workflows;
- restore;
- remediation;
- firmware workflows.

Um workflow:

```text
Pre-check
   ↓
Backup
   ↓
Compliance snapshot
   ↓
Apply change
   ↓
Verification
   ↓
Backup
   ↓
Diff
   ↓
Compliance
   ↓
Success / Rollback
```

---

# 39. Change Requests

Entidade:

```text
ChangeRequest
├── title
├── description
├── requester
├── devices
├── proposed_commands
├── maintenance_window
├── risk
├── approvals
├── prechecks
├── execution
├── postchecks
└── rollback_plan
```

Estados:

```text
DRAFT
PENDING_APPROVAL
APPROVED
SCHEDULED
EXECUTING
VERIFYING
SUCCESS
FAILED
ROLLED_BACK
CANCELLED
```

---

# 40. Blast Radius Analysis

Diferencial relevante.

Antes de uma mudança:

```text
Change Candidate
       ↓
Affected Device
       ↓
Interfaces / Neighbors
       ↓
Sites / Services
       ↓
Dependencies
       ↓
Estimated Blast Radius
```

Exemplo:

```text
Risk: HIGH

Reason:
Core Router
34 downstream devices
2 BGP peers
4 business services mapped
No redundant neighbor detected
```

Esse recurso será progressivamente melhor à medida que Tarantula construir seu Network Graph.

---

# 41. Tarantula Network Graph

Criar representação relacional/grafo de:

```text
Device
Interface
IP
Subnet
Neighbor
Site
Circuit
VLAN
VRF
BGP peer
Service
```

Não é obrigatório utilizar Neo4j inicialmente.

PostgreSQL pode suportar o primeiro estágio.

Caso consultas graph se tornem gargalo, migrar projeções para graph database.

---

# 42. Drift Detection

Tipos:

### Temporal Drift

Equipamento mudou em relação à versão anterior.

### Baseline Drift

Equipamento divergiu da baseline.

### Peer Drift

Equipamentos equivalentes possuem configurações divergentes.

Exemplo:

```text
20 branch routers

19:
ntp server 10.1.1.5

1:
ntp server 8.8.8.8
```

Mesmo sem uma regra explícita, Tarantula poderá detectar o outlier.

Nome sugerido:

**Fleet Drift Intelligence.**

---

# 43. Change Fingerprinting

Outra funcionalidade diferencial.

Transformar cada alteração em fingerprint.

Exemplo:

```text
+ ntp server 10.20.30.40
```

A plataforma poderá detectar:

```text
Same change observed in 347 devices
started 14:22
performed by automation account ansible
```

Também poderá detectar campanhas suspeitas:

```text
New privileged user created on 82 devices in 4 minutes.
```

Esse recurso aproxima Tarantula de detecção de comportamento de segurança.

---

# 44. Secret Exposure Detection

Configurações poderão conter:

- passwords;
- SNMP communities;
- API tokens;
- private keys;
- PSKs.

O sistema deverá possuir classificadores.

Exemplo:

```text
Potential plaintext password detected
Severity: CRITICAL
Device: router-03
Line: 482
```

O valor secreto não deve ser exibido na notificação.

---

# 45. Config Search

Busca global:

```text
"snmp-server community public"
```

Retorno:

```text
134 assets
6 sites
3 vendors
```

Filtros:

- tenant;
- site;
- vendor;
- model;
- tag;
- config version;
- date.

Permissão para busca em configuração será separada de permissão para visualizar assets.

---

# 46. Credenciais

Nunca associar senha diretamente ao Asset.

Utilizar:

```text
CredentialProfile
```

Tipos:

- username/password;
- SSH key;
- enable secret;
- API token;
- certificate;
- external vault reference.

Um profile pode ser utilizado por centenas de assets.

---

# 47. Credential Providers

Providers:

```text
Tarantula Vault
HashiCorp Vault
AWS Secrets Manager
Azure Key Vault
CyberArk
1Password Connect
Custom provider
```

O banco deverá armazenar preferencialmente:

```text
vault://network/prod/cisco
```

e não a credencial propriamente dita.

---

# 48. Just-in-Time Secrets

Fluxo ideal:

```text
Agent receives Job
      ↓
Requests credential authorization
      ↓
Short-lived token
      ↓
Vault
      ↓
Credential
      ↓
Used in memory
      ↓
Zeroize
```

O Master não precisa conhecer a senha.

---

# 49. Local Secret Resolution

Recurso importante para clientes de segurança extrema.

```text
Central Tarantula
      │
      │ job contains credential_reference only
      ▼
Remote Agent
      │
      ▼
Local Vault
```

Assim uma credencial de um datacenter jamais precisa passar pelo servidor central.

---

# 50. AAA do Tarantula

Authentication:

- password;
- MFA TOTP;
- WebAuthn/passkeys;
- LDAP;
- Active Directory;
- OIDC;
- SAML 2.0.

Authorization:

- RBAC.
- posteriormente ABAC.

Accounting:

Toda ação sensível deverá gerar AuditEvent.

---

# 51. RBAC

Roles iniciais:

```text
Super Admin
Organization Admin
Network Admin
Network Operator
Security Analyst
Auditor
Read Only
Automation Service Account
```

Permissions granulares:

```text
asset.view
asset.create
asset.update

config.view
config.diff
config.restore

security.view
security.suppress

automation.execute
automation.approve

credential.use
credential.manage

terminal.open
terminal.execute

audit.view
```

---

# 52. ABAC

Enterprise poderá adicionar atributos.

Exemplo:

```text
User.department == "NOC"
AND Asset.site.region == "BR"
AND Asset.environment != "PCI"
```

Isso permite autorização contextual em ambientes grandes.

---

# 53. Inertia Security

Autorização deverá sempre acontecer no Laravel, nunca somente no Vue.

A própria documentação do Inertia recomenda políticas server-side para authorization.

Também recomendo habilitar globalmente o **History Encryption** do Inertia para evitar que informações privilegiadas permaneçam recuperáveis pelo histórico do browser após logout.

---

# 54. UI / UX

Estrutura principal:

```text
Overview

Assets
  All Assets
  Sites
  Groups
  Inventory
  Discovery

Configurations
  Latest
  History
  Compare
  Global Search
  Baselines

Changes
  Timeline
  Unauthorized
  Change Requests

Security
  Overview
  Findings
  Policies
  Vulnerabilities
  Exceptions

Compliance
  Frameworks
  Reports
  Evidence

Automation
  Jobs
  Workflows
  Scheduled Tasks

Reports

Infrastructure
  Masters
  Agents
  Model Registry

Integrations

Administration
```

---

# 55. Design System

FlyonUI será utilizado como fundação visual.

Atualmente a biblioteca oferece mais de 80 componentes, incluindo:

- Datatables.
- Diff.
- Charts.
- Tree View.
- Timeline.
- Sidebar.
- Modal.
- Drawer.
- Command-style inputs.
- Forms.
- Theme Controller.
- Stat cards.

Isso encaixa particularmente bem no tipo de interface necessária ao Tarantula.

Criar por cima dele um:

**Tarantula Design System.**

Tokens:

```text
Primary
Neutral
Success
Warning
Error
Info
Critical
```

---

# 56. Tema

Obrigatório:

- Light.
- Dark.
- System.

Opcional:

- High Contrast.

Não utilizar cores como único indicador de estado.

Exemplo:

```text
● Critical
▲ Warning
✓ Healthy
```

Meta:

**WCAG 2.2 AA.**

---

# 57. Dashboard Principal

Cards:

```text
Assets
Reachable Assets
Backup Health
Changes 24h
Unauthorized Changes
Critical Findings
Compliance Score
Agents
```

Gráficos:

```text
Change Activity
Compliance Trend
Top Security Findings
Backup Failures
Vendor Distribution
Firmware Distribution
Risk by Site
```

Listas:

```text
Recent Critical Changes
Assets Requiring Attention
Failed Jobs
Recently Disconnected Agents
```

---

# 58. Asset Detail

Página crítica do sistema.

Header:

```text
router-core-01

Cisco Catalyst 9500
10.0.0.1
Site: Recife-DC
Status: Healthy
Security Score: 92
Backup: 3 min ago
```

Tabs:

```text
Overview
Configuration
Changes
Compliance
Security
Inventory
Runtime
Jobs
Terminal
Audit
```

---

# 59. Config Viewer

Editor similar a IDE:

- syntax highlighting;
- line numbers;
- folding;
- search;
- copy;
- download;
- secret masking;
- annotations;
- policy findings na margem.

Exemplo:

```text
482 | snmp-server community ******** RO
      ▲
      Critical finding
```

---

# 60. Diff Viewer

Modos:

```text
Unified
Split
Semantic
```

Filtros:

```text
All changes
Security relevant
Interface
Routing
AAA
Management
Ignored noise
```

FlyonUI possui inclusive um componente de Diff que pode ser aproveitado na linguagem visual da aplicação.

---

# 61. Performance da Interface

Inertia 3 disponibiliza Deferred Props e prefetch, úteis para dashboards grandes e telas complexas.

Exemplo:

Render imediatamente:

```text
Asset identity
Status
Basic metrics
```

Carregar depois:

```text
Compliance history
Changes graph
Security findings
Inventory
```

Isso melhora muito percepção de velocidade.

---

# 62. Realtime UI

Utilizar:

- WebSockets;
- ou Server-Sent Events onde apropriado.

Eventos:

```text
BackupCompleted
ConfigChanged
JobProgress
ComplianceEvaluated
AgentStatusChanged
```

Tela deverá atualizar sem full refresh.

---

# 63. API Pública

Prefixo:

```text
/api/v1/
```

OpenAPI 3.1 obrigatório.

Exemplos:

```text
GET    /api/v1/assets
POST   /api/v1/assets

GET    /api/v1/assets/{id}

POST   /api/v1/assets/{id}/backup

GET    /api/v1/assets/{id}/configurations

GET    /api/v1/configurations/{id}

GET    /api/v1/configurations/{id}/diff/{other}

GET    /api/v1/findings

POST   /api/v1/jobs
```

---

# 64. API Authentication

Suportar:

- Personal Access Tokens.
- Service Accounts.
- OAuth2 Client Credentials em versão Enterprise.

Tokens terão scopes.

Exemplo:

```text
assets:read
configs:read
jobs:execute
security:read
```

---

# 65. Webhooks

Eventos:

```text
asset.created
asset.status.changed

backup.success
backup.failed

configuration.changed

compliance.failed

security.finding.created

agent.disconnected
```

Webhook deverá possuir:

- assinatura HMAC;
- timestamp;
- replay protection;
- retries;
- delivery history.

---

# 66. Integrações Prioritárias

Primeira classe:

```text
NetBox
ServiceNow
Jira
Microsoft Teams
Slack
Email
Syslog
Webhook
Prometheus
Grafana
SIEM
HashiCorp Vault
CyberArk
GitHub
GitLab
Ansible
```

---

# 67. Notificações

Notification Rules.

Exemplo:

```text
WHEN:
  configuration changed

AND:
  asset.criticality = critical

AND:
  change.authorized = false

THEN:
  Teams
  Email
  SIEM

Severity:
  Critical
```

Evitar notification fatigue.

---

# 68. Reports

Relatórios iniciais:

- Asset Inventory.
- Backup Health.
- Configuration Changes.
- Unauthorized Changes.
- Security Findings.
- Compliance Summary.
- Compliance by Site.
- Compliance by Vendor.
- Device Lifecycle.
- Firmware Distribution.
- Failed Authentication.
- Agent Availability.
- Configuration Drift.

Export:

```text
PDF
CSV
JSON
XLSX
```

---

# 69. Evidence Packs

Funcionalidade Enterprise.

Gerar um pacote de auditoria contendo:

```text
Policy version
Evaluation timestamp
Assets
Evidence
Config hashes
Findings
Exceptions
Approvals
Audit events
Digital signature
```

Isso simplifica auditorias externas.

---

# 70. Banco de Dados

Recomendação principal:

**PostgreSQL.**

Motivos:

- maturidade;
- JSONB;
- full-text;
- partitioning;
- RLS;
- extensibilidade;
- excelente consistência.

IDs:

**UUIDv7** ou **ULID**.

Evitar IDs sequenciais em APIs públicas.

---

# 71. Modelo de Dados — Alto Nível

```text
Organization
 ├── Users
 ├── Sites
 ├── Assets
 │    ├── Interfaces
 │    ├── ConfigVersions
 │    ├── StateSnapshots
 │    ├── Findings
 │    └── Jobs
 │
 ├── CredentialProfiles
 ├── Policies
 ├── Agents
 └── Integrations
```

Tabelas centrais:

```text
organizations
users
organization_users
roles
permissions

sites
assets
asset_addresses
asset_interfaces
asset_facts
asset_tags

vendors
platforms
device_models

masters
agents
agent_capabilities

credential_profiles
credential_references

config_versions
config_objects
config_changes

policies
policy_versions
policy_rules
policy_assignments
evaluations
findings
exceptions

jobs
job_runs
job_events

change_requests
change_approvals

integrations
webhooks
notifications

audit_events
```

---

# 72. Config Version Immutability

`config_versions` nunca será atualizado após finalização.

Correções deverão gerar entidades complementares.

Isso permite auditabilidade.

---

# 73. Audit Trail

Todo evento sensível:

```text
WHO
WHAT
WHEN
WHERE
RESULT
TARGET
CORRELATION_ID
```

Exemplo:

```json
{
  "actor": "user:723",
  "action": "configuration.restore",
  "asset": "router-core-01",
  "source_ip": "...",
  "result": "approved",
  "correlation_id": "..."
}
```

Logs de auditoria devem ser append-only.

Enterprise poderá exportar continuamente para SIEM/WORM storage.

---

# 74. Encryption At Rest

Configuração de equipamento é dado altamente sensível.

Usar envelope encryption:

```text
Configuration
     ↓
DEK
     ↓
AES-256-GCM
     ↓
Encrypted configuration

DEK
 ↓
KEK/KMS
 ↓
Encrypted DEK
```

Idealmente cada tenant terá key hierarchy distinta.

---

# 75. Search versus Encryption

Existe um trade-off importante:

não é possível realizar pesquisa full-text eficiente sobre conteúdo completamente cifrado sem mecanismos adicionais.

Portanto separar:

```text
RAW CONFIG
encrypted

SANITIZED SEARCH PROJECTION
searchable
```

Clientes de segurança elevada poderão desativar Config Search.

Uma futura edição poderá implementar arquitetura de indexação local.

---

# 76. Tarantula Secure Edge Mode

Diferencial Enterprise.

Neste modo:

- configuração raw permanece no site;
- credenciais permanecem no site;
- central recebe apenas:
  - hash;
  - metadata;
  - findings;
  - scores;
  - sanitized diff.

Adequado para:

- indústria;
- defesa;
- bancos;
- ambientes regulados.

---

# 77. Agent Local Storage

Agent deverá possuir spool criptografado.

Recomendação:

SQLite + encrypted payloads.

Quando Master estiver indisponível:

```text
collect
 ↓
local encrypted spool
 ↓
retry
 ↓
Master available
 ↓
upload
```

Nenhum backup será perdido apenas devido a indisponibilidade temporária do Control Plane.

---

# 78. Agent Resource Limits

Configuração:

```yaml
limits:
  concurrent_sessions: 20
  cpu_percent: 60
  memory_mb: 512
  jobs_per_second: 5
```

Também limitar por subnet/vendor para evitar sobrecarga em equipamentos.

---

# 79. Scheduler

Deve evitar “thundering herd”.

Nunca:

```text
00:00 → backup 50.000 devices
```

Utilizar:

- jitter;
- priority;
- quotas;
- windows;
- site-aware scheduling.

---

# 80. Job Priority

```text
P0 emergency
P1 interactive
P2 event-triggered
P3 scheduled
P4 maintenance
```

Um backup manual solicitado pelo operador não deverá permanecer atrás de 20.000 jobs scheduled.

---

# 81. Retry Policy

Classificar erros.

Exemplo:

```text
TIMEOUT             retry
CONNECTION_REFUSED  retry with backoff
AUTH_FAILED         do not continuously retry
MODEL_ERROR         quarantine
COMMAND_DENIED      do not retry
```

Retries cegos causam lock de contas e incidentes.

---

# 82. Circuit Breaker

Se 200 equipamentos de um site começarem a falhar simultaneamente:

```text
Agent/Site circuit breaker
```

O sistema reduz execução e alerta.

Isso evita transformar uma falha de rede em uma tempestade de tentativas.

---

# 83. High Availability

Web:

```text
Load Balancer
 ├── Web 1
 ├── Web 2
 └── Web N
```

Master:

```text
NATS
 ├── Master 1
 ├── Master 2
 └── Master N
```

Agents poderão reconectar automaticamente a qualquer Master autorizado.

PostgreSQL:

HA externo.

Object Storage:

cluster/S3.

NATS:

cluster de 3 nós para instalações críticas.

---

# 84. Deployment Profiles

## Community

```text
Docker Compose
Web
Master
Agent
PostgreSQL
NATS
MinIO
```

## Professional

```text
Web x2
Master x2
Dedicated PostgreSQL
NATS cluster
S3
```

## Enterprise

```text
Kubernetes
Autoscaling Web
Master Cluster
NATS Cluster
PostgreSQL HA
External Object Storage
Vault/KMS
Multiple Agents
```

---

# 85. Reference Scalability Targets

Metas arquiteturais, não promessas comerciais iniciais:

| Métrica | Objetivo arquitetural |
|---|---:|
| Assets | 100.000 |
| Agents | 5.000 |
| Concurrent Agent connections | 10.000+ |
| Config versions | bilhões ao longo da retenção |
| Sustained jobs | 100+/s |
| Config size | até dezenas de MB |
| UI asset search | p95 < 500 ms |
| API common requests | p95 < 300 ms |

Esses números deverão ser validados com benchmark antes de virarem SLA.

---

# 86. Observabilidade

Todas as requisições e jobs deverão possuir:

```text
trace_id
correlation_id
job_id
asset_id
agent_id
tenant_id
```

Stack:

- structured logs;
- metrics;
- traces;
- OpenTelemetry;
- Prometheus;
- Grafana.

Em Rust, utilizar primariamente `tracing`; a própria implementação OpenTelemetry Rust recomenda `tracing` como API de logging estruturado para novos projetos.

Importante: partes do SDK OpenTelemetry Rust ainda são classificadas como Beta, portanto a integração deverá permanecer encapsulada atrás de uma abstraction layer.

---

# 87. Metrics Importantes

Agent:

```text
agent_jobs_total
agent_job_duration_seconds
agent_active_sessions
agent_connection_errors
agent_spool_bytes
```

Master:

```text
master_connected_agents
master_pending_jobs
master_dispatch_latency
master_job_failures
```

Application:

```text
backup_success_ratio
config_changes_total
compliance_evaluation_duration
critical_findings
api_latency
```

---

# 88. Health Scores Operacionais

Dashboard poderá calcular:

### Backup Health

```text
Successful backups / expected backups
```

### Fleet Health

combinação de:

```text
Reachability
Backup freshness
Compliance
Agent availability
Security
```

---

# 89. Testing Strategy

Pyramid:

```text
               E2E
              /   \
        Integration
       /             \
      Unit / Property
```

Obrigatórios:

- PHP unit.
- Rust unit.
- Vue component tests.
- API tests.
- integration tests.
- Device Model tests.
- security tests.
- performance tests.
- migration tests.

---

# 90. Device Simulation Framework

Cada driver deverá possuir fixtures.

Exemplo:

```text
model: cisco-ios

input:
  show_version: fixtures/show-version.txt
  show_running_config: fixtures/config.txt

expect:
  hostname: router01
  model: C9300
```

Nenhum modelo oficial poderá ser publicado sem fixtures automatizadas.

Esse princípio é diretamente alinhado ao mecanismo de simulação desenvolvido pelo Oxidized para reduzir regressões entre dezenas/centenas de plataformas.

---

# 91. Hardware Integration Lab

Para vendors principais manter um lab real.

Inicialmente:

```text
Cisco IOS / IOS-XE
Cisco NX-OS
Juniper JunOS
Fortinet FortiOS
MikroTik RouterOS
ArubaOS-CX
Ubiquiti
```

CI emulado não substitui equipamento físico completamente.

---

# 92. Security Development Lifecycle

Obrigatório:

- dependency scanning;
- secret scanning;
- SAST;
- SBOM;
- container scanning;
- signed releases;
- reproducible builds quando possível;
- dependency pinning;
- CodeQL/semelhante;
- fuzzing de parsers Rust;
- security review.

Rust reduz classes importantes de memory-safety bugs, mas não elimina:

- SSRF;
- auth bypass;
- logic flaws;
- injection;
- command injection.

---

# 93. Threat Model Prioritário

Principais ameaças:

```text
Compromised Web Server
Compromised Master
Compromised Agent
Malicious Device
Malicious Model Pack
Stolen credential
Malicious administrator
Supply-chain package
Config exfiltration
Replay attack
Unauthorized automation
```

Cada uma deverá possuir mitigação documentada.

---

# 94. Agent Isolation

Agent é componente altamente privilegiado.

Recomendações:

- usuário próprio;
- filesystem read-only;
- seccomp;
- AppArmor/SELinux;
- minimal container;
- no shell dependencies;
- memory zeroization para secrets;
- signed updates.

---

# 95. Backup Restore

Restore deve ser tratado como operação perigosa.

Fluxo:

```text
Select Version
 ↓
Generate Restore Plan
 ↓
Show Diff
 ↓
Pre-check
 ↓
Approval
 ↓
Backup Current Config
 ↓
Apply
 ↓
Verify
 ↓
Post-backup
 ↓
Compare
```

Jamais um botão simples de:

**Restore → Yes.**

---

# 96. Restore Readiness Score

Funcionalidade inédita/interessante.

Não basta possuir backup.

É necessário saber se ele é recuperável.

Tarantula poderá avaliar:

```text
Backup current?
Backup complete?
Secrets retained?
Model supported?
Restore workflow available?
Last restore drill?
```

Resultado:

```text
Restore Readiness: 84%
```

Clientes poderão realizar **Restore Drills** controlados.

---

# 97. AI — Tarantula Intelligence

IA deve ser assistiva, não ornamental.

Casos realmente úteis:

### Explain Change

> Explique essa alteração e riscos associados.

### Explain Finding

> Por que isso é inseguro?

### Fleet Query

> Quais switches possuem Telnet habilitado?

### Policy Authoring

> Crie uma regra que proíba SNMPv2 public.

### Incident Investigation

> O que mudou na rede aproximadamente às 03:40?

### Remediation Suggestion

> Como corrigir sem interromper SSH?

---

# 98. Regras para IA

Por padrão:

**AI NEVER EXECUTES NETWORK CHANGES.**

Fluxo:

```text
AI recommendation
      ↓
Human review
      ↓
Generate Change Request
      ↓
Approval
      ↓
Execution Engine
```

Clientes poderão utilizar:

- OpenAI;
- Azure OpenAI;
- local LLM;
- outros providers.

Dados enviados externamente deverão ser configuráveis e redacted.

---

# 99. Explainable AI

Toda resposta envolvendo a rede deve citar evidências internas:

```text
Recommendation:
Disable Telnet.

Evidence:
router01 config lines 340-344
Policy NET-AAA-019
Config version #889
```

Nunca fornecer uma recomendação crítica sem mostrar a origem.

---

# 100. Funcionalidades Diferenciais Prioritárias

Os maiores diferenciais que recomendo para Tarantula são:

### 1. Change Intelligence

Não mostrar apenas diff, mas interpretar a alteração.

### 2. Fleet Drift Intelligence

Descobrir automaticamente outliers entre equipamentos equivalentes.

### 3. Network Infrastructure SBOM

Inventário profundo + firmware + CVE + lifecycle.

### 4. Config Ledger

Histórico criptograficamente verificável.

### 5. Restore Readiness

Medir capacidade real de recuperação.

### 6. Secure Edge Mode

Configuração e credenciais permanecem localmente.

### 7. Model Studio

Criação visual/testável de novos equipamentos.

### 8. Policy-as-Code

GitOps para segurança de rede.

### 9. Change Fingerprinting

Detectar uma mesma alteração propagando-se pela infraestrutura.

### 10. Blast Radius

Avaliar impacto de uma mudança antes da execução.

### 11. Change Correlation

Correlacionar diff + TACACS + Syslog + Jira + usuário.

### 12. Agent-based Zero Trust Architecture

Nenhuma conexão inbound necessária para sites remotos.

Essas capacidades juntas formam uma proposta substancialmente mais forte que “backup de configuração”.

---

# 101. Open-Core Strategy

Sugestão de divisão.

## Community

Open Source:

```text
Core Web
Asset Management
Basic AAA
Basic Backup
Version History
Text Diff
Basic Scheduler
Agent
Master
Model SDK
Community Device Models
Basic API
Basic Notifications
Basic Compliance
Docker Compose
```

---

# 102. Professional

Comercial:

```text
Advanced Compliance
Advanced Reports
SSO
LDAP/AD
Advanced RBAC
Git Policy Sync
Advanced Integrations
Change Correlation
Config Search Advanced
Automation
Restore Workflows
```

---

# 103. Enterprise

Comercial:

```text
HA
Multi-Master
Enterprise Agents
SAML
SCIM
ABAC
Multi-tenancy
KMS/HSM
CyberArk
Secure Edge Mode
Session Recording
Advanced Audit
Evidence Packs
CVE Intelligence
Lifecycle Intelligence
Blast Radius
AI
Advanced Automation
Enterprise Support
```

---

# 104. Licenciamento

Duas estratégias são especialmente coerentes.

### Opção A — AGPL + Enterprise Proprietary

Core:

```text
AGPL-3.0
```

Enterprise:

```text
commercial license
```

Vantagem:

reduz possibilidade de terceiros criarem um SaaS fechado usando Tarantula sem contribuir.

### Opção B — Apache 2.0 + Commercial Extensions

Maximiza adoção e integração, mas oferece menos proteção comercial.

Minha preferência para este produto:

```text
Core platform: AGPL-3.0
Agent SDK: Apache-2.0
Model format/schema: Apache-2.0
Community models: Apache-2.0
Enterprise modules: proprietary
```

Essa estrutura precisa de validação jurídica antes da publicação.

---

# 105. Plugin Boundary

Enterprise modules não devem depender de hacks no core.

Criar interfaces estáveis:

```text
SecretProvider
NotificationProvider
PolicyProvider
AuthenticationProvider
DeviceModelProvider
VulnerabilityProvider
ReportProvider
LicenseFeatureProvider
```

Assim Community e Enterprise compartilham arquitetura limpa.

---

# 106. Repository Strategy

Sugestão:

```text
tarantula/
├── web/
├── master/
├── agent/
├── proto/
├── models/
├── policies/
├── sdk/
├── docs/
├── deploy/
└── tests/
```

Ou múltiplos repositórios posteriormente.

No início, monorepo simplifica alterações coordenadas entre protobuf, Agent, Master e Web.

---

# 107. Rust Architecture

Workspace:

```text
crates/
├── tarantula-core
├── tarantula-protocol
├── tarantula-agent
├── tarantula-master
├── tarantula-driver
├── tarantula-policy
├── tarantula-transport
├── tarantula-crypto
└── tarantula-telemetry
```

Bibliotecas candidatas:

```text
tokio
tonic
axum
serde
serde_yaml
serde_json
rustls
reqwest
sqlx
async-nats
tracing
zeroize
secrecy
uuid
thiserror
anyhow
```

Utilizar `rustls` onde possível para reduzir dependência de OpenSSL.

---

# 108. Laravel Architecture

Estrutura por domínio:

```text
app/
  Modules/
    Assets/
    Configurations/
    Changes/
    Compliance/
    Security/
    Automation/
    Agents/
    Identity/
    Integrations/
    Reports/
    Audit/
```

Controller deve ser fino.

Fluxo:

```text
Controller
    ↓
Action / Application Service
    ↓
Domain
    ↓
Repository / Model
```

Evitar colocar business logic dentro de Eloquent Models gigantes.

---

# 109. Vue Architecture

```text
resources/js/
├── components/
├── composables/
├── layouts/
├── pages/
├── modules/
├── stores/
├── types/
└── lib/
```

Usar:

- Composition API.
- TypeScript strict.
- generated API types onde possível.

Não usar Pinia indiscriminadamente.

Inertia já resolve boa parte do server state.

Stores somente para client state realmente global.

---

# 110. Coding Standards

Backend:

```text
PSR-12
PHPStan max level
Laravel Pint
strict types onde possível
```

Rust:

```text
cargo fmt
cargo clippy
deny warnings CI
cargo audit
```

Frontend:

```text
ESLint
Prettier
vue-tsc
TypeScript strict
```

---

# 111. API Compatibility

API pública versionada:

```text
/v1/
```

Protocolos internos também deverão possuir versionamento.

Agent envia:

```text
protocol_version
agent_version
supported_features
```

Master poderá recusar ou degradar funcionalidades caso haja incompatibilidade.

---

# 112. Agent Auto Update

Update seguro:

```text
Master advertises version
Agent downloads signed binary
Verify signature
Stage
Health check
Atomic replace
Restart
Rollback on failure
```

Canais:

```text
stable
beta
canary
```

---

# 113. Feature Flags

Utilizar flags para:

- novos drivers;
- compliance engine;
- AI;
- new UI;
- automation execution.

Permite canary releases e desativação rápida.

---

# 114. CI/CD

Pipeline:

```text
Lint
 ↓
Unit Tests
 ↓
Model Tests
 ↓
Integration Tests
 ↓
Security Scan
 ↓
Build
 ↓
SBOM
 ↓
Sign Artifacts
 ↓
Container Build
 ↓
Integration Environment
 ↓
Release
```

Releases devem gerar:

- changelog;
- SBOM;
- signatures;
- container digest;
- binaries.

---

# 115. Deployment Artifacts

Community:

```text
docker compose up
```

Enterprise:

```text
Helm Chart
```

Também disponibilizar:

```text
DEB/RPM Agent packages
Container image
Standalone binary
```

---

# 116. Backup Retention

Policies configuráveis:

```text
Keep all changes: 90 days
Daily: 1 year
Weekly: 3 years
Monthly: 7 years
```

Ou:

```text
Keep every significant change indefinitely
```

Retention por tenant/site/asset.

---

# 117. Data Lifecycle

Config:

```text
HOT
 ↓
WARM
 ↓
ARCHIVE
 ↓
DELETE
```

S3 lifecycle policies deverão ser suportadas.

---

# 118. Multi-Tenancy

Mesmo que Community seja single-organization, o schema deve nascer tenant-aware.

Nunca adicionar multi-tenancy depois.

Todas as entidades relevantes deverão possuir:

```text
organization_id
```

Enterprise poderá ativar isolamento de múltiplos tenants.

PostgreSQL RLS poderá complementar enforcement em ambientes críticos.

---

# 119. Deletion

Excluir asset não deverá apagar imediatamente seu histórico.

Default:

```text
soft delete asset
retain configs
retain audit
```

Purga definitiva exige permissão específica.

---

# 120. Search Architecture

Inicial:

PostgreSQL.

Quando necessário:

OpenSearch.

Não introduzir OpenSearch no primeiro release sem necessidade comprovada.

---

# 121. Non-Goals Iniciais

Não tentar implementar imediatamente:

- full NMS.
- full IPAM.
- full DCIM.
- SDN controller.
- packet analysis.
- NetFlow analytics.
- complete SIEM.
- complete vulnerability scanner.

Tarantula deve integrar-se a ferramentas existentes nesses domínios.

---

# 122. MVP Técnico

Primeira entrega precisa tornar o core excepcionalmente sólido.

Escopo:

```text
AAA
Assets
Sites
Credential Profiles

Master
Agent
mTLS

SSH collection
Device Models

Scheduled Backup
On-demand Backup

Version History
Raw Diff
Normalized Diff

Config Search

Basic Compliance YAML
Findings

Dashboard

Notifications

Audit Trail

REST API

Docker Deployment
```

Vendors iniciais:

```text
Cisco IOS/IOS-XE
Cisco NX-OS
Juniper JunOS
Fortinet FortiOS
MikroTik RouterOS
ArubaOS-CX
Ubiquiti
```

---

# 123. Segunda Evolução

```text
Event-driven backup
Syslog ingestion
Advanced compliance
Runtime state
Discovery
NetBox integration
LDAP/OIDC
Git policy sync
Model Studio
Semantic diff
Change intelligence
```

---

# 124. Terceira Evolução

```text
Automation workflows
Restore
Change approval
Command Guard
Session access
Session recording
CVE intelligence
Lifecycle
Advanced reporting
```

---

# 125. Enterprise Evolution

```text
HA
Multi Master
SAML
SCIM
ABAC
Secure Edge
HSM/KMS
Evidence Packs
Blast Radius
Network Graph
AI
Fleet Drift Intelligence
Change Fingerprinting
```

---

# 126. Technical Acceptance Criteria — Core

Antes de considerar a arquitetura Core madura:

### Security

- Nenhuma credencial aparece em logs.
- mTLS Master-Agent.
- Encryption at rest.
- RBAC validado server-side.
- Audit de operações privilegiadas.
- Secret redaction testada.

### Reliability

- Agent sobrevive à indisponibilidade do Master.
- Jobs são idempotentes.
- Jobs não são executados duas vezes por perda de ACK.
- Backup não é perdido em restart.
- Config versions são imutáveis.

### Scale

- Scheduler suporta jitter.
- Master possui backpressure.
- Agent possui concurrency limit.
- UI usa paginação server-side.

### Drivers

- Todo driver possui fixtures.
- Todo driver possui model version.
- Model pack possui checksum.
- Official packs possuem assinatura.

### Observability

- Jobs possuem correlation ID.
- Logs estruturados.
- Metrics disponíveis.
- Health endpoints implementados.

---

# 127. Principais Riscos Técnicos

## Risco 1 — Explosão de suporte a vendors

Mitigação:

Device Model DSL + Model Studio + Community Registry.

## Risco 2 — Drivers frágeis

Mitigação:

fixtures, simulations, golden tests e hardware lab.

## Risco 3 — Credenciais

Mitigação:

external vault + JIT + zeroization + local secret resolution.

## Risco 4 — Grande volume de versões

Mitigação:

content-addressing + compression + significant-change logic + object storage.

## Risco 5 — Automação causar outage

Mitigação:

approval + precheck + Command Guard + concurrency limits + rollback.

## Risco 6 — Complexidade operacional

Mitigação:

Modular Monolith + poucos componentes essenciais.

---

# 128. Competitive Positioning

Oxidized oferece uma base extremamente eficiente de backup extensível, API, versionamento/diffs e amplo suporte a plataformas.

Unimus atualmente inclui backup, versionamento, graphical diff, change notifications, config search, compliance e AAA.

rConfig combina backup, restore, version history, compliance, change monitoring, APIs e diferentes edições Core/Pro/Enterprise, inclusive seguindo uma estratégia open-source + comercial semelhante à proposta do Tarantula.

BackBox expandiu o domínio para cyber resilience, incluindo restore, compliance, lifecycle, vulnerability intelligence, risk scoring e automação.

Portanto, o posicionamento recomendado é:

> **Tarantula é uma plataforma aberta e distribuída de Network Change & Security Intelligence que mantém uma prova histórica verificável do estado da infraestrutura, detecta drift e riscos continuamente e permite executar mudanças com controles de segurança.**

Não:

> “uma alternativa moderna ao Oxidized”.

Essa segunda descrição seria tecnicamente verdadeira, porém comercialmente pequena demais.

---

# 129. North Star do Produto

Uma tela do Tarantula deverá conseguir responder rapidamente:

```text
O que existe na minha rede?

Qual é o estado de cada ativo?

As configurações estão protegidas?

O que mudou?

Quem mudou?

A alteração foi autorizada?

A alteração criou algum risco?

Quais ativos violam nossas políticas?

Quais ativos estão vulneráveis?

Consigo restaurá-los?

Qual será o impacto de uma mudança?

Posso provar tudo isso para um auditor?
```

Quando o produto responder essas perguntas com confiança, o Tarantula deixa de ser um NCM e passa a ser uma verdadeira plataforma de **Network Cyber Resilience**.

---

# 130. Decisões Arquiteturais Iniciais Recomendadas

**ADR-001**  
Laravel será o Control Plane.

**ADR-002**  
Master e Agent serão implementados em Rust.

**ADR-003**  
Agents iniciarão conexões outbound ao Master.

**ADR-004**  
Master-Agent utilizará gRPC + mTLS.

**ADR-005**  
PostgreSQL será o banco transacional principal.

**ADR-006**  
Config payloads residirão em S3-compatible Object Storage.

**ADR-007**  
NATS JetStream será o backbone de eventos/jobs distribuídos.

**ADR-008**  
Drivers serão primariamente declarativos em YAML.

**ADR-009**  
Extensões executáveis utilizarão sandbox em vez de scripts arbitrários.

**ADR-010**  
Config versions serão imutáveis.

**ADR-011**  
Credenciais serão referenciadas através de Credential Profiles/Vault Providers.

**ADR-012**  
Tarantula será tenant-aware desde a primeira migration.

**ADR-013**  
Web começará como Modular Monolith.

**ADR-014**  
API pública será REST/OpenAPI versionada.

**ADR-015**  
Automação de escrita será separada conceitualmente de coleta somente leitura.

---

# 131. Questões a Validar na Próxima Revisão

Estas decisões não bloqueiam o design inicial, mas precisam ser fechadas antes da implementação detalhada:

1. Tarantula será obrigatoriamente self-hosted ou pretendemos oferecer também Tarantula Cloud/SaaS?

2. Qual será aproximadamente o maior ambiente que queremos suportar comercialmente: 5 mil, 50 mil ou mais de 100 mil equipamentos?

3. Multi-tenancy será necessário somente para MSPs/Enterprise ou também na versão Community?

4. A Community Edition poderá executar configurações nos equipamentos ou será read-only + backup/compliance?

5. Queremos assumir AGPL como licença provável do Core ou existe preferência por Apache/MIT?

6. Quais fabricantes deverão ser considerados Tier-1 no primeiro release?

7. Queremos incluir firewalls como Palo Alto e Check Point já na primeira geração?

8. O Tarantula deverá possuir terminal SSH Web desde o início ou isso ficará em uma fase posterior?

9. Devemos tratar a integração com NetBox como prioridade de primeira linha?

10. Existe interesse em tornar Tarantula também uma plataforma para MSP, permitindo centenas de clientes completamente segregados?

---

# 132. Conclusão Arquitetural

A arquitetura recomendada fornece ao Tarantula três planos bem definidos:

```text
CONTROL PLANE
Laravel / Vue
Users / Policies / Workflows / Reporting

EXECUTION PLANE
Rust Masters
Scheduling / Coordination / Distribution

EDGE DATA PLANE
Rust Agents
Device Access / Collection / Execution
```

Esse modelo fornece:

- segurança;
- escalabilidade;
- isolamento;
- suporte a redes remotas;
- flexibilidade;
- alta disponibilidade;
- excelente UX;
- possibilidade real de produto Enterprise.

O principal ponto estratégico é não construir somente um gerenciador de configurações.

Devemos construir uma plataforma capaz de transformar:

```text
Configuration
     ↓
Version
     ↓
Change
     ↓
Context
     ↓
Risk
     ↓
Decision
     ↓
Controlled Action
```

Esse pipeline deverá ser o DNA técnico do **Tarantula**.