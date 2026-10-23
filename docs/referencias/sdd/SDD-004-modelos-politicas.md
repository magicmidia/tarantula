# Tarantula
## Device Model DSL + Security / Compliance Policy DSL
### System Design Document — SDD-004 v0.1

**Status:** Draft arquitetural implementável  
**Dependências:** SDD-001 / SDD-002 / SDD-003  
**Componentes:** Model Registry / Model Compiler / Policy Engine / Agent Runtime / Model Studio  
**Formato de autoria:** YAML 1.2  
**Schema estrutural:** JSON Schema Draft 2020-12  
**Runtime:** Rust  
**Modelo de segurança:** Declarative / Sandboxed / Signed / Versioned

---

# 1. Objetivo

Este documento define duas linguagens declarativas fundamentais do Tarantula:

```text
TDM
Tarantula Device Model DSL

TSP
Tarantula Security Policy DSL
```

TDM descreve como o Tarantula entende e interage com equipamentos.

TSP descreve como o Tarantula avalia:

- segurança;
- compliance;
- boas práticas;
- configuração;
- inventário;
- runtime state;
- vulnerabilidades;
- padrões organizacionais.

Os dois formatos deverão ser:

```text
human readable
machine validated
versioned
testable
signable
portable
deterministic
safe by default
```

---

# 2. Princípio Fundamental

YAML será o **formato de autoria**, não a representação executada diretamente no Agent.

Pipeline:

```text
YAML Source
    ↓
Safe YAML Parser
    ↓
Structural Validation
    ↓
Semantic Validation
    ↓
Dependency Resolution
    ↓
Static Analysis
    ↓
Compilation
    ↓
Tarantula IR
    ↓
Test Suite
    ↓
Pack
    ↓
Signature
    ↓
Registry
    ↓
Agent
```

O Agent executará:

```text
validated + compiled + signed IR
```

e não arquivos YAML arbitrários.

---

# 3. Motivo

Isso cria uma fronteira importante:

```text
Human-friendly language
        ≠
Execution runtime
```

O compilador pode impedir antecipadamente:

- modelos inválidos;
- comandos proibidos;
- referências inexistentes;
- loops;
- regex inválida;
- capabilities falsas;
- steps incompatíveis;
- políticas impossíveis;
- referências cíclicas;
- tipos incorretos;
- secrets embutidos;
- operações mutáveis mal classificadas.

---

# 4. Referências de Formato

O formato de autoria seguirá YAML 1.2; a especificação YAML 1.2.2 é atualmente a revisão publicada da especificação 1.2.

A validação estrutural utilizará JSON Schema Draft 2020-12, permitindo validar estrutura, propriedades, tipos, arrays, referências e composição antes da compilação semântica.

---

# 5. Safe YAML Subset

Tarantula não aceitará todos os recursos possíveis de YAML.

Permitidos:

```text
mappings
sequences
strings
numbers
booleans
null
block scalars
```

Não permitidos nos documentos executáveis:

```text
custom YAML tags
object construction
language-specific tags
arbitrary anchors
arbitrary aliases
merge keys
executable extensions
```

---

# 6. Por Que Não Usar YAML Anchors Para Herança

Embora YAML ofereça mecanismos de referência, Tarantula utilizará:

```yaml
extends:
  model: tarantula/cisco-ios
  version: ">=2.1,<3.0"
```

em vez de:

```yaml
<<: *base
```

Motivos:

- dependência explícita;
- versionamento;
- tooling;
- análise estática;
- segurança;
- mensagens de erro melhores;
- comportamento independente de parser.

---

# 7. Limites de Parsing

O compilador deverá limitar:

```text
source file size
document count
nesting depth
scalar size
sequence length
mapping length
alias count = 0
```

Objetivo:

impedir ataques de consumo excessivo de memória e CPU.

---

# 8. Rust YAML Parser

A implementação deve ficar atrás de uma abstraction própria:

```rust
trait DslParser {
    fn parse(&self, input: &[u8])
        -> Result<DslDocument, DslParseError>;
}
```

Não devemos acoplar o domínio a uma biblioteca YAML específica.

Isso também é importante porque bibliotecas Rust de YAML evoluem; por exemplo, `serde_yml` encontra-se atualmente marcado como não mantido e recomenda migração para alternativas mantidas.

---

# 9. Pipeline de Validação

Cada documento passará por:

```text
Stage 1
YAML syntax

Stage 2
Safe YAML subset

Stage 3
JSON-compatible normalization

Stage 4
JSON Schema validation

Stage 5
Tarantula semantic validation

Stage 6
Security lint

Stage 7
Dependency resolution

Stage 8
IR compilation

Stage 9
Tests

Stage 10
Signing
```

Um documento só poderá ser publicado caso todas as etapas obrigatórias sejam aprovadas.

---

# 10. Namespaces das DSLs

Device Model:

```yaml
apiVersion: models.tarantula.io/v1alpha1
kind: DeviceModel
```

Policy:

```yaml
apiVersion: security.tarantula.io/v1alpha1
kind: SecurityPolicy
```

Pack:

```yaml
apiVersion: registry.tarantula.io/v1alpha1
kind: Pack
```

Fixture:

```yaml
apiVersion: testing.tarantula.io/v1alpha1
kind: DeviceFixture
```

---

# 11. Separação Entre API Version e Package Version

Não confundir:

```text
apiVersion
```

com:

```text
metadata.version
```

Exemplo:

```yaml
apiVersion: models.tarantula.io/v1alpha1

metadata:
  version: 3.4.1
```

`apiVersion` identifica versão da linguagem.

`metadata.version` identifica versão daquele Device Model.

---

# 12. Evolução da DSL

Estágios:

```text
v1alpha1
v1alpha2

v1beta1

v1
```

Regras:

```text
alpha:
breaking changes permitidos

beta:
forte tentativa de compatibilidade

v1:
compatibilidade garantida dentro da major
```

---

# 13. Strict Schema

Por padrão:

```text
unknown property = error
```

Isso previne:

```yaml
timout: 10s
```

ser silenciosamente ignorado quando o correto seria:

```yaml
timeout: 10s
```

---

# 14. Extension Point

Extensões deverão residir explicitamente:

```yaml
extensions:
  vendor.foo:
    ...
```

Nunca campos arbitrários na raiz.

---

# 15. Documento DeviceModel

Estrutura:

```yaml
apiVersion: models.tarantula.io/v1alpha1
kind: DeviceModel

metadata:
  ...

spec:
  identity:
    ...

  compatibility:
    ...

  capabilities:
    ...

  variables:
    ...

  transports:
    ...

  session:
    ...

  detection:
    ...

  workflows:
    ...

  parsers:
    ...

  normalization:
    ...

  secrets:
    ...

  semantic:
    ...

  limits:
    ...
```

---

# 16. Metadata

Exemplo:

```yaml
metadata:
  id: cisco-iosxe
  name: Cisco IOS XE

  version: 1.4.0

  vendor: cisco
  platform: iosxe

  description: >
    Device model for Cisco IOS XE platforms.

  license: Apache-2.0

  maintainers:
    - tarantula-network-team

  tags:
    - router
    - switch
    - enterprise

  maturity: stable
```

---

# 17. Model ID

Formato:

```text
[a-z0-9][a-z0-9-]{1,63}
```

Exemplo:

```text
cisco-iosxe
juniper-junos
fortinet-fortios
aruba-aoscx
mikrotik-routeros
```

IDs são estáveis.

Não incluem versão.

---

# 18. Semantic Versioning

Model versions:

```text
MAJOR.MINOR.PATCH
```

Exemplo:

```text
2.4.1
```

MAJOR:

mudança incompatível de comportamento.

MINOR:

capability ou suporte adicional compatível.

PATCH:

bugfix/parsing correction.

---

# 19. Maturity

```yaml
maturity: experimental
```

Valores:

```text
experimental
preview
stable
deprecated
```

---

# 20. Inheritance

Modelo poderá herdar de outro:

```yaml
spec:
  extends:
    model: cisco-ios
    version: "^3.0"
```

Exemplo:

```text
Cisco IOS
   │
   └── Cisco IOS XE
```

---

# 21. Herança Múltipla

Não será permitida inicialmente.

Errado:

```text
A
├── B
└── C
    ↓
    D
```

Evita problemas de resolução tipo diamond inheritance.

Modelo possui no máximo:

```text
1 parent
```

---

# 22. Composition

Funcionalidades reutilizáveis deverão usar:

```text
fragments
```

em vez de herança múltipla.

Exemplo:

```yaml
includes:
  - fragment: common/cisco-aaa
    version: "1.2.0"

  - fragment: common/cisco-terminal
    version: "1.0.3"
```

---

# 23. Dependency Lock

Durante build:

```text
model.yaml
  ↓
resolver
  ↓
pack.lock
```

Exemplo:

```yaml
dependencies:
  common/cisco-aaa:
    requested: "^1.2"
    resolved: "1.2.4"
    sha256: "..."
```

Agent nunca resolve dependência pela Internet.

---

# 24. Reproducible Build

Dado:

```text
same source
same dependencies
same compiler version
```

deveremos obter:

```text
same IR
same content hash
```

---

# 25. Compatibility

```yaml
spec:
  compatibility:
    os:
      families:
        - iosxe

      versions:
        min: "16.9"
        maxExclusive: "19.0"

    hardware:
      include:
        - "C9200*"
        - "C9300*"
        - "C9500*"
```

---

# 26. Version Comparison

Não tratar firmware como simples string lexicográfica.

Cada plataforma poderá definir:

```yaml
versioning:
  scheme: cisco_ios
```

Outros:

```text
semver
numeric
vendor
opaque
```

---

# 27. Capabilities

Exemplo:

```yaml
capabilities:
  backup:
    configuration: true

  inventory: true

  runtimeState:
    interfaces: true
    routing: true
    bgp: true

  automation:
    commands: true
    configurationPush: true
    restore: true
    firmwareUpgrade: false
```

---

# 28. Capabilities São Verificadas

O compilador verificará se:

```yaml
restore: true
```

possui realmente:

```text
workflow.restore
```

Caso contrário:

```text
COMPILE ERROR
```

---

# 29. Variables

Modelo pode declarar parâmetros não secretos.

```yaml
variables:
  config_command:
    type: string
    default: show running-config

  command_timeout:
    type: duration
    default: 30s
```

Tipos iniciais:

```text
string
integer
number
boolean
duration
enum
string_list
integer_list
```

---

# 30. Secrets Não São Variables

Não permitir:

```yaml
variables:
  password:
    default: cisco123
```

Secrets vêm do:

```text
Credential Resolver
```

---

# 31. Runtime Context

Modelo poderá acessar somente namespaces conhecidos:

```text
asset.*
facts.*
variables.*
session.*
credentials.*
job.*
```

Credenciais somente em steps explicitamente autorizados.

---

# 32. Template Syntax

Interpolação simples:

```text
{{ asset.hostname }}
{{ variables.vrf }}
```

Não haverá:

```text
functions
loops
eval
method calls
file access
environment variables
```

---

# 33. Template Compiler

Templates serão compilados para uma AST:

```text
Literal
VariableReference
```

Nunca serão executados por um template engine genérico capaz de executar código.

---

# 34. Transports

Exemplo:

```yaml
transports:
  preferred:
    - ssh

  fallback:
    - https

  ssh:
    port: 22

    connectTimeout: 10s

    hostKeyPolicy: strict

    authentication:
      - publickey
      - password

  https:
    port: 443
    verifyTls: true
```

---

# 35. Transport Types

Roadmap:

```text
ssh
https
netconf
restconf
gnmi
sftp
scp
telnet
```

Telnet deverá ser:

```text
explicitly enabled
insecure capability
warning
```

---

# 36. Connection Security

Modelo não poderá definir:

```yaml
hostKeyPolicy: accept-any
```

sem ser classificado pelo compilador como insecure.

Admin deverá autorizar modelos inseguros explicitamente.

---

# 37. Session Configuration

Exemplo:

```yaml
session:
  lineEnding: "\n"

  prompt:
    regex: '(?m)^[A-Za-z0-9._()-]+[>#]\s*$'

  privilegedPrompt:
    regex: '(?m)^[A-Za-z0-9._()-]+#\s*$'

  encoding: utf-8

  timeout:
    idle: 15s
    command: 30s
```

---

# 38. Regex Dialect

Tarantula definirá um único **Portable Regex Dialect**.

Primeira implementação deverá ser compatível com o crate Rust `regex`.

Essa engine não suporta look-around nem backreferences, mas em troca fornece comportamento de matching com complexidade linear em relação à entrada para uma expressão compilada, propriedade interessante quando modelos podem processar output não confiável vindo de equipamentos.

---

# 39. Regex Proibida

Portanto não aceitar:

```text
(?=...)
(?<=...)
\1
\2
```

Model Studio deverá informar isso imediatamente.

---

# 40. Regex Limits

Também serão limitados:

```text
pattern length
compiled automaton size
capture count
input length
```

Mesmo uma engine segura precisa de resource limits.

---

# 41. Login Banner

Um equipamento pode enviar:

```text
MOTD
legal banner
ANSI control codes
CRLF
prompt
```

antes do primeiro comando.

O Session Engine deve preservar isso durante detecção e simulation fixtures.

Oxidized chegou à mesma necessidade prática em seu sistema de simulação: fixtures incluem prompt inicial, respostas a comandos, carriage returns e sequências de controle, justamente porque esses detalhes influenciam o comportamento real dos drivers.

---

# 42. Session Initialization

Exemplo:

```yaml
session:
  initialize:
    - command:
        text: terminal length 0
        timeout: 10s

    - command:
        text: terminal width 511
```

---

# 43. Privilege Escalation

```yaml
session:
  privilege:
    detect:
      promptRegex: '>$'

    enter:
      - send:
          text: enable

      - expect:
          regex: '(?i)password:\s*$'

      - sendSecret:
          source: credentials.enable_secret

    success:
      promptRegex: '#$'
```

---

# 44. sendSecret

É diferente de:

```text
send
```

`sendSecret`:

- não entra em logs;
- não aparece em traces;
- não entra em fixtures automaticamente;
- não entra em transcript normal;
- buffer é zeroizado;
- só aceita Credential Reference.

---

# 45. Paging

```yaml
session:
  paging:
    strategy: disable

    disable:
      - command:
          text: terminal length 0
```

Alternativa:

```yaml
paging:
  strategy: interactive

  morePrompt:
    regex: '--More--'

  continue:
    send: " "
```

---

# 46. Session Cleanup

```yaml
session:
  cleanup:
    - command:
        text: exit
        ignoreErrors: true
```

Cleanup possui timeout próprio.

---

# 47. Detection

Auto-detection deverá ser explicitamente read-only.

Exemplo:

```yaml
detection:
  priority: 100

  probes:
    - banner:
        regex: 'Cisco IOS XE'

    - command:
        text: show version
        parser: detect_version

  match:
    all:
      - fact:
          path: detected.vendor
          op: eq
          value: cisco

      - fact:
          path: detected.os
          op: eq
          value: iosxe
```

---

# 48. Detection Probe Safety

Detection só permite commands marcados:

```text
READ_ONLY
```

Não será permitido usar:

```text
configure terminal
write
reload
```

para identificar plataforma.

---

# 49. Confidence Score

Detecção poderá produzir:

```text
0.0 – 1.0
```

Exemplo:

```text
banner matched Cisco       +0.3
show version IOS XE        +0.5
hardware family matched    +0.2
                         -------
                           1.0
```

---

# 50. Ambiguous Detection

Caso:

```text
IOS model     0.82
IOS-XE model  0.84
```

e threshold/difference seja pequeno:

```text
MODEL_DETECTION_AMBIGUOUS
```

Não selecionar silenciosamente.

---

# 51. Workflows

Workflows principais:

```yaml
workflows:
  backup: ...
  inventory: ...
  state: ...
  execute: ...
  push: ...
  restore: ...
```

---

# 52. Workflow Structure

```yaml
workflows:
  backup:
    risk: read_only

    steps:
      - command:
          id: running_config
          text: show running-config

      - collect:
          from: running_config.stdout
          as: configuration.raw
```

---

# 53. Step IDs

Todo step com output reutilizável deve possuir:

```yaml
id: running_config
```

Formato estável dentro do workflow.

---

# 54. Step Types

Primeiro conjunto:

```text
command
request
expect
send
sendSecret
collect
parse
setFact
assert
wait
emit
```

Não teremos inicialmente:

```text
while
goto
recursive workflow
shell
exec
script
```

---

# 55. Conditional Execution

Não usaremos uma linguagem textual tipo:

```text
facts.os == "ios" && version > 15
```

na primeira versão.

Utilizaremos predicate AST declarativa.

Exemplo:

```yaml
when:
  all:
    - fact:
        path: inventory.stack_members
        op: gt
        value: 1

    - fact:
        path: capabilities.stacking
        op: eq
        value: true
```

---

# 56. Predicate Operators

Iniciais:

```text
eq
neq
gt
gte
lt
lte
in
not_in
contains
starts_with
ends_with
matches
exists
missing
```

Composition:

```text
all
any
not
```

---

# 57. Determinismo

Não haverá:

```text
current random number
filesystem data
network call externo
process environment
system command
```

dentro de uma condição.

---

# 58. Command Step

```yaml
- command:
    id: version
    text: show version

    timeout: 20s

    expectPrompt: true

    outputLimit: 5MiB
```

---

# 59. Command Risk Classification

Cada comando terá risco derivado do workflow.

Pode ser sobrescrito de forma mais restritiva:

```yaml
risk: high_write
```

Nunca menos restritivo que o workflow.

---

# 60. Workflow Risk Classes

```text
read_only
low_write
high_write
destructive
```

Correspondem ao modelo de execução do SDD-002.

---

# 61. Arbitrary Command Execution

`execute` interativo não utilizará commands arbitrários definidos pelo Model Pack como trusted automaticamente.

O Model define:

```text
transport/session behavior
```

Command Guard define:

```text
authorization
```

São responsabilidades diferentes.

---

# 62. HTTP Request Step

Para equipamento API-based:

```yaml
- request:
    id: get_config

    transport: https

    method: GET
    path: /api/v2/config

    headers:
      Accept: application/json

    auth:
      from: credentials.api

    timeout: 30s
```

---

# 63. URL Restrictions

Device Model não poderá fazer:

```text
request arbitrary Internet URL
```

Por padrão todo request deve usar:

```text
device management endpoint
```

Isso reduz SSRF.

---

# 64. External Endpoints

Se futuramente um modelo realmente necessitar:

```text
cloud vendor API
```

deverá declarar capability específica:

```yaml
networkAccess:
  external:
    - api.vendor.example
```

e administrador deverá aprovar.

---

# 65. Collect

Exemplo:

```yaml
- collect:
    from: running_config.stdout
    as: configuration.raw

    mediaType: text/plain
```

---

# 66. Artifact Semantics

Destinos possíveis:

```text
configuration.raw
configuration.sanitized
inventory.raw
state.raw
command.output
```

O runtime traduz para Artifact Types do SDD-003.

---

# 67. Parsers

Parsers são declarativos.

Exemplo:

```yaml
parsers:
  detect_version:
    type: regex

    input: text

    captures:
      vendor:
        regex: 'Cisco'

      os_version:
        regex: 'Version\s+(?P<value>[0-9A-Za-z.()]+)'
```

---

# 68. Parser Types

Roadmap inicial:

```text
regex
line
key_value
table
json
xml
```

Futuro:

```text
textfsm-compatible
ttp-compatible
wasm
```

---

# 69. JSON Parser

```yaml
type: json

extract:
  hostname:
    pointer: /system/hostname

  serial:
    pointer: /hardware/serial
```

Preferir JSON Pointer ou query language bem definida.

---

# 70. XML Parser

```yaml
type: xml

namespaces:
  nc: urn:ietf:params:xml:ns:netconf:base:1.0

extract:
  hostname:
    xpath: /system/hostname
```

XPath suportado deverá ser subset documentado.

---

# 71. Table Parser

Exemplo conceitual:

```yaml
type: table

header:
  regex: '^Interface\s+Status\s+Protocol'

columns:
  - name: interface
    type: string

  - name: status
    type: string

  - name: protocol
    type: string
```

---

# 72. Fact Types

Facts produzidos devem possuir tipo conhecido.

```text
string
integer
number
boolean
ip
cidr
mac
duration
datetime
version
string_list
object
object_list
```

---

# 73. Fact Namespace

Exemplo:

```text
inventory.hostname
inventory.serial
inventory.model
inventory.os_version

state.bgp.peers
state.interfaces

capabilities.netconf
```

---

# 74. setFact

```yaml
- setFact:
    path: inventory.vendor
    value: cisco
```

Ou vindo de parser:

```yaml
- parse:
    parser: show_version
    from: version.stdout
    target: inventory
```

---

# 75. Fact Schema

Facts padronizados terão schemas globais.

Exemplo:

```text
inventory.hostname
```

deve ser string.

Modelo não poderá produzir:

```text
integer
```

para esse path.

---

# 76. Vendor-Specific Facts

Namespace:

```text
vendor.cisco.*
```

Exemplo:

```text
vendor.cisco.license.smart_state
```

---

# 77. Normalization

Backup poderá conter ruído.

Exemplo:

```yaml
normalization:
  configuration:
    pipeline:
      - removeLines:
          matching: '^Building configuration'

      - removeLines:
          matching: '^! Last configuration change'

      - replace:
          regex: '^ntp clock-period .*'
          with: 'ntp clock-period <VOLATILE>'
```

---

# 78. Raw Nunca É Destruído

Pipeline:

```text
RAW
 │
 ├── encrypted raw artifact
 │
 ▼
Normalization
 │
 ▼
Normalized representation
```

Normalização nunca sobrescreve raw.

---

# 79. Ordem de Normalização

Steps são executados na ordem definida.

Isso faz parte do comportamento versionado do modelo.

---

# 80. Hashes

Poderemos calcular:

```text
raw_hash
normalized_hash
sanitized_hash
```

Cada um possui significado diferente.

---

# 81. Secret Redaction

Exemplo:

```yaml
secrets:
  rules:
    - id: snmp-community

      match:
        regex: '(?m)^(snmp-server community)\s+\S+'

      replace:
        template: '${1} <REDACTED>'

      classification: credential
```

---

# 82. Captures em Replacement

Para replacements seguros usaremos sintaxe própria limitada.

Não disponibilizar template engine completa.

---

# 83. Secret Classification

```text
password
api_token
community
private_key
pre_shared_key
certificate_private_material
authentication_hash
credential
```

---

# 84. Mask versus Remove

Políticas:

```text
mask
remove
hash
```

Default:

```text
mask
```

---

# 85. Secret Fingerprint

Quando necessário detectar reutilização sem armazenar segredo:

```text
HMAC-SHA256(
    tenant_detection_key,
    normalized_secret
)
```

Não usar hash simples de secrets de baixa entropia.

---

# 86. Semantic Configuration Model

Grande diferencial do Tarantula.

Text configuration:

```text
interface GigabitEthernet0/1
 switchport access vlan 10
```

poderá virar:

```json
{
  "kind": "interface",
  "id": "GigabitEthernet0/1",
  "properties": {
    "mode": "access",
    "access_vlan": 10
  }
}
```

---

# 87. Semantic Extractors

Exemplo:

```yaml
semantic:
  extractors:
    - id: interfaces

      object:
        kind: interface

      start:
        regex: '^interface\s+(?P<name>\S+)'

      properties:
        description:
          regex: '^\s+description\s+(?P<value>.+)$'

        access_vlan:
          regex: '^\s+switchport access vlan\s+(?P<value>\d+)$'
          type: integer
```

---

# 88. Canonical Object ID

Semantic objects deverão possuir identidade estável:

```text
interface:GigabitEthernet0/1
```

Isso permite Semantic Diff.

---

# 89. Semantic Diff

Em vez de:

```text
line 300 changed
```

podemos produzir:

```text
Object:
interface:GigabitEthernet0/1

Property:
access_vlan

Old:
10

New:
200
```

---

# 90. Semantic Categories

Core inicial:

```text
interface
vlan
vrf
route
bgp_neighbor
ospf_process
acl
aaa
user
ntp_server
dns_server
snmp
logging
management_service
```

Modelo poderá adicionar vendor-specific objects.

---

# 91. Model Action Definitions

Device Models poderão expor ações reutilizáveis:

```yaml
actions:
  save_configuration:
    risk: low_write

    workflow:
      ...

  enable_ssh_v2:
    risk: high_write

    parameters: ...
```

---

# 92. Policy Não Deve Conter Commands Arbitrários

Policy deverá apontar para uma ação:

```yaml
remediation:
  actionRef:
    action: enable_ssh_v2
```

em vez de:

```yaml
remediation:
  command: configure terminal...
```

Isso separa:

```text
Security intent
```

de:

```text
vendor-specific execution
```

---

# 93. Restore Workflow

Exemplo resumido:

```yaml
workflows:
  restore:
    risk: high_write

    requires:
      approval: true
      freshBackup: true

    steps:
      - ...
```

O runtime do SDD-002 ainda impõe:

```text
authorization
lease
fencing
reconciliation
```

independentemente do model.

---

# 94. Model Limits

```yaml
limits:
  commandOutput: 20MiB

  configuration: 100MiB

  lineLength: 1MiB

  commandsPerJob: 100

  sessionDuration: 10m
```

Modelo só pode diminuir certos limites globais, não elevá-los sem autorização administrativa.

---

# 95. Device Simulation

O Tarantula terá fixture-based device simulation.

A ideia parte de uma prática comprovadamente útil no Oxidized: registrar prompt e outputs reais em YAML para testar modelos e reduzir regressões sem exigir acesso permanente a todo hardware suportado.

---

# 96. DeviceFixture

Exemplo:

```yaml
apiVersion: testing.tarantula.io/v1alpha1
kind: DeviceFixture

metadata:
  name: c9300-iosxe-17-09

spec:
  model:
    id: cisco-iosxe
    version: 1.4.0

  device:
    vendor: cisco
    model: C9300-48P
    osVersion: 17.9.4

  transport: ssh

  initial:
    output: |
      router-core-01#

  exchanges:
    - expect:
        input: "terminal length 0\n"

      respond:
        output: |
          router-core-01#

    - expect:
        input: "show version\n"

      respond:
        fixture: show-version.txt

    - expect:
        input: "show running-config\n"

      respond:
        fixture: running-config.txt
```

---

# 97. Binary Fidelity

Fixtures precisam preservar quando relevante:

```text
CR
LF
CRLF
ANSI escape sequence
spaces
tabs
nulls
prompt boundaries
```

Portanto payloads poderão existir como arquivos binários/escaped fora do YAML.

---

# 98. Fixture Sanitization

Antes de uma fixture pública:

```text
passwords
SNMP communities
PSKs
public IPs
serial numbers
customer names
hostnames
```

deverão ser sanitizados.

A documentação do Oxidized também alerta especificamente para remover informações como passwords, IPs e serial numbers antes da publicação de simulations.

---

# 99. Model Test

Exemplo:

```yaml
apiVersion: testing.tarantula.io/v1alpha1
kind: ModelTest

metadata:
  name: iosxe-basic-backup

spec:
  fixture: c9300-iosxe-17-09

  run:
    workflow: backup

  expect:
    status: success

    facts:
      inventory.vendor: cisco
      inventory.model: C9300-48P

    artifact:
      configuration:
        contains:
          - hostname router-core-01

        excludes:
          - Building configuration
```

---

# 100. Golden Tests

Semantic parser poderá comparar contra:

```text
expected-semantic.json
```

Mudança inesperada:

```text
TEST FAILURE
```

---

# 101. Security Tests de Model

Todo Model Pack deverá passar automaticamente:

```text
no embedded credentials
no prohibited workflow
no external undeclared URL
no unsupported regex
no unbounded output
no dangerous detection command
no dependency cycle
```

---

# 102. TSP — Security Policy DSL

Documento:

```yaml
apiVersion: security.tarantula.io/v1alpha1
kind: SecurityPolicy
```

Estrutura:

```yaml
metadata:
  ...

spec:
  targets:
    ...

  inputs:
    ...

  condition:
    ...

  evidence:
    ...

  finding:
    ...

  remediation:
    ...
```

---

# 103. Policy Metadata

Exemplo:

```yaml
metadata:
  id: NET-SSH-001

  title: SSH version 2 must be enabled

  version: 1.2.0

  description: >
    Network devices must use SSH version 2.

  severity: high

  category:
    - management
    - cryptography

  tags:
    - ssh
    - hardening

  maturity: stable
```

---

# 104. Policy IDs

Recomendação:

```text
<DOMAIN>-<CATEGORY>-<NUMBER>
```

Exemplos:

```text
NET-SSH-001
NET-SNMP-004
NET-AAA-008
CIS-IOSXE-005
ORG-PCI-022
```

---

# 105. Policy References

```yaml
references:
  - framework: CIS
    control: "..."

  - framework: NIST
    control: "..."

  - url: https://vendor.example/...
```

Referência não influencia avaliação diretamente.

---

# 106. Severity

Padronizada:

```text
info
low
medium
high
critical
```

---

# 107. Severity e Risk Score São Diferentes

Severity:

```text
intrinsic impact
```

Risk Score:

```text
severity
× asset criticality
× exposure
× context
```

Policy define severity.

Risk Engine calcula score contextual.

---

# 108. Policy Target

Exemplo:

```yaml
targets:
  all:
    - asset:
        vendor:
          in:
            - cisco

    - asset:
        platform:
          in:
            - ios
            - iosxe
```

---

# 109. Target Attributes

Possíveis:

```text
vendor
platform
model
firmware
os_version
role
criticality
environment
site
tag
capability
custom_field
```

---

# 110. Target Negation

```yaml
targets:
  all:
    - asset:
        vendor:
          eq: cisco

    - not:
        asset:
          tag:
            contains: lab-exception
```

---

# 111. Policy Inputs

Política declara explicitamente os dados necessários.

```yaml
inputs:
  - configuration.normalized
```

Ou:

```yaml
inputs:
  - semantic.interfaces
  - facts.inventory
  - state.bgp
```

---

# 112. Benefício dos Inputs Explícitos

Antes de avaliar, engine sabe se possui dados suficientes.

Resultado pode ser:

```text
NOT_APPLICABLE
INSUFFICIENT_DATA
```

em vez de falso `PASS`.

---

# 113. Evaluation Status

```text
PASS
FAIL
NOT_APPLICABLE
INSUFFICIENT_DATA
ERROR
```

Nunca interpretar falta de informação automaticamente como sucesso.

---

# 114. Config Text Policy

Exemplo simples:

```yaml
spec:
  targets:
    asset:
      platform:
        in:
          - ios
          - iosxe

  inputs:
    - configuration.normalized

  condition:
    require:
      source: configuration.normalized
      matches: '(?m)^ip ssh version 2$'
```

---

# 115. Forbid Rule

```yaml
condition:
  forbid:
    source: configuration.normalized
    matches: '(?m)^\s*transport input .*telnet'
```

---

# 116. Structured Predicate Form

Forma canonical:

```yaml
condition:
  fact:
    path: semantic.management.ssh.version
    op: eq
    value: 2
```

Preferível quando Semantic Model estiver disponível.

---

# 117. Composition

```yaml
condition:
  all:
    - fact:
        path: semantic.management.ssh.enabled
        op: eq
        value: true

    - fact:
        path: semantic.management.ssh.version
        op: eq
        value: 2
```

---

# 118. Any

```yaml
condition:
  any:
    - fact:
        path: semantic.auth.tacacs.enabled
        op: eq
        value: true

    - fact:
        path: semantic.auth.radius.enabled
        op: eq
        value: true
```

---

# 119. Not

```yaml
condition:
  not:
    fact:
      path: semantic.services.telnet.enabled
      op: eq
      value: true
```

---

# 120. Quantifiers

Para arrays/objects:

```yaml
condition:
  every:
    select: semantic.interfaces[*]

    where:
      fact:
        path: type
        op: eq
        value: access

    assert:
      fact:
        path: port_security.enabled
        op: eq
        value: true
```

---

# 121. Existential Rule

```yaml
condition:
  exists:
    select: semantic.ntp.servers[*]

    where:
      fact:
        path: address
        op: in_cidr
        value: 10.0.0.0/8
```

---

# 122. Quantifier Set

Primeira versão:

```text
exists
none
every
count
```

---

# 123. Count

```yaml
condition:
  count:
    select: semantic.ntp.servers[*]

    assert:
      gte: 2
```

---

# 124. Typed Operators

Adicionar:

```text
in_cidr
is_private_ip
version_lt
version_lte
version_gt
version_gte
```

em vez de exigir regex para tudo.

---

# 125. Regex Deve Ser Último Recurso

Preferir:

```yaml
op: version_gte
value: "17.9"
```

a:

```yaml
matches: '^17\.(9|1[0-9])...'
```

Typed operators produzem menos erros.

---

# 126. Config Line Selection

Para casos não semanticamente parseados:

```yaml
select:
  source: configuration.normalized

  lines:
    matching: '^interface\s+'
```

---

# 127. Block Selection

Exemplo:

```yaml
select:
  source: configuration.normalized

  blocks:
    start: '^line vty'
    end: '^!'
```

Depois:

```yaml
assert:
  contains:
    regex: 'transport input ssh'
```

---

# 128. Evidence

Policy precisa declarar evidência segura.

```yaml
evidence:
  capture:
    source: configuration.normalized

    matching:
      regex: '^line vty.*'

    contextLines:
      before: 0
      after: 5

    redactSecrets: true
```

---

# 129. Evidence Limits

Limitar:

```text
max lines
max bytes
max occurrences
```

Finding nunca deve carregar megabytes de config.

---

# 130. Finding Definition

```yaml
finding:
  title: Telnet management access is enabled

  summary: >
    The device allows insecure Telnet management access.

  object:
    from: match.object_id

  fingerprint:
    fields:
      - policy.id
      - asset.id
      - match.object_id
```

---

# 131. Stable Finding Fingerprint

É essencial que:

```text
same problem tomorrow
```

continue sendo:

```text
same Finding
```

e não crie milhares de findings.

---

# 132. Finding Lifecycle

```text
first evaluation FAIL
      ↓
OPEN

next evaluation FAIL
      ↓
existing finding updated

next evaluation PASS
      ↓
REMEDIATED
```

---

# 133. Policy Exceptions

Exceções **não serão embutidas no YAML oficial**.

São dados administrativos no banco:

```text
Policy
+
Target
+
Reason
+
Approver
+
Expiry
```

Conforme SDD-003.

---

# 134. Suppression

Policy pode permitir ou proibir exception:

```yaml
governance:
  allowException: true

  maxExceptionDuration: 90d
```

Policy oficial pode sugerir essa regra, mas organização pode impor policy superior.

---

# 135. Remediation Guidance

```yaml
remediation:
  guidance: >
    Disable Telnet and permit SSH-only access
    on management lines.
```

---

# 136. Automated Remediation

```yaml
remediation:
  mode: action

  actionRef:
    modelCapability: disable_telnet

  approval:
    required: true
```

---

# 137. Nenhuma Policy Executa Automaticamente

Fluxo:

```text
Policy FAIL
   ↓
Finding
   ↓
Remediation suggestion
   ↓
Change Request
   ↓
Approval
   ↓
Device Model Action
   ↓
Execution Fabric
```

---

# 138. Parameter Mapping

Policy pode fornecer parâmetros:

```yaml
actionRef:
  action: configure_ntp

  parameters:
    servers:
      from: organization.security.ntp_servers
```

Mas origem deve ser schema-validada.

---

# 139. Policy Scope

Classes:

```text
configuration
runtime
inventory
vulnerability
lifecycle
change
platform
```

---

# 140. Runtime Policy

Exemplo:

```yaml
metadata:
  id: NET-BGP-004
  severity: high

spec:
  inputs:
    - state.bgp

  condition:
    every:
      select: state.bgp.peers[*]

      assert:
        fact:
          path: state
          op: eq
          value: established
```

---

# 141. Inventory Policy

Exemplo:

```yaml
condition:
  fact:
    path: inventory.power_supplies.count
    op: gte
    value: 2
```

Para core switches.

---

# 142. Lifecycle Policy

```yaml
condition:
  fact:
    path: lifecycle.end_of_security_support
    op: date_gt
    valueFrom: now
```

A noção de `now` existe no Policy Runtime, não em Device Model execution.

---

# 143. Policy Time Context

Policies podem receber contexto determinístico:

```text
evaluation.timestamp
```

e não acesso irrestrito ao relógio durante cada subexpressão.

---

# 144. Change Policy

Exemplo:

```yaml
inputs:
  - change.semantic

condition:
  forbid:
    change:
      category: aaa
      authorized: false
```

---

# 145. Compliance Framework Mapping

Uma policy poderá mapear múltiplos controles:

```yaml
controls:
  - framework: CIS
    control: "4.2.1"

  - framework: INTERNAL
    control: NET-001

  - framework: ISO27001
    control: A.8.20
```

Isso permite um único teste alimentar diversos relatórios.

---

# 146. Policy Parameterization

Exemplo:

```yaml
parameters:
  required_ntp_servers:
    type: string_list
    required: true
```

Assignment:

```yaml
parameters:
  required_ntp_servers:
    - 10.10.1.10
    - 10.10.1.11
```

---

# 147. Policy Defaults

Defaults podem existir apenas para valores não sensíveis.

---

# 148. Organizational Baseline

Policy Pack oficial:

```text
Tarantula Cisco Baseline
```

pode ser combinado com:

```text
Customer Corporate Baseline
```

---

# 149. Policy Precedence

Políticas não “sobrescrevem” silenciosamente outras policies.

Cada regra possui identidade própria.

Se organização deseja substituir regra oficial:

```text
disable assignment
+
enable custom rule
```

Auditable.

---

# 150. Policy Packs

Estrutura:

```text
packs/
  cis-cisco-iosxe/
    pack.yaml

    policies/
      ssh-version.yaml
      no-telnet.yaml
      ntp.yaml
      aaa.yaml

    tests/
      ...

    README.md
```

---

# 151. Device Model Pack

```text
packs/
  cisco-iosxe/
    pack.yaml

    models/
      device.yaml

    fragments/
      aaa.yaml

    parsers/
      ...

    tests/
      model-tests.yaml

    fixtures/
      c9300-17.9/
        transcript.yaml
        show-version.bin
        running-config.txt

    README.md
```

---

# 152. Pack Manifest

```yaml
apiVersion: registry.tarantula.io/v1alpha1
kind: Pack

metadata:
  id: tarantula/cisco-iosxe
  version: 1.4.0

  type: device-model

  publisher:
    id: tarantula

spec:
  compatibility:
    minimumAgentVersion: 1.3.0

  contents:
    - models/device.yaml

  dependencies: []

  releaseChannel: stable
```

---

# 153. Pack Lock

Build gera:

```text
pack.lock
```

contendo:

```text
source hashes
dependency hashes
compiler version
schema versions
```

---

# 154. Pack Build

CLI:

```bash
tarantula-model build .
```

Pipeline:

```text
parse
validate
lint
resolve
compile
test
package
hash
```

---

# 155. Pack Artifact

Sugestão:

```text
.tarpack
```

Formato internamente:

```text
tar + zstd
```

Conteúdo:

```text
manifest.yaml
pack.lock

source/
compiled/

tests/results.json

checksums.json
signature.json
```

---

# 156. Tarantula IR

Dois tipos:

```text
DeviceModelIR
PolicyIR
```

Serialização:

```text
Protocol Buffers
```

ou formato binário equivalente versionado.

Como o projeto já usa Protobuf no Execution Fabric, Protobuf é a recomendação inicial.

---

# 157. IR Não É API de Autoria

Não documentaremos usuários escrevendo:

```text
DeviceModelIR protobuf
```

diretamente.

API pública:

```text
YAML DSL
```

IR é contrato interno.

---

# 158. IR Compiler

Crate:

```text
tarantula-dsl
```

possível estrutura:

```text
tarantula-dsl-parser
tarantula-dsl-schema
tarantula-dsl-semantic
tarantula-model-compiler
tarantula-policy-compiler
tarantula-ir
tarantula-pack
```

---

# 159. Compilation Errors

Erro deve incluir:

```text
code
filename
line
column
JSON/YAML path
message
suggestion
```

Exemplo:

```text
TDM1042
models/device.yaml:87:9

workflows.restore.steps[2].command

Command "reload" is classified as destructive,
but workflow risk is "low_write".

Suggested fix:
Set workflow risk to destructive.
```

---

# 160. Model Studio

Interface Web deverá utilizar exatamente o mesmo compilador/validator.

Fluxo:

```text
Editor
 ↓
Validate
 ↓
Schema diagnostics
 ↓
Semantic diagnostics
 ↓
Fixture simulation
 ↓
Test results
 ↓
Publish
```

Não criar regras de validação duplicadas em JavaScript.

---

# 161. Language Server

Grande diferencial para comunidade:

```text
tarantula-language-server
```

Recursos:

```text
validation
autocomplete
hover documentation
go-to-definition
dependency resolution
schema help
regex diagnostics
```

VS Code extension pode ser construída sobre ele.

---

# 162. JSON Schema Distribution

Publicar schemas em caminhos estáveis:

```text
schemas/
  models/
    v1alpha1.json

  security/
    v1alpha1.json

  registry/
    v1alpha1.json

  testing/
    v1alpha1.json
```

Editores poderão utilizar autocomplete.

---

# 163. Validation Rust

Há atualmente suporte ativo no ecossistema Rust para validação JSON Schema Draft 2020-12; o crate `jsonschema`, por exemplo, possui módulo específico para esse draft.

A biblioteca, porém, deverá ser encapsulada pela camada:

```text
tarantula-dsl-schema
```

---

# 164. Lint Levels

```text
error
warning
info
```

`error`:

build falha.

`warning`:

build passa, mas stable publication pode impedir dependendo da regra.

---

# 165. Lint Examples

```text
command has no timeout

regex too broad

workflow claims capability but lacks test

deprecated field

fixture does not cover privilege flow

policy uses text regex although semantic fact exists

policy has remediation but no reference action

model enables Telnet fallback
```

---

# 166. Maturity Gate

Para publicar:

```text
experimental
```

exigir:

```text
schema validation
basic tests
```

Para:

```text
stable
```

exigir:

```text
schema validation
semantic validation
security lint
fixtures
all workflow tests
compatibility tests
signed publisher
minimum coverage
```

---

# 167. Model Coverage

Podemos calcular:

```text
workflow coverage
parser coverage
fixture coverage
platform coverage
```

Exemplo:

```text
Backup             100%
Inventory           92%
Semantic Extractor  74%
Restore               0%
```

Isso aparece no Model Registry.

---

# 168. Policy Test

Exemplo:

```yaml
apiVersion: testing.tarantula.io/v1alpha1
kind: PolicyTest

metadata:
  name: telnet-detected

spec:
  policy: NET-TELNET-001

  input:
    configuration:
      fixture: telnet-enabled.cfg

  expect:
    status: FAIL

    finding:
      severity: critical
```

---

# 169. Negative Policy Test

```yaml
metadata:
  name: ssh-only-passes

spec:
  policy: NET-TELNET-001

  input:
    configuration:
      fixture: ssh-only.cfg

  expect:
    status: PASS
```

Todo stable policy deverá possuir:

```text
at least one PASS
at least one FAIL
```

---

# 170. Insufficient Data Test

Obrigatório para policies que dependem de runtime state.

```text
input missing
↓
INSUFFICIENT_DATA
```

e não:

```text
PASS
```

---

# 171. Property-Based Testing

Parser crítico poderá ser submetido a:

```text
fuzzing
property tests
malformed output
large output
unicode
ANSI
unexpected prompt
```

Especialmente no runtime Rust.

---

# 172. Security Fuzzing

Inputs não confiáveis:

```text
Device outputs
YAML files
Model packs
Policy packs
Artifacts
```

deverão possuir fuzz targets quando apropriado.

---

# 173. No Arbitrary Shell

TDM não terá step:

```yaml
shell:
  command: ...
```

em nenhuma edição padrão.

---

# 174. No Python/Ruby/JavaScript

Também proibido:

```yaml
script: |
  import os
```

Plugins avançados usarão sandbox formal.

---

# 175. WASM Extension Model

Futuro:

```yaml
parser:
  type: wasm

  module: parser.wasm

  capabilities:
    - read_input
    - emit_facts
```

Sem automaticamente:

```text
filesystem
network
process
environment
credentials
```

---

# 176. WASM Capability Security

Capability deve ser explicitamente concedida pelo Pack Manifest e aprovada pelo registry/admin.

---

# 177. WASM Fuel

Runtime deverá limitar:

```text
CPU/fuel
memory
execution time
output size
```

Plugin travado não pode derrubar Agent.

---

# 178. Publisher Trust

Model Pack terá:

```text
publisher identity
signing key
signature
```

Trust classes:

```text
Tarantula Official
Verified Vendor
Organization
Community
Unsigned
```

---

# 179. Unsigned Packs

Sugestão:

```text
Community Edition:
allowed if administrator explicitly enables

Enterprise:
policy configurable

Official channel:
never unsigned
```

---

# 180. Agent Trust Policy

Exemplo:

```yaml
modelTrust:
  acceptedPublishers:
    - tarantula
    - organization:acme

  allowCommunity: false

  allowUnsigned: false
```

---

# 181. Signature

Assinar:

```text
canonical manifest
+
content hashes
+
dependency lock
```

e não o ZIP/TAR bruto dependente de detalhes de packaging.

---

# 182. Registry Metadata

Para distribuição segura de updates, o Registry poderá adotar princípios do TUF: separar root trust, target metadata, snapshots e timestamps, com hashes e tamanhos dos artifacts e possibilidade de delegação de confiança.

Não precisamos implementar TUF integralmente no MVP, mas a arquitetura deverá ser compatível.

---

# 183. Registry Channels

```text
stable
beta
experimental
community
custom
```

---

# 184. Dependency Confusion Protection

Dependência sempre incluirá namespace.

Exemplo:

```text
tarantula/common-cisco
acme/cisco-custom
```

Nunca resolver somente:

```text
common-cisco
```

globalmente.

---

# 185. Registry Resolution

Ordem explícita:

```text
organization private registry
official registry
approved mirrors
```

Nunca buscar automaticamente registry desconhecido.

---

# 186. Offline Registry

Enterprise deverá permitir:

```text
air-gapped registry mirror
```

Model Packs podem ser importados:

```text
.tarpack
```

e verificados offline.

---

# 187. Revocation

Registry poderá marcar pack:

```text
revoked
```

por:

- vulnerabilidade;
- comportamento perigoso;
- assinatura comprometida;
- parsing defect crítico.

Agents não devem iniciar novos Jobs usando versão revogada.

---

# 188. Existing Running Job

Se Pack for revogado durante um Job read-only:

policy configurável.

Para write:

```text
abort at safe checkpoint
```

por padrão.

---

# 189. Device Model Selection

Asset poderá usar:

```text
automatic
```

ou:

```text
pinned
```

Exemplo:

```text
cisco-iosxe@1.4.0
```

---

# 190. Auto Upgrade

Modelo:

```text
1.4.0 → 1.4.1
```

pode ser auto-updated conforme policy.

Major update:

```text
1.x → 2.x
```

não automaticamente por padrão.

---

# 191. Canary Model Deployment

Enterprise:

```text
Model 2.0
   ↓
5 devices
   ↓
100 devices
   ↓
10%
   ↓
100%
```

Monitorando:

```text
backup failure
parser errors
config hash anomalies
session errors
```

---

# 192. Model Regression Protection

Caso nova versão faça:

```text
95% da fleet "mudar"
```

sem mudança real conhecida:

```text
AUTO HALT ROLLOUT
```

Possível causa:

normalization/parsing regression.

Esse será um excelente diferencial operacional.

---

# 193. Semantic Schema Version

Objetos semânticos também possuem versão.

Exemplo:

```text
tarantula.semantic/interface/v1
```

Assim Model e Policy podem evoluir independentemente.

---

# 194. Policy Semantic Dependency

Policy declara:

```yaml
requires:
  semanticSchemas:
    - tarantula.semantic/management/v1
```

Se model não produz isso:

```text
NOT_APPLICABLE
```

ou `INSUFFICIENT_DATA`, conforme regra.

---

# 195. Capability Discovery

Registry poderá responder:

```text
Which models expose semantic.management/v1?
```

Isso ajuda Model Studio e Policy Studio.

---

# 196. Policy Portability

Ideal:

```text
NET-TELNET-001
```

opera contra:

```text
semantic.services.telnet
```

e funciona em:

```text
Cisco
Juniper
Aruba
Fortinet
MikroTik
```

sem cinco regex diferentes.

Vendor-specific extraction pertence ao Device Model.

---

# 197. Esta É Uma Fronteira Crítica

```text
Device Model
translates vendor-specific state
        ↓
Canonical Semantic Model
        ↓
Security Policy
expresses vendor-neutral intent
```

Esse desenho reduz drasticamente duplicação de compliance.

---

# 198. Policy Fallback

Nem tudo terá modelo semântico inicialmente.

Portanto policies poderão declarar:

```text
preferred input:
semantic

fallback:
normalized config text
```

Exemplo:

```yaml
inputs:
  preferred:
    - semantic.management

  fallback:
    - configuration.normalized
```

---

# 199. Multi-Source Policy

Policy poderá combinar:

```text
configuration
runtime state
inventory
change metadata
vulnerability
```

Exemplo:

```text
BGP password configured
AND
BGP neighbor actually established
```

---

# 200. Composite Compliance

Exemplo conceitual:

```yaml
condition:
  all:
    - fact:
        path: semantic.bgp.authentication.enabled
        op: eq
        value: true

    - every:
        select: state.bgp.peers[*]

        assert:
          fact:
            path: state
            op: eq
            value: established
```

---

# 201. Evaluation Engine Architecture

```text
Policy Assignment
      ↓
Target Resolver
      ↓
Input Resolver
      ↓
Policy IR
      ↓
Predicate Engine
      ↓
Evidence Builder
      ↓
Finding Fingerprint
      ↓
Finding State Machine
```

---

# 202. Policy Engine Location

Compliance simples poderá ser executado:

```text
centrally
```

sobre configurações já coletadas.

Em Secure Edge Mode:

```text
Agent
```

executa Policy IR localmente.

Mesma IR, dois runtimes compatíveis.

---

# 203. Deterministic Evaluation

Com:

```text
same Policy IR
same input
same evaluation context
```

resultado deverá ser idêntico entre:

```text
Master/central engine
Agent/edge engine
```

---

# 204. Policy Runtime Sem I/O

Policy evaluator não faz:

```text
HTTP
DNS
filesystem
SSH
database query arbitrária
```

Recebe todos inputs previamente resolvidos.

---

# 205. Resource Limits

Policy evaluation:

```text
maximum selected objects
maximum predicate depth
maximum regex size
maximum evidence
maximum execution time
```

---

# 206. Circular Predicate Protection

AST não pode conter referência circular após compilação.

---

# 207. Policy Dependency

Policy pode depender de outra?

Recomendação inicial:

```text
NO
```

Policies devem ser independentes.

Framework/reporting faz agregação.

Evita dependency graph complexo.

---

# 208. Composite Controls

Quando necessário, definir:

```text
Control
```

como entidade de reporting que agrega policies.

Não fazer:

```text
Policy A calls Policy B
```

---

# 209. Security Profiles

Organization poderá definir:

```text
Strict
Standard
Legacy
```

como diferentes assignments/parameters do mesmo Policy Pack.

---

# 210. Policy Dry Run

Antes de ativar Pack:

```text
evaluate against fleet
without creating findings
```

Resultado:

```text
PASS        8,430
FAIL        1,240
N/A           202
UNKNOWN        18
```

Excelente para evitar alert storm.

---

# 211. Policy Impact Analysis

Upgrade:

```text
Policy Pack 2.0 → 2.1
```

poderá ser simulado.

Mostrar:

```text
new findings
resolved findings
severity changes
target scope changes
```

antes de ativar.

---

# 212. Model Impact Analysis

Mesmo conceito:

```text
Model 4.1 → 4.2
```

comparar contra fixtures e amostra real sanitizada.

---

# 213. Policy Studio

UI:

```text
Policy metadata
Target builder
Predicate builder
YAML editor
Test inputs
Result preview
Evidence preview
Fleet dry-run
Publish
```

Usuário não técnico poderá usar visual builder que produz YAML canônico.

---

# 214. Model Studio

UI:

```text
Connection Test
Prompt Detector
Command Runner
Parser Builder
Normalization Builder
Secret Detector
Semantic Object Builder
Fixture Recorder
Tests
Package Publisher
```

---

# 215. Fixture Recorder

Agent poderá ser instruído:

```text
record model session
```

Modo controlado.

Ele captura:

```text
commands
outputs
prompts
timing
```

e automaticamente tenta redigir secrets antes do upload.

---

# 216. Capture Nunca Deve Registrar Credential

`sendSecret` produz no transcript:

```text
<SECRET_INPUT>
```

não o valor real.

---

# 217. Sanitization Assistant

Model Studio poderá detectar automaticamente:

```text
IP addresses
MAC addresses
hostnames
serial numbers
communities
password-like strings
keys
```

antes da publicação comunitária.

---

# 218. Community Model Registry

Fluxo:

```text
Fork / create model
      ↓
Tests
      ↓
Security lint
      ↓
Pull Request
      ↓
Community review
      ↓
Signature
      ↓
Community Channel
```

---

# 219. Vendor Verified Models

Fabricantes poderão manter:

```text
vendor namespace
```

Exemplo:

```text
cisco/...
aruba/...
```

se futuramente houver parceria.

---

# 220. Custom Models

Cliente:

```text
acme/cisco-iosxe-custom
```

pode estender:

```text
tarantula/cisco-iosxe
```

sem fork completo.

---

# 221. Custom Model Example

```yaml
spec:
  extends:
    model: tarantula/cisco-iosxe
    version: "1.4.0"

  normalization:
    configuration:
      pipeline:
        - removeLines:
            matching: '^! ACME generated timestamp'
```

---

# 222. Fork Provenance

Pack mantém:

```text
parent
source
commit
publisher
```

para facilitar upgrade/rebase.

---

# 223. Security Policy Provenance

Mesma estratégia:

```text
official policy
↓
organization customization
```

sem perder origem.

---

# 224. Deprecated Model

Metadata:

```yaml
deprecation:
  since: 2.4.0
  replacement: tarantula/cisco-iosxe
```

Registry exibe warning.

---

# 225. Removed Capability

Não remover silenciosamente dentro de minor version.

Isso exige:

```text
major version
```

ou deprecation anterior.

---

# 226. Compiler Compatibility

Manifest incluirá:

```yaml
compiler:
  minimumVersion: 1.4.0
```

Agent usa IR compatibility, não versão do YAML compiler.

---

# 227. Pack Compatibility

```yaml
compatibility:
  ir:
    deviceModel: 1

  minimumAgentVersion: 1.4.0
```

---

# 228. IR Upgrade

Master poderá recompilar source Pack para nova IR quando seguro.

Mas assinatura do source e proveniência deverão permanecer verificáveis.

---

# 229. Agent Cache

Estrutura:

```text
models/
  sha256.../
    manifest
    model.ir

policies/
  sha256.../
    manifest
    policy.ir
```

Content-addressed.

---

# 230. Atomic Activation

Download:

```text
temporary
↓
hash
↓
signature
↓
IR validation
↓
fsync
↓
atomic rename
↓
activate
```

Nunca executar arquivo parcialmente baixado.

---

# 231. Rollback

Manter versão anterior em cache.

Se nova versão produzir erro grave:

```text
deactivate new
reactivate previous
```

sem novo download.

---

# 232. Policy Pack Distribution

Não enviar todas as policies a todos Agents.

Enviar apenas aquelas aplicáveis aos Assets daquele Agent quando possível.

---

# 233. Secure Edge

Nesse modo:

```text
Policy Pack
   ↓
Agent
   ↓
Local raw configuration
   ↓
Finding
   ↓
Central platform
```

Raw config nunca sai do site.

---

# 234. Raw Evidence Secure Edge

Central poderá receber:

```text
finding metadata
masked evidence
hash
```

não raw source.

---

# 235. Compliance Evidence Hash

Finding pode possuir:

```text
evidence_hash
```

para provar que evidência apresentada corresponde à avaliação original.

---

# 236. Re-Evaluation

Nova Policy version:

```text
same ConfigVersion
```

pode ser reavaliada sem novo backup.

Isso é essencial.

---

# 237. Policy Evaluation Identity

Resultado referencia:

```text
Asset
ConfigVersion/StateSnapshot
PolicyVersion
PolicyIRHash
ModelVersion
EvaluationTimestamp
```

Auditoria completa.

---

# 238. Finding Explainability

Cada finding deverá poder mostrar:

```text
Policy
Version
Input
Condition
Matched object
Evidence
Expected
Actual
Remediation
```

Nada de “score falhou” sem explicação.

---

# 239. AI e DSL

AI poderá:

```text
suggest Device Model
suggest parser
suggest Policy
explain compilation error
generate tests
```

Mas output precisa passar exatamente pelo mesmo pipeline:

```text
schema
semantic validation
security lint
tests
human review
```

---

# 240. AI Não Recebe Trusted Status

Policy criada por AI é:

```text
untrusted source
```

até publicação explícita.

---

# 241. Model Security Levels

Registry poderá calcular:

```text
Read-only model
Write-capable model
Destructive-capable model
External-network model
WASM model
```

UI mostra claramente.

---

# 242. Approval Para Instalação

Pack que muda de:

```text
read-only
```

para:

```text
write-capable
```

não pode ser auto-updated silenciosamente.

Exige nova aprovação.

---

# 243. Capability Escalation Detection

Comparação de Pack:

```text
v1:
backup only

v2:
backup + restore
```

Registry marca:

```text
SECURITY CAPABILITY INCREASE
```

---

# 244. Dependency Capability Escalation

Mesma regra vale para dependency.

Uma atualização de fragment não pode elevar privilégios sem aparecer na review.

---

# 245. Security Manifest

Build gera resumo:

```yaml
security:
  deviceNetworkAccess: true
  externalNetworkAccess: false

  credentials:
    password: true
    enableSecret: true

  writeCapabilities: false

  wasm: false
```

Excelente para review automática.

---

# 246. Model Pack SBOM

Pack poderá incluir:

```text
DSL compiler version
dependencies
WASM modules
schemas
source commit
publisher
```

semelhante a pequeno SBOM.

---

# 247. DSL Documentation Generation

A partir do JSON Schema + metadata gerar:

```text
reference documentation
autocomplete
examples
Model Studio forms
```

Reduz documentação duplicada.

---

# 248. Schema as Product Contract

Mudanças no JSON Schema passam por:

```text
design review
compatibility review
security review
```

Não são detalhes internos triviais.

---

# 249. CLI

Ferramenta:

```text
tarantula-model
```

Comandos:

```text
validate
lint
test
simulate
build
sign
inspect
diff
publish
```

---

# 250. Exemplos

```bash
tarantula-model validate .
```

```bash
tarantula-model test .
```

```bash
tarantula-model build .
```

```bash
tarantula-model diff \
  cisco-iosxe@1.4.0 \
  cisco-iosxe@1.5.0
```

---

# 251. Policy CLI

Pode ser mesmo binário:

```bash
tarantula-model policy test .
```

ou ferramenta:

```text
tarantula-policy
```

Minha preferência:

```text
tarantula-sdk
```

como CLI unificada futuramente.

---

# 252. SDK Repository

Sugestão:

```text
sdk/
├── schemas/
├── examples/
├── rust/
├── cli/
├── language-server/
├── vscode/
└── docs/
```

---

# 253. JSON Schema Tests

Todo schema terá:

```text
valid examples
invalid examples
compatibility fixtures
```

---

# 254. Compiler Test Pyramid

```text
Parser tests
   ↓
Schema tests
   ↓
Semantic compiler tests
   ↓
IR tests
   ↓
Simulation tests
   ↓
Real device tests
```

---

# 255. Real Hardware Certification

Modelo stable Tier-1 idealmente terá:

```text
fixture tests
+
hardware lab test
```

para vendors prioritários.

---

# 256. Certified Model Matrix

Registry mostra:

```text
C9300
IOS-XE 17.9
Backup ✓
Inventory ✓
Semantic ✓
Restore ✓
Hardware Tested ✓
```

---

# 257. Unknown Firmware

Model poderá declarar:

```text
compatible but unverified
```

UI:

```text
Supported
Verified
Unverified
Unsupported
```

São conceitos diferentes.

---

# 258. Perfect Match Não É Necessário

Model selection pode operar sobre:

```text
platform family
```

mesmo quando hardware exato ainda não foi certificado.

Maturity/compatibility deixa isso explícito.

---

# 259. Policy Confidence

Policies baseadas em semantic facts fortemente tipados:

```text
confidence = deterministic
```

Policies baseadas em heuristic text parsing podem informar:

```text
evidenceConfidence
```

quando apropriado.

---

# 260. Error Classes

DSL/compiler:

```text
PARSE_ERROR
SCHEMA_ERROR
SEMANTIC_ERROR
SECURITY_ERROR
DEPENDENCY_ERROR
TEST_ERROR
SIGNATURE_ERROR
COMPATIBILITY_ERROR
```

---

# 261. Runtime Model Errors

Agent:

```text
MODEL_INPUT_MISMATCH
PROMPT_NOT_RECOGNIZED
PARSER_ERROR
OUTPUT_LIMIT
WORKFLOW_ASSERTION_FAILED
UNSUPPORTED_DEVICE_VERSION
```

---

# 262. Model Quarantine

Se nova model version apresentar:

```text
excessive failures
```

em produção, Registry/Control Plane poderá:

```text
quarantine version
```

e impedir novos jobs.

---

# 263. Automatic Quarantine Signal

Exemplo:

```text
Model 2.1 failure rate:
previous baseline 0.4%
current           27%
```

Tarantula sugere/realiza halt conforme policy.

---

# 264. Policy Quarantine

Policy que subitamente produz:

```text
100,000 new critical findings
```

pode entrar em:

```text
evaluation hold
```

antes de disparar notificações massivas.

---

# 265. Alert Storm Protection

Policy rollout suporta:

```text
dry-run
canary
notification suppression window
```

---

# 266. Backward Compatibility Tests

Cada nova versão do compiler deve compilar:

```text
all stable official packs
```

no CI.

---

# 267. Forward Compatibility

Agent que não entende IR version:

```text
reject pack
```

com:

```text
FAILED_PRECONDITION
```

Nunca tenta interpretar parcialmente.

---

# 268. Security Invariants

Invariantes da DSL:

```text
A Model cannot run OS shell commands.

A Policy cannot directly configure a device.

A Model cannot embed production credentials.

A Policy cannot request arbitrary network access.

A Pack cannot execute before validation.

A Pack cannot become trusted merely by download.

Write operations always pass through Execution Fabric controls.
```

---

# 269. Device Model Example Completo Simplificado

```yaml
apiVersion: models.tarantula.io/v1alpha1
kind: DeviceModel

metadata:
  id: cisco-iosxe
  name: Cisco IOS XE
  version: 1.0.0
  vendor: cisco
  platform: iosxe
  maturity: stable

spec:
  capabilities:
    backup:
      configuration: true

    inventory: true

    automation:
      commands: true
      configurationPush: false
      restore: false

  transports:
    preferred:
      - ssh

    ssh:
      port: 22
      hostKeyPolicy: strict
      connectTimeout: 10s

  session:
    lineEnding: "\n"

    prompt:
      regex: '(?m)^[A-Za-z0-9._()-]+[>#]\s*$'

    initialize:
      - command:
          text: terminal length 0

      - command:
          text: terminal width 511

  detection:
    probes:
      - command:
          text: show version
          parser: version

  workflows:
    backup:
      risk: read_only

      steps:
        - command:
            id: running_config
            text: show running-config
            timeout: 30s
            outputLimit: 100MiB

        - collect:
            from: running_config.stdout
            as: configuration.raw

    inventory:
      risk: read_only

      steps:
        - command:
            id: version
            text: show version

        - parse:
            parser: version
            from: version.stdout
            target: inventory

  parsers:
    version:
      type: regex

      extract:
        os_version:
          regex: 'Version\s+(?P<value>[A-Za-z0-9().]+)'
          type: version

  normalization:
    configuration:
      pipeline:
        - removeLines:
            matching: '^Building configuration'

        - removeLines:
            matching: '^! Last configuration change'

  secrets:
    rules:
      - id: snmp-community

        match:
          regex: '(?m)^(snmp-server community)\s+\S+'

        replace:
          template: '${1} <REDACTED>'

        classification: community

  limits:
    commandOutput: 20MiB
    configuration: 100MiB
    sessionDuration: 10m
```

---

# 270. Security Policy Example Completo

```yaml
apiVersion: security.tarantula.io/v1alpha1
kind: SecurityPolicy

metadata:
  id: NET-MGMT-001

  title: Telnet management access must be disabled

  version: 1.0.0

  description: >
    Management access must not permit Telnet.

  severity: critical

  category:
    - management
    - authentication

  tags:
    - telnet
    - hardening

  maturity: stable

spec:
  targets:
    all:
      - asset:
          deviceType:
            in:
              - router
              - switch
              - firewall

  inputs:
    preferred:
      - semantic.management

    fallback:
      - configuration.normalized

  condition:
    not:
      fact:
        path: semantic.management.telnet.enabled
        op: eq
        value: true

  evidence:
    capture:
      source: semantic.management.telnet
      maxOccurrences: 10
      redactSecrets: true

  finding:
    title: Telnet management access is enabled

    fingerprint:
      fields:
        - policy.id
        - asset.id

  remediation:
    guidance: >
      Remove Telnet from remote management services
      and permit SSH using approved cryptographic settings.

    mode: action

    actionRef:
      capability: disable_telnet

    approval:
      required: true
```

---

# 271. Policy Text Fallback

Quando Semantic Model ainda não estiver disponível:

```yaml
fallbackCondition:
  forbid:
    source: configuration.normalized
    matches: '(?m)^\s*transport input .*telnet'
```

---

# 272. Compiled Representation

Depois da compilação:

```text
SecurityPolicy YAML
      ↓
Policy AST
      ↓
Resolved Types
      ↓
Policy IR protobuf
```

O Agent nunca precisa interpretar:

```text
YAML
JSON Schema
inheritance
fragments
```

em runtime.

---

# 273. Performance

Essa estratégia permite carregar Model IR uma vez:

```text
IR
 ↓
Arc<ModelRuntime>
 ↓
many Jobs
```

sem recompilar regex/parser em cada execução.

---

# 274. Compiled Regex

Regex será:

```text
validated at build
```

e:

```text
compiled/cached at model activation
```

Não a cada linha.

---

# 275. Model Runtime Cache

Key:

```text
model_content_hash
```

Policy Runtime Cache:

```text
policy_ir_hash
```

---

# 276. Observabilidade

Todo Job registra:

```text
model_id
model_version
model_hash
IR version
```

Toda avaliação registra:

```text
policy_id
policy_version
policy_hash
model version
input version
```

---

# 277. Auditabilidade

Isso permite responder:

> Qual exatamente era a regra usada quando esse finding apareceu?

> Qual versão do driver coletou essa configuração?

> O Model Pack foi alterado depois?

> Quem publicou aquela versão?

> Qual assinatura foi validada?

---

# 278. Model Registry UI

Para cada model:

```text
Vendor
Platform
Version
Maturity
Capabilities
Supported firmware
Hardware tested
Publisher
Signature
Security capabilities
Tests
Failure rate
Usage count
Release history
```

---

# 279. Policy Registry UI

Para cada policy:

```text
Severity
Framework
Targets
Inputs
Supported platforms
Pass/Fail tests
Remediation
Version
Publisher
Signature
Fleet impact
```

---

# 280. Diferencial Estratégico

A arquitetura gera três camadas independentes:

```text
Vendor Reality
      │
      ▼
DEVICE MODEL DSL
      │
      ▼
Canonical Network Model
      │
      ▼
SECURITY POLICY DSL
      │
      ▼
Finding / Compliance
```

Isso permite criar uma policy como:

```text
"Telnet não pode estar habilitado"
```

uma vez.

Os Device Models resolvem como essa realidade é representada em:

```text
Cisco
Juniper
Aruba
Fortinet
MikroTik
...
```

---

# 281. Benefício Comercial

Esse design abre três ecossistemas:

```text
Community Device Models

Commercial / Certified Device Models

Commercial Security Policy Packs
```

Sem fechar o formato.

---

# 282. Open-Core

Sugestão:

**Open Source**

```text
DSL specifications
schemas
compiler
basic Model SDK
Model CLI
community registry client
community models
basic policies
testing framework
```

**Premium**

```text
Certified Models
Advanced Semantic Parsers
Commercial Policy Packs
CIS/vendor mappings
Policy Studio visual builder
Fleet Impact Analysis
Private Registry
Signing infrastructure
Model rollout/canary
Secure Edge
Enterprise compliance reporting
```

---

# 283. O Formato Deve Permanecer Aberto

Mesmo policies comerciais poderão utilizar TSP.

O conteúdo é comercial.

A linguagem não precisa ser proprietária.

Isso aumenta:

```text
community adoption
integration
trust
ecosystem
```

---

# 284. SDD Decisions

**DSL-ADR-001**  
YAML 1.2 será o formato humano de autoria.

**DSL-ADR-002**  
JSON Schema 2020-12 fará validação estrutural.

**DSL-ADR-003**  
Validação semântica será implementada separadamente.

**DSL-ADR-004**  
YAML não será executado diretamente pelo Agent.

**DSL-ADR-005**  
YAML será compilado para Tarantula IR.

**DSL-ADR-006**  
Device Models serão declarativos.

**DSL-ADR-007**  
Security Policies serão declarativas.

**DSL-ADR-008**  
Não haverá scripts arbitrários em Device Models.

**DSL-ADR-009**  
Não haverá shell execution na DSL.

**DSL-ADR-010**  
Custom YAML tags/aliases não serão permitidos.

**DSL-ADR-011**  
Inheritance será explícita e versionada.

**DSL-ADR-012**  
Um Device Model terá no máximo um parent.

**DSL-ADR-013**  
Reutilização adicional ocorrerá por fragments.

**DSL-ADR-014**  
Dependencies serão resolvidas e lockadas antes da distribuição.

**DSL-ADR-015**  
Regex usará um dialect restrito compatível com Rust regex.

**DSL-ADR-016**  
Secrets nunca poderão possuir valores default nos Models.

**DSL-ADR-017**  
Secret transmission utilizará step específico `sendSecret`.

**DSL-ADR-018**  
Raw Configuration nunca será alterada pela normalização.

**DSL-ADR-019**  
Policies preferirão Semantic Model a regex textual.

**DSL-ADR-020**  
Policies não poderão executar comandos diretamente.

**DSL-ADR-021**  
Remediation automática referencia Device Model Actions.

**DSL-ADR-022**  
Todo Pack publicado será content-addressed.

**DSL-ADR-023**  
Packs oficiais deverão ser assinados.

**DSL-ADR-024**  
Stable Models precisam possuir fixtures e testes.

**DSL-ADR-025**  
Stable Policies precisam possuir testes PASS e FAIL.

**DSL-ADR-026**  
Model/Policy rollout deverá suportar dry-run e canary.

---

# 285. Ordem de Implementação

### DSL-01 — Schemas

```text
DeviceModel v1alpha1
SecurityPolicy v1alpha1
Pack v1alpha1
DeviceFixture v1alpha1
ModelTest v1alpha1
PolicyTest v1alpha1
```

### DSL-02 — Parser

```text
Safe YAML parser
source location tracking
size/depth limits
```

### DSL-03 — Validator

```text
JSON Schema
semantic validator
diagnostics
```

### DSL-04 — DeviceModel IR

```text
transports
sessions
workflows
parsers
normalization
secrets
```

### DSL-05 — Model Runtime

```text
Agent integration
SSH transport
backup
inventory
```

### DSL-06 — Simulation

```text
fixtures
transcripts
model tests
golden tests
```

### DSL-07 — Policy IR

```text
typed predicates
selectors
evidence
finding generation
```

### DSL-08 — Policy Engine

```text
config text
semantic facts
finding lifecycle
```

### DSL-09 — Pack System

```text
manifest
dependency resolver
lock file
content hashes
signatures
```

### DSL-10 — Registry

```text
publish
download
channels
trust
revocation
```

### DSL-11 — Model Studio

```text
editor
connection testing
fixture recorder
parser debugger
```

### DSL-12 — Policy Studio

```text
visual rule builder
test runner
fleet dry-run
impact analysis
```

---

# 286. MVP da DSL

Para não superdimensionar o primeiro release, o primeiro DeviceModel runtime precisa suportar:

```text
SSH
prompt detection
session initialization
privilege escalation
command
send
sendSecret
collect
regex parser
facts
normalization
secret masking
backup
inventory
fixtures
tests
```

Primeiro Policy runtime:

```text
config text
facts
all/any/not
require/forbid
typed comparisons
regex
evidence
finding fingerprint
PASS/FAIL/N/A/INSUFFICIENT_DATA
```

---

# 287. Fase 2

```text
HTTP APIs
NETCONF
JSON/XML parsers
semantic objects
Semantic Diff
portable vendor-neutral policies
Model Studio
Policy Studio
private registry
signed packs
```

---

# 288. Fase 3

```text
WASM extensions
runtime policies
state correlation
automated remediation
canary deployment
impact analysis
certified model program
advanced commercial policy packs
```

---

# 289. Critérios de Aceite — Device DSL

Antes do TDM v1beta:

```text
✓ Invalid fields are rejected

✓ Secrets cannot be embedded

✓ No arbitrary code execution

✓ No arbitrary filesystem access

✓ No arbitrary external networking

✓ Regex is bounded and validated

✓ Every workflow has resource limits

✓ Write workflows have risk classification

✓ Model dependency resolution is deterministic

✓ Fixtures reproduce session behavior

✓ Same source builds same IR

✓ Pack tampering is detectable
```

---

# 290. Critérios de Aceite — Policy DSL

```text
✓ Same input produces same result

✓ Missing data never silently means PASS

✓ Evidence is bounded

✓ Evidence is secret-redacted

✓ Findings have stable fingerprints

✓ Policies cannot execute device commands

✓ Remediation references controlled actions

✓ Policy evaluation is resource bounded

✓ Policy version is recorded with every evaluation

✓ Policy dry-run is possible before activation
```

---

# 291. Critérios de Aceite — Supply Chain

```text
✓ Published artifact has content hash

✓ Official artifact has valid signature

✓ Dependencies are locked

✓ Dependency hashes are verified

✓ Revoked pack cannot start new executions

✓ Agent verifies Pack before activation

✓ Pack update can be rolled back

✓ Capability escalation is visible during upgrade
```

---

# 292. Resultado Arquitetural

O Tarantula não terá apenas:

```text
150 scripts de equipamentos
+
500 regex de compliance
```

A arquitetura será:

```text
                TARANTULA MODEL ECOSYSTEM
                         │
                         ▼
                  Device Model DSL
                         │
                 compile / test
                         │
                         ▼
                  Device Model IR
                         │
                         ▼
                    Agent Runtime
                         │
                         ▼
                  Network Equipment
                         │
                         ▼
        ┌─────────────────────────────────┐
        │ Canonical Configuration / Facts │
        │ Semantic Network Objects        │
        └─────────────────┬───────────────┘
                          │
                          ▼
                 Security Policy IR
                          │
                          ▼
                  Evaluation Engine
                          │
          ┌───────────────┼───────────────┐
          ▼               ▼               ▼
       Findings       Compliance        Risk
          │               │               │
          └───────────────┼───────────────┘
                          ▼
                     Remediation
                          │
                          ▼
                    Change Request
                          │
                          ▼
                 Device Model Action
                          │
                          ▼
                  Execution Fabric
```

Essa separação é uma das decisões mais importantes do projeto.

O **Device Model** responde:

> Como este fabricante representa e executa determinada operação?

O **Canonical Semantic Model** responde:

> O que essa configuração significa?

A **Security Policy** responde:

> Esse estado é permitido, inseguro ou não conforme?

O **Execution Fabric** responde:

> Podemos alterar isso com autorização, segurança, fencing, auditoria e rollback?

Com essas quatro responsabilidades separadas, Tarantula poderá suportar centenas de plataformas e milhares de regras sem transformar o código central em uma coleção impossível de manter de `if vendor == ...`.

Esse desenho também transforma Model Packs e Policy Packs em um verdadeiro **ecossistema de extensões versionadas, testáveis e comercializáveis**, adequado tanto ao modelo open-source quanto às futuras edições Professional e Enterprise.