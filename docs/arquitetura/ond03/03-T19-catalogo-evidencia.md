> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Catálogo inicial e evidência (03-T19)

Fontes: [DECISOES](../../DECISOES.md) DEC-012, 016, 017, 038, 113, 126; seção 1 acima. Arquivos: [`Tarantula-SERVER/models/catalog/*.json`](../../../Tarantula-SERVER/models/catalog) (modelos de autoria), [`models/expectations.json`](../../../Tarantula-SERVER/models/expectations.json) (saídas esperadas e mapa persona↔modelo), [`models/catalog.sha256`](../../../Tarantula-SERVER/models/catalog.sha256) (hashes golden). Provas: [`crates/device-model/tests/catalog.rs`](../../../Tarantula-SERVER/crates/device-model/tests/catalog.rs) (sem laboratório), [`Tarantula-AGENT/tests/catalog_lab.rs`](../../../Tarantula-AGENT/tests/catalog_lab.rs) (motor do AGENT contra as personas) e [`docs/desenvolvimento/lab-sim/run_model_evidence.py`](../../desenvolvimento/lab-sim/run_model_evidence.py) (runner; relatório em `lab-sim/evidence/<UTC>-catalogo.json`). Nenhuma migração, dependência ou código de produto novo: o catálogo é dado, a validação e a execução são as do contrato (seção 1) e do motor (03-T4..T7).

**O catálogo descreve como coletar; não declara que coleta.** Os modelos nascem com maturidade `in_development` em todas as entradas (o documento nem pode declarar `validated_*`). Compatibilidade com equipamento real (E4/E5) não existe aqui: a única evidência produzida é E3, contra as personas **sintéticas** do laboratório, cujas fixtures **não foram conferidas** contra a documentação oficial dos fabricantes (LAB-SIMULADORES §8.5). Os comandos dos fluxos que as personas não servem vêm do conhecimento público de cada fabricante, **não foram executados** e estão rotulados abaixo.

### Modelos

| Modelo (`id`) | Família | Transportes declarados | Herda de |
|---|---|---|---|
| `cisco.ios` | `cisco-ios` (IOS / IOS-XE 17.x) | ssh, snmp | |
| `cisco.ios.telnet` | `cisco-ios` | telnet, snmp | `cisco.ios` |
| `fortinet.fortios` | `fortigate` (FortiOS 7.x) | ssh, rest, snmp | |
| `aruba.aoscx` | `aruba-aoscx` (AOS-CX 10.x) | ssh, snmp | |
| `aruba.os-switch` | `aruba-os-switch` (WB.16.x) | ssh, snmp | |
| `aruba.os-switch.telnet` | `aruba-os-switch` | telnet, snmp | `aruba.os-switch` |
| `juniper.junos` | `junos` (23.x) | ssh (chave pública), snmp | |
| `mikrotik.routeros` | `routeros` (7.x) | ssh, rest, snmp | |
| `huawei.vrp` | `huawei-vrp` (8.x) | ssh, snmp | |
| `huawei.vrp.telnet` | `huawei-vrp` | telnet, snmp | `huawei.vrp` |
| `snmp.generic` | `snmp-generic` (MIB-II, IF-MIB, LLDP-MIB) | snmp (v3, v2c) | |

Decisões de autoria (dentro do contrato; nada novo de produto):

- **Variantes são de transporte, não de firmware.** `session_init` é um só por modelo (um modelo com SSH e Telnet teria de esperar `Username:` numa sessão SSH), então o Telnet (DEC-038: opcional, desligado por padrão, habilitado por organização e ativo) é um filho que **sobrepõe por nome** todos os fluxos de sessão do pai com `transport: telnet`, troca `session_init` (login) e `transports`; fatos, redações, normalização e fluxos SNMP vêm da herança (`resolved.from` grava o hash exato do pai; `depth` 1). Variante por firmware só entra quando a evidência mostrar uma diferença de comportamento: nenhuma foi inventada. As faixas `identity.firmware` são o alvo declarado (texto opaco, em torno do que a persona simula), não compatibilidade.
- **Somente leitura.** Os fluxos usam só `show`/`display`/`get`/`/export`/`print`, `enable` e `terminal length 0` (ajuste da própria sessão). Nenhum modelo tem `actions` nem a capacidade `config.restore` (OND-04 fora de escopo). O teste `the_catalog_only_reads` impõe uma **lista de permissão** de comandos (linha inteira) e uma segunda lista de palavras de escrita; `a_write_command_in_a_read_model_is_caught` prova que `configure terminal`, `write memory`, `copy`, `delete`, `reload`, `commit`, `set`, `system-view`, `show x ; reload`, `&&`, `|` genérico e controle embutido são apontados. O validador do crate (seção 1) **não** conhece "escrita": esta política é do catálogo, não do esquema.
- **Paginação.** `terminal length 0` só no Cisco (a persona o serve). Nas demais famílias o modelo usa `paginate` com o marcador de cada fabricante (padrões que cobrem as grafias `--More--`, `-- MORE --`, `---- More ----`, `---(more)---`), porque desligar a paginação é, nesses sistemas, outro comando de sessão que as personas não implementam.
- **Fatos são escalares** (uma linha, ≤ 256 caracteres): `hostname`, `model`, `firmware`, `serial`, `sysname`... Interfaces e vizinhos são **capturas** com hash (capacidades `interfaces.collect` e `neighbors.collect`), não fatos; um parser de tabela seria outra tarefa. Fatos saem do texto **sanitizado** e, como o texto volátil é removido antes, `uptime` não é marcado como volátil onde o fato depende dele.
- **Redação por família** (`sanitization`, regras por linha): senhas e segredos de `enable`/usuários, comunidades SNMP, chaves de TACACS+/RADIUS/NTP/OSPF/BGP/ISAKMP (Cisco); `set password|passwd|psksecret|secret...` (FortiOS); `password ... ciphertext|plaintext`, `key ...` e comunidades (AOS-CX); `password manager`, comunidade e chaves de servidor (ArubaOS-Switch); `encrypted-password`, `authentication-key`, comunidade (Junos); `password=`, `secret=`, `private-key=`... (RouterOS); `local-user ... password`, `snmp-agent community`, `shared-key` (VRP). **Lista de melhor esforço**: um segredo que o modelo não conhece passa (o motor não detecta segredo novo), e um valor que atravessa linhas (chave PEM do FortiOS) não é expressável. A **chave pública** de autorização do Junos não é redigida de propósito: escondê-la esconderia, num diff, a troca de quem pode entrar no equipamento.
- **O que NÃO foi declarado.** AOS-CX REST: o `request` do modelo é sempre GET e o AOS-CX exige `POST /login` com cookie. RouterOS REST **é declarado** (GET com Basic) mas sem persona. FortiOS REST usa `Bearer` e o prefixo `/api/v2/monitor` (somente leitura). Nenhuma URL vem do conteúdo coletado.
- **Fixtures.** `fixtures[]` de cada modelo referencia, por `id` e SHA-256 do texto **normalizado para LF**, as fixtures sintéticas do laboratório (`docs/desenvolvimento/lab-sim/fixtures`); `expectations.json` mapeia `id`→arquivo. O teste falha se uma fixture mudar ou se um modelo citar uma que não usa.

### Provas sem laboratório (`cargo test -p tarantula-device-model --offline --test catalog`, 14 testes)

Os 11 modelos compilam, publicam e **reabrem** por `Published::open`; `tarantula-server models validate ARQ --lib models/catalog` devolve o mesmo hash dos golden (conferido); variantes gravam o hash exato do pai; hashes golden estáveis (`TARANTULA_UPDATE_GOLDEN=1` regrava); nenhuma maturidade além de `in_development`; referências de fixture por hash; fatos extraídos das fixtures **sanitizadas** (41 conferidos; os de `oid` ficam para o runner); redação remove todo segredo sintético das 10 configurações e, **sem as regras**, o segredo vaza (controle); detecção por `sysObjectID` reconhece a persona da própria família e não as outras, e o prompt de cada persona casa o padrão; política de somente leitura; modelos hostis derivados do catálogo são recusados: regex de programa enorme (`pattern_too_complex`), aninhamento acima do teto, lookaround, backreference, casamento vazio, chave desconhecida (no passo e no topo), `validated_simulator` declarado, segredo sem a marca `secret`, REST fora do prefixo, quebra de linha em comando, documento acima de 256 KiB, ciclo de herança, cadeia acima de 4, base ausente.

### Evidência E3 (runner)

`run_model_evidence.py` (Python `-X utf8`, biblioteca padrão; ferramenta de laboratório, DEC-012) valida o catálogo, roda `catalog_lab.rs` com `TARANTULA_TEST_REQUIRE_LAB=1` e sonda o SNMP; grava o relatório JSON. Por execução registra: modelo (`id` e hash), persona, ID SHA-256 da imagem do contêiner **que a persona de fato executa** (`podman inspect`), fluxo, SHA-256 das representações bruta/normalizada/sanitizada de cada captura, fatos, contagem de passos e páginas, resultado e `executor`. Nunca grava segredo (varredura dos valores de `secret.env` antes de gravar) nem texto coletado.

Três rótulos, e só três: `executado_em_simulador_E3` (o fluxo rodou contra a persona e a saída coube nas expectativas), `falhou` e `nao_homologado` (sem persona para o protocolo/família, ou sem execução). Nunca "compatível". Ressalvas que o relatório carrega por linha:

- **Adaptação de paginação (SSH/Telnet).** As personas paginam como filtro de linhas (escrevem o marcador **seguido de quebra de linha** e esperam uma linha do cliente); um pager de terminal deixa o marcador como linha em andamento e avança com uma tecla, e é isso que o motor modela. Sem ajuda, nenhum `config.collect` paginado é exercitável nas personas. O harness usa uma **casca de teste** (`PagerShim`) que apresenta o marcador como linha em andamento, entrega a tecla do modelo como Enter e apaga o marcador; motor e transporte são os do produto. Execuções que paginaram (`pages > 0`) ficam marcadas `adaptacoes` e **não** entram nas entradas elegíveis a `validated_simulator`. Corrigir a persona é o caminho limpo (trabalho do laboratório, não desta tarefa).
- **SNMP não passa pelo motor.** O transporte SNMP do AGENT existe mas **não está ligado ao motor** (`snmp_get`/`snmp_walk` devolvem `UnsupportedTransport`; `agent-snmp.md` §2). O runner executa os passos do modelo com o cliente Net-SNMP do laboratório (`snmpget`/`snmpwalk`, v2c e v3 authPriv SHA/AES, de dentro da rede interna: o UDP publicado não alcança o host Windows, LAB §8.4), extrai os fatos `oid` e confere detecção e valores contra as fixtures. O relatório diz isso em `executor`; SNMP **nunca** é elegível a `validated_simulator`.
- **Entradas elegíveis.** O relatório lista, **sem executar**, os comandos `tarantula-server models attach-evidence HASH --entry <transporte>/<capacidade> --kind simulator --persona ... --image-digest <ID da imagem> --result <hash do registro> --outcome passed` para as entradas em que **todos** os fluxos do modelo naquela entrada rodaram, passaram e não usaram a casca. Anexar evidência e `set-maturity` são atos do operador no registro (seção 1.7); o runner não toca em banco.

### Resultado da execução (27/10/2026 00:35 UTC; `evidence/20261027T003553Z-catalogo.json`)

Imagem `localhost/tarantula-sim-debian:1` (ID `7ba121d8…700f1d`, Podman 6.1.0), personas SSH, Telnet, REST e SNMP no ar. Validação do catálogo: 14/14. Motor do AGENT: 27 fluxos aprovados, 0 falhas. Net-SNMP: 32 aprovados (v2c e v3). Total 59 aprovados, 0 falhas, 0 não executados; 19 entradas elegíveis. "Fluxos" = exercitados / declarados para o protocolo; os não exercitados são os que a persona não serve.

| Família (modelo) | SSH | Telnet | REST | SNMP v2c | SNMP v3 |
|---|---|---|---|---|---|
| Cisco IOS/IOS-XE (`cisco.ios`, `.telnet`) | E3, 3/4 (sem `neighbors`) | E3, 3/4 | não declarado | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |
| FortiOS (`fortinet.fortios`) | E3 adaptação, 2/3 (sem `interfaces`) | não declarado | E3, 1/2 (sem `rest_interfaces`) | não homologado (sem persona) | não homologado |
| Aruba AOS-CX (`aruba.aoscx`) | E3 adaptação, 4/4 | não declarado | não declarado | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |
| ArubaOS-Switch (`aruba.os-switch`, `.telnet`) | E3 adaptação, 2/4 | E3 adaptação, 2/4 | não declarado | não homologado | não homologado |
| Junos (`juniper.junos`) | E3 adaptação, 2/5 (chave pública) | não declarado | não declarado | não homologado | não homologado |
| RouterOS (`mikrotik.routeros`) | E3, 2/4 | não declarado | **não homologado** (declarado, sem persona) | não homologado | não homologado |
| Huawei VRP (`huawei.vrp`, `.telnet`) | E3 adaptação, 3/4 | E3 adaptação, 3/4 | não declarado | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |
| SNMP genérico (`snmp.generic`) | — | — | — | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |

### Mutações (executadas; código restaurado depois)

Cada proteção foi quebrada, o teste rodado e o arquivo restaurado; "morta" = ao menos um teste falhou. **Catálogo** (`--test catalog`): comando `configure terminal` num fluxo de leitura (morta: `the_catalog_only_reads`, `a_write_command_in_a_read_model_is_caught` e golden); regra de redação de `enable` removida (morta: redação, controle de vazamento e golden); regex de fato errada (morta: fatos e golden); hash de fixture velho (morta: referências de fixture e golden). **Crate** (modelo hostil aceito = falha): `REGEX_NEST_LIMIT` 16→200, segredo sem a marca `secret` aceito, `validated_*` aceito (todas mortas por `hostile_variants_of_a_catalog_model_are_refused`). **Contra as personas** (`catalog_lab`): sem regras de redação (morta: "segredo sintético sobrou"), regex de fato errada (morta: fatos diferentes), prompt do `session_init` que a persona não mostra e marcador de página errado (mortas: `step_timeout`).

### Não provado / limites

- **Nada é compatibilidade com equipamento real.** As fixtures são sintéticas e não foram conferidas contra a documentação oficial; os regex de fatos seguem o formato das fixtures (por exemplo `Serial No.` e `Board Type` do VRP, `Product Name`/`Serial Number` no `show version` do AOS-CX, `Software revision` do ArubaOS-Switch) e podem **não** valer num equipamento real, onde o mesmo dado pode estar em outro comando (`show system`, `display esn`, `show chassis hardware`). O resultado de um fato ausente num equipamento real será `missing_facts`, não erro.
- **Fluxos não exercitados** (comando que a persona não serve): `neighbors` de Cisco, Junos, RouterOS, Huawei e ArubaOS-Switch; `interfaces` de FortiOS, Junos, RouterOS e ArubaOS-Switch; `chassis` (Junos); `rest_interfaces` (FortiOS) e os quatro fluxos REST do RouterOS; `snmp_interface_names` (a persona não serve a `ifXTable`) e os SNMP de FortiOS, ArubaOS-Switch, Junos e RouterOS. Os comandos são os conhecidos publicamente (`show lldp neighbors detail`, `show interfaces terse`, `/ip neighbor print terse`, `display lldp neighbor brief`...) e **não foram verificados**.
- **Premissas de login por família não verificadas em equipamento**: Cisco entra em modo usuário e faz `enable` (um usuário já em nível 15 cai direto em `#` e o `session_init` esperaria o prompt errado); ArubaOS-Switch real pode pedir `Username:` no `enable`; RouterOS por SSH costuma exigir o sufixo `+ct` no usuário (sem cores nem detecção de terminal), que é da credencial, não do modelo; FortiOS com banner pré-login aceitável não é tratado; VDOM é aceito no prompt do FortiOS mas não é percorrido.
- O hash de uma variante depende do hash exato do pai: mudar o pai muda o filho (esperado; o golden cobre os dois).
- Cenários de falha, concorrência e temporização não foram exercitados pelo catálogo (só a coleta feliz contra cada persona, com `settle` de 250 ms no harness).
- Os testes de laboratório pressupõem o lab no ar e o `TARANTULA_LAB_SIM_RUNTIME` de quem o subiu; sem eles pulam (e falham com `TARANTULA_TEST_REQUIRE_LAB=1`). As personas Telnet só com `TARANTULA_TEST_LAB_TELNET=1`.

