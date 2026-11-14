> Parte do roteiro da OND-07. Um arquivo por tarefa. Trilha `CAT`, slot de build `e3`, 14/11/2026. Decisão do usuário (DEC-113/016/017): anexar ao catálogo as entradas que a FIX7 sugeriu como elegíveis a `validated_simulator`. **Simulador de laboratório (E3): nada aqui é compatibilidade com equipamento (E4/E5).** Sem migração, sem dependência nova, sem código de produto.

## Catálogo: entradas `validated_simulator` (07-T15a)

### Onde está o catálogo e como a evidência é registrada (achado)

- Os modelos (`Tarantula-SERVER/models/catalog/*.json`) **não podem** declarar `validated_*` (o documento é recusado: `validated_requires_registry_evidence`; teste `no_model_declares_compatibility_it_has_no_evidence_for`). O estado só nasce no **registro** (PostgreSQL), por `tarantula-server models attach-evidence` + `set-maturity`, atos do operador com gatilho de banco (evidência `simulator`/`passed` do mesmo modelo e entrada). Não existe arquivo no repositório que represente esse estado.
- A prova que o laboratório gera é o relatório `docs/desenvolvimento/lab-sim/evidence/<UTC>-catalogo.json` (`run_model_evidence.py`), que lista `entradas_elegiveis_a_validated_simulator` com o comando sugerido de cada uma. Antes desta tarefa a lista era só texto: nenhum teste a ligava ao catálogo.

### O que entrou

| Arquivo | Mudança |
|---|---|
| `Tarantula-SERVER/models/maturity.json` (novo) | **Registro desejado**: 26 entradas `validated_simulator`, cada uma com modelo, hash do modelo, entrada, persona e hash do resultado; `image_digest` e o relatório de evidência de origem. É **dado**; nada foi aplicado a banco (a aplicação segue sendo ato do operador, com os comandos `attach-evidence`/`set-maturity` do relatório). |
| `Tarantula-SERVER/crates/device-model/tests/catalog.rs` | 2 testes novos: `validated_simulator_entries_are_exactly_the_ones_the_lab_exercised` e `an_entry_with_a_flow_the_lab_did_not_pass_is_not_eligible`. |
| `docs/desenvolvimento/lab-sim/evidence/20261114T110334Z-catalogo.json` (novo) | Execução do laboratório nesta tarefa (ver "Prova"); é a fonte do manifesto. |
| `docs/operacao/compatibilidade.md` | Regenerado por `tools/check_docs.py --gerar` (só a linha de fonte: nova execução e carimbo). |
| `docs/operacao/autoria-de-modelos.md`, `docs/desenvolvimento/LAB-SIMULADORES.md`, `docs/desenvolvimento/homologacao/laboratorio-13-11-2026.md` | Contagem 19 → 26 e ponteiro para o manifesto (a nota da casca `PagerShim` do laboratório de 13/11 marcada como superada). |

### Critério de elegibilidade (o que o teste impõe, rederivado do relatório, não copiado dele)

Uma entrada `<transporte>/<capacidade>` de um modelo só entra se, para o **hash atual** do modelo:

1. o transporte **não é SNMP** (o motor do AGENT não o executa; o Net-SNMP do laboratório não vale);
2. **todos** os fluxos do modelo naquela entrada têm execução no relatório, **todas** `passed`, com o **executor do motor do AGENT**, contra a **persona que `expectations.json` associa** a esse modelo e transporte;
3. o modelo declara a entrada (o registro recusaria a evidência de outra forma).

O teste exige **igualdade exata** entre o conjunto derivado e o manifesto (nem a mais, nem a menos) e confere hash do modelo (o do catálogo atual, que também é o do golden), persona, `image_digest` (o do relatório), `result_sha256` (o da lista do runner), `state=validated_simulator`, `kind=simulator`, `outcome=passed`, relatório com validação do catálogo aprovada e motor sem falha. Mudar um byte de um modelo muda o hash e reprova o manifesto até a evidência ser refeita.

### Resultado: 26 promovidas, nenhuma promoção sem prova

26 entradas (19 → 26 com a FIX7), todas por SSH, Telnet ou REST (SNMP: 0):

| Modelo | Entradas `validated_simulator` | Persona |
|---|---|---|
| `aruba.aoscx` | ssh: config, facts, interfaces, neighbors | `ssh-aruba-aoscx` |
| `aruba.os-switch` | ssh: config, facts | `ssh-aruba-os-switch` |
| `aruba.os-switch.telnet` | telnet: config, facts | `telnet-aruba-os-switch` |
| `cisco.ios` | ssh: config, facts, interfaces | `ssh-cisco-ios` |
| `cisco.ios.telnet` | telnet: config, facts, interfaces | `telnet-cisco-ios` |
| `fortinet.fortios` | ssh: config, facts; rest: facts | `ssh-fortios`, `rest-fortios` |
| `huawei.vrp` | ssh: config, facts, interfaces | `ssh-huawei-vrp` |
| `huawei.vrp.telnet` | telnet: config, facts, interfaces | `telnet-huawei-vrp` |
| `juniper.junos` | ssh: config | `ssh-junos` |
| `mikrotik.routeros` | ssh: config, facts | `ssh-mikrotik` |

(`config` = `config.collect`, `facts` = `facts.collect`, etc.)

**Não promovidas** (sem prova; ficam `in_development`): todo SNMP (v2c/v3, todos os modelos, inclusive `snmp.generic`); `juniper.junos` `ssh/facts.collect` (o fluxo `chassis` nenhuma persona serve), `ssh/interfaces.collect`, `ssh/neighbors.collect`; `aruba.os-switch` e `.telnet` `interfaces`/`neighbors`; `cisco.ios` e `.telnet` `neighbors`; `huawei.vrp` e `.telnet` `neighbors`; `fortinet.fortios` `ssh/interfaces.collect` e `rest/interfaces.collect`; `mikrotik.routeros` `ssh/interfaces`, `ssh/neighbors` e todo `rest` (declarado, sem persona); `snmp.generic` (só SNMP). A estatística por família está em `docs/operacao/compatibilidade.md`.

### Prova

- **Laboratório levantado** (`lab_sim.py up --telnet`, Podman 6.1.0, loopback; derrubado ao fim com `lab_sim.py down --purge`: nenhum contêiner, rede ou volume `tarantula-sim-*` ficou) e `run_model_evidence.py`: `validação do catálogo: ... 14 passed; 0 failed; motor: ... 1 passed; 0 failed; execuções: 59 aprovadas, 0 falhas, 0 não executadas`; evidência `20261114T110334Z-catalogo.json`, imagem `02c70a20f706`. Os 26 `result_sha256` coincidem byte a byte com os da execução anterior da FIX7 (`20261114T025739Z`): as execuções são determinísticas.
- **Teste de catálogo** (`cargo test -p tarantula-device-model --offline --test catalog`): `16 passed; 0 failed` (14 anteriores + 2 novos).
- **Mutações (4 de 4 mortas, arquivos restaurados e conferidos por `cmp`)**: (1) manifesto promove entrada não exercitada (`aruba.os-switch ssh/interfaces.collect`): `o manifesto promove (ou omite) entrada...`; (2) manifesto omite uma entrada elegível: mesma asserção; (3) critério do teste `all` → `any` (um fluxo exercitado basta): os dois testes novos reprovam; (4) o teste deixa de exigir `status == passed`: `an_entry_with_a_flow_the_lab_did_not_pass_is_not_eligible` reprova.

### Limites e dívidas

- **Não é compatibilidade com equipamento.** As personas e as fixtures são sintéticas e não foram conferidas contra a documentação dos fabricantes (LAB-SIMULADORES 8.5); `validated_simulator` quer dizer "o fluxo do modelo rodou contra a persona e a saída coube nas expectativas". `validated_device` (E5) não é declarado em lugar nenhum.
- **O estado ainda não está em nenhum registro.** `maturity.json` é o desejado; aplicar a um PostgreSQL real exige o operador rodar os 26 pares `attach-evidence` + `set-maturity` (ou uma decisão do Gerente por um comando `models apply-maturity`, que seria código de produto novo e ficou fora). Os comandos prontos estão em `entradas_elegiveis_a_validated_simulator` do relatório.
- A "entrada" é por capacidade: `ssh/facts.collect` de modelo com dois fluxos (Junos) só entra com os dois exercitados. Fluxos de uma entrada que a persona não serve a mantêm de fora, por desenho (fechado).
- O teste lê o relatório que o manifesto aponta; uma execução nova do laboratório exige regravar o manifesto (hoje à mão/por script descartável; não há gerador versionado, para não criar ferramenta especulativa).
- Contagens para o Gerente: `aceite-v1.md` linha 014 ainda diz "`PagerShim` ainda marca adaptação" (superado pela FIX7: 26 entradas elegíveis, 26 registradas); linha 026 ("7 famílias, 11 modelos") continua correta. Não editados aqui.
