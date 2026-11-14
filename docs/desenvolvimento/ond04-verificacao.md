# OND-04 — verificação e aceite (04-T15)

Executado em **13/11/2026** sobre o `HEAD` `47fc9f1` (base; as alterações da trilha estão no commit local que o segue) (worktree da trilha `ACE34`, slot de build `e3`, prefixo do laboratório `tarantula_ace34_`, perfil `dev`), por `Tarantula-SERVER/tools/accept_ond04.py` (que usa os auxiliares de `accept_ond03.py`). Nível de evidência **E3** (SERVER e AGENT reais em contêineres Linux, mTLS real, persona de escrita `lab-write-ios` com falhas injetadas, rede Podman interna) e **E2** (suítes Rust com PostgreSQL 18.6 e NATS 2.15.1 descartáveis do `tools/verificar.py`). **Não é E4/E5** (P-70: sem máquinas nativas da matriz) e a persona de escrita **não é equipamento de fabricante**: nada aqui autoriza alterar equipamento real nem afirma compatibilidade (DEC-016/113). Escrita em equipamento continua exigindo **duas travas independentes** (grant `change.apply` de quem confirma **e** `WriteAuthorization` assinada verificada pelo AGENT): o aceite não as substitui. O roteiro é o de [04-T15](../arquitetura/CONTRATO-OND-04.md) (a tarefa só existe no índice).

## Veredito

**A onda passa o aceite desta execução, com ressalvas declaradas.** Dos **7 itens**, **3 foram executados** (1 determinismo e 2 máquina de estados, com laboratório **e** suítes; 7 carga, só a medição) e **4 ficaram parciais** (3 offline: o laboratório rodou, mas a autorização vencida não foi reexecutada; 4 ciclo, 5 correção automática e 6 SMTP/webhook: só suítes Rust, o laboratório não os alcança, com o motivo escrito); **todos PASSA** e nenhum **FALHA**. O que o laboratório (SERVER e AGENT reais, mTLS real, persona `lab-write-ios`) provou agora, além das suítes: a mesma avaliação sobre o mesmo estado dá o **mesmo** resultado (45 pares idênticos (15 ativos × 3 regras) antes e depois de uma coleta `unchanged`, duas simulações iguais) e acompanha a versão nova quando o equipamento muda; comando rejeitado pelo equipamento ⇒ `failed`, um passo aplicado e o seguinte recusado ⇒ `failed` com `partial_effect`, base desatualizada ⇒ `failed(precondition_changed)` sem escrever, conexão derrubada depois de aplicar ⇒ **`uncertain`** com o equipamento **de fato alterado**, ativo travado (`409 asset_busy`) até um administrador resolver com **TOTP novo**; escrita offline **negada** (política desligada e teto 0), **autorizada** (teto 900 s) e executada pelo AGENT **sem SERVER** depois de o NTS voltar, com o NTS parado a mudança **não** é escrita (DEC-036) e a trilha vai de `prepared` a `verifying` **sem** `started`. **Quatro achados/observações** (abaixo); nenhum de segurança do produto, mas o 4 é uma suíte vermelha pré-existente.

## Como reproduzir

```
python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py up --telnet
set TARANTULA_E2ELAB_PREFIX=tarantula_ace34_ & set TARANTULA_E2ELAB_TARGET_VOLUME=tarantula_ace34_target
python -X utf8 tools/e2e-lab/e2e_lab.py build & python -X utf8 tools/e2e-lab/e2e_lab.py up
set CARGO_TARGET_DIR=C:/tarantula-target-e3
python -X utf8 Tarantula-SERVER/tools/accept_ond04.py --carga 500 --md .local/accept_ond04/resultados.md
python -X utf8 tools/e2e-lab/e2e_lab.py down --purge & python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py down --purge
```

O script roda **uma** vez `tools/verificar.py run --suites ...` (com `EVAL_PERF_ASSETS` e `EVAL_PERF_OUT` para a carga), exige as **provas nominais** de cada item (o teste que sumiu ou foi renomeado reprova o item em vez de deixá-lo verde por omissão) e roda os cenários 41 a 43 de `tools/e2e-lab/lab_ace.py` contra o laboratório no ar. Opções: `--itens`, `--reusar-suites`, `--sem-laboratorio`, `--carga N`, `--md`, `--autoteste`. Saída bruta em `.local/accept_ond04/` (ignorado pelo Git). Código de saída 0/1/2 como o da OND-06.

## O que o laboratório injeta

| Falha ou condição | Como | Onde |
|---|---|---|
| Comando **rejeitado** pelo equipamento | `vlan 1002` (o modelo aceita 1 a 4094; a persona recusa as reservadas) | `ace04_estados` |
| **Efeito parcial** | dois passos: `vlan 150` aplicado e `vlan 1003` recusado | `ace04_estados` |
| **Desconexão** no meio da escrita | `vlan 4090`: a persona **aplica e fecha a conexão sem responder** | `ace04_estados` |
| Base da mudança **desatualizada** | o equipamento mudou depois da última coleta | `ace04_estados` |
| **Hora não comprovada** | o servidor NTS do laboratório é parado (a evidência de hora do AGENT vale 30 s) | `ace04_offline` |
| **SERVER fora do ar** com autorização offline em mãos | `podman stop` do SERVER depois de a mudança ser entregue | `ace04_offline` |

## Resultado por item (gerado por `accept_ond04.py --md`, 13/11/2026)

Cada item traz as suítes, as provas nominais exigidas, a saída literal curta de cada verificação do laboratório e o estado.

| # | Item | Veredito | Estado | Achados |
|---:|---|---|---|---:|
| 1 | Determinismo da avaliacao: mesmo estado, mesmo resultado | **PASSA** | EXECUTADO | 0 |
| 2 | Maquina de estados da mudanca com falhas injetadas (rejeitada, parcial, desconexao => uncertain) | **PASSA** | EXECUTADO | 0 |
| 3 | Escrita offline: autorizada x negada x vencida x relogio nao comprovado (DEC-020/035/036) | **PASSA (parcial: ver impedimento)** | PARCIAL | 0 |
| 4 | Prevencao de ciclo de correcao (a 4.a nao nasce) | **PASSA (parcial: ver impedimento)** | PARCIAL | 0 |
| 5 | Correcao automatica presa ao hash do que foi autorizado (07-T18, remediation_changed) | **PASSA (parcial: ver impedimento)** | PARCIAL | 0 |
| 6 | SMTP e webhook falsos locais (relé de laboratorio), nunca rede real | **PASSA (parcial: ver impedimento)** | PARCIAL | 0 |
| 7 | Carga de avaliacao medida (volume moderado, sem afirmar capacidade) | **PASSA** | EXECUTADO | 0 |

#### 1. Determinismo da avaliacao: mesmo estado, mesmo resultado

Veredito: **PASSA** (estado EXECUTADO).

- suites: 70 testes em 6 suite(s) (server/evaluation, server/evaluation_runs, server/evaluation_api, server/evaluation_followup, server/evaluation_guards, server/policy_simulation); estados {'ok': 68, 'ignored': 2}
- NAO EXECUTADOS (2, `#[ignore]` no proprio teste): measure_a_reference_of_four_mebibytes_of_distinct_words, measure_four_mebibytes_of_minimal_refused_blocks
- prova nominal `server/evaluation::every_outcome_is_explained_and_the_same_inputs_change_nothing`: 1 teste(s), passou
- prova nominal `server/evaluation::missing_or_old_data_is_never_conformance`: 1 teste(s), passou
- prova nominal `server/evaluation::an_altered_or_oversized_artifact_is_an_error_and_never_compliance`: 1 teste(s), passou
- laboratorio (politica sobre configuracao coletada pelo AGENT real): cenario 43 EXECUTADO, 9/9 verificacoes
  - [ok] (positivo) politica criada (rascunho) por administrador -- HTTP 201 id=ee62b7c0-148b-447b-b76b-5a161ec4fb4b
  - [ok] (positivo) politica publicada: a avaliacao nasce -- HTTP 200 revisao=1
  - [ok] (positivo) cada resultado e explicavel: ha violacao, conformidade e dado insuficiente/nao aplicavel como resultados DISTINTOS (nunca fundidos) -- 45 resultados; por regra={'firmware': ['compliant', 'insufficient_data'], 'host_escrita': ['compliant', 'insufficient_data', 'violation'], 'sem_telnet': ['compliant', 'insufficient_data']}
  - [ok] (positivo) a persona de escrita (hostname e firmware certos, sem telnet) e conforme nas 3 regras -- {"firmware": "compliant", "host_escrita": "compliant", "sem_telnet": "compliant"}
  - [ok] (negativo) o MikroTik NAO e conforme em `host_escrita` (dado presente mas diferente: violation) e sem fato `firmware` nunca e conforme -- {"firmware": "insufficient_data", "host_escrita": "violation", "sem_telnet": "compliant"}
  - [ok] (positivo) mesmo estado do equipamento (coleta `unchanged`): os resultados sao IDENTICOS (mesmos ativos, regras, resultados, versoes) -- outcome=unchanged iguais=True (45 vs 45)
  - [ok] (positivo) duas simulacoes da mesma revisao sobre o mesmo estado dao o MESMO resultado -- s1=HTTP 202 s2=HTTP 202 estado=completed avaliados=15 no_escopo=15 erros=0
  - [ok] (observacao) a simulacao explica cada regra com contagens por resultado (nenhum resultado fundido) -- {"firmware": {"compliant": 1, "error": 0, "insufficient_data": 14, "not_applicable": 0, "violation": 0}, "host_escrita": {"compliant": 1, "error": 0, "insufficient_data": 4, "not_applicable": 0, "violation": 10}, "sem_telnet": {"compliant": 11, "error": 0, "in
  - [ok] (positivo) o equipamento mudou (VLAN 190): a avaliacao acompanha a versao nova (config_version_id mudou) e o veredito das regras nao afetadas e o MESMO -- antes={'firmware': ('compliant', '-'), 'host_escrita': ('compliant', '04f95b21'), 'sem_telnet': ('compliant', '04f95b21')} depois={'firmware': ('compliant', '-'), 'host_escrita': ('compliant', '8ca08f0e'), 'sem_telnet': ('compliant', '8ca08f0e')}
- o que o laboratorio nao alcanca: o `unchanged` do mesmo estado em escala, a retirada/exclusao e a ordem de varreduras concorrentes -- em Rust (`evaluation_runs`, `evaluation_followup`).

#### 2. Maquina de estados da mudanca com falhas injetadas (rejeitada, parcial, desconexao => uncertain)

Veredito: **PASSA** (estado EXECUTADO).

- suites: 78 testes em 7 suite(s) (server/changes, server/changes_guard, server/changes_model_rule, server/changes_review, agent/change_executor, agent/change_e2e, agent/write_e2e); estados {'ok': 78}
- prova nominal `server/changes::an_uncertain_change_leaves_that_state_only_by`: 1 teste(s), passou
- prova nominal `server/changes::rejection_partial_effect`: 1 teste(s), passou
- prova nominal `server/changes_guard::the_database_refuses_every_transition`: 1 teste(s), passou
- prova nominal `agent/change_e2e::`: 18 teste(s), passou
- laboratorio (AGENT real escrevendo na persona `lab-write-ios`): cenario 41 EXECUTADO, 13/13 verificacoes
  - [ok] (positivo) base: coleta da persona de escrita (firmware presente, precondicao do modelo) -- {"error_code": null, "observed_skewed": false, "outcome": "changed", "version_id": "70a6a3f5822a4c0d977360cada248ac6"}
  - [ok] (positivo) controle: mudanca valida conclui (completed) e o equipamento tem a VLAN -- estado=completed eventos=['requested', 'authorized', 'prepared', 'started', 'verifying', 'completed'] equipamento={"160": "CTRL-160"}
  - [ok] (negativo) comando rejeitado pelo equipamento: a mudanca termina FAILED (nunca completed) e a VLAN NAO existe no equipamento -- previa=HTTP 200 estado=failed codigo=partial parcial=True equipamento={"160": "CTRL-160"}
  - [ok] (observacao) o efeito e declarado de forma CONSERVADORA: `configure terminal` foi executado antes da recusa, por isso partial_effect=true mesmo sem VLAN criada -- partial_effect=True closed_code=partial
  - [ok] (observacao) a trilha de eventos da rejeicao e coerente (termina em failed, sem completed) -- ['requested', 'authorized', 'prepared', 'started', 'failed']
  - [ok] (negativo) um passo aplicado e o seguinte recusado: FAILED com partial_effect=true (efeito parcial declarado, nunca completed) -- estado=failed codigo=partial parcial=True equipamento={"160": "CTRL-160", "150": "PARCIAL-150"}
  - [ok] (negativo) base desatualizada (o equipamento mudou depois da ultima coleta): a mudanca FALHA antes de escrever (precondition_changed) e nada e aplicado -- estado=failed codigo=precondition_changed eventos=['requested', 'authorized', 'failed']
  - [ok] (negativo) desconexao no meio da escrita: a mudanca fica UNCERTAIN (nunca completed nem failed por palpite) -- estado=uncertain codigo=None eventos=['requested', 'authorized', 'prepared', 'started', 'uncertain']
  - [ok] (observacao) o equipamento de fato APLICOU (a incerteza era real: so a leitura independente sabe) -- {"160": "CTRL-160", "150": "PARCIAL-150", "4090": "VLAN4090"} (a persona derruba a conexao em `vlan 4090`, antes do `name`: a VLAN nasce com o nome padrao)
  - [ok] (negativo) ativo com mudanca incerta fica TRAVADO: nova mudanca nao nasce (asset_busy) -- previa=HTTP 200 solicitar=HTTP 409 asset_busy
  - [ok] (negativo) resolver o incerto exige TOTP novo do administrador: sem ele e recusado e a mudanca continua uncertain -- HTTP 403 reauthentication_failed
  - [ok] (positivo) resolve (administrador + TOTP + nota) leva o incerto a completed e libera a trava -- HTTP 200 estado=completed eventos=['requested', 'authorized', 'prepared', 'started', 'uncertain', 'completed']
  - [ok] (positivo) controle: com a trava liberada a nova mudanca nasce (201) -- HTTP 201
  - nota: alertas abertos na organizacao apos as falhas (observacao; T8 ainda marca change_* como awaiting_04_t5): ['agent_offline', 'auth_failure']
- o que o laboratorio nao alcanca: queda do AGENT/lease no meio da escrita (`uncertain` por lease), relatorio tardio do MESMO AGENT/ficha e de outro (recusado), cada par (de, para) das transicoes no banco e pelo dono do esquema -- em Rust (`changes`, `changes_guard`, `change_e2e`).

#### 3. Escrita offline: autorizada x negada x vencida x relogio nao comprovado (DEC-020/035/036)

Veredito: **PASSA (parcial: ver impedimento)** (estado PARCIAL).

- suites: 59 testes em 4 suite(s) (server/write_authorizations, server/write_wiring, agent/write_gate, agent/time_anchor); estados {'ok': 59}
- prova nominal `server/automation::writing_offline_needs_the_authorization_the_organization_and_the_ceiling_all_at_once`: 1 teste(s), passou
- prova nominal `agent/write_gate::`: 18 teste(s), passou
- laboratorio (NTS e SERVER parados de proposito): cenario 42 EXECUTADO, 10/10 verificacoes
  - [ok] (positivo) padrao: escrita offline DESLIGADA na organizacao (DEC-020) -- {"ceilings": {"manual": null, "remediation": null, "restore": null}, "effective_ceilings": {"manual": 14400, "remediation": 86400, "restore": 14400}, "max_ceiling_seconds": 604800, "offline_write_enab
  - [ok] (negativo) allow_offline com a politica DESLIGADA: recusado e a mudanca NAO e autorizada -- HTTP 403 offline_write_not_enabled estado=requested offline_ok=False
  - [ok] (negativo) ligar a escrita offline sem TOTP e recusado -- HTTP 403 reauthentication_failed
  - [ok] (negativo) politica ligada mas teto do tipo `manual` = 0: allow_offline recusado -- politica=HTTP 200 confirmar=HTTP 403 offline_write_not_enabled
  - [ok] (positivo) com a politica ligada e o teto 900 s: a confirmacao emite autorizacao offline (offline_ok) com validade explicita -- HTTP 200 offline_ok=True valida_ate-agora=899s
  - [ok] (negativo) SEM hora comprovada (NTS parado) e SEM SERVER o AGENT mantem a mudanca ADIADA por 30 s: nada e escrito no equipamento (DEC-036) e a autorizacao nao ganha validade -- equipamento={} (NTS parado ha 44 s, SERVER ha 31 s)
  - [ok] (positivo) hora comprovada de volta e SERVER AINDA FORA DO AR: o AGENT aplica a mudanca offline autorizada (leitura independente no equipamento) -- {"182": "OFFLINE-OK"}
  - [ok] (observacao) o AGENT registra a execucao (`change_executed`) e guarda o relatorio para o SERVER, que nao esta la para recebe-lo -- log `change_executed` do AGENT
  - [ok] (positivo) SERVER de volta: o relatorio tardio do AGENT fecha a mudanca (verifying -> completed), sem reaplicar -- estado=completed eventos=['requested', 'authorized', 'prepared', 'verifying', 'completed'] offline_ok=True
  - [ok] (positivo) a trilha prova o caminho OFFLINE: prepared -> verifying SEM `started` (o SERVER nunca viu o JobStart; o inicio e evidencia do AGENT) e a mudanca guarda offline_ok -- eventos=['requested', 'authorized', 'prepared', 'verifying', 'completed'] offline_ok=True
  - nota: autorizacao offline VENCIDA nao foi reexecutada aqui (o teto minimo e 900 s): a vencida online esta no cenario 4 de 13/11/2026 (641 s) e, no AGENT, em Rust (write_gate, change_e2e).
- **Impedimento/limite:** autorizacao offline VENCIDA nao reexecutada: o teto minimo e 900 s (15 min) e a janela online e fixa em 15 min; a prova no laboratorio e a de 13/11/2026 (`e2e-linux-lab-13-11-2026.md` 4.4, equipamento intacto) e a regra em Rust (`write_gate`, `change_e2e`); validade apos relogio regressivo em VM/Windows: sem VM da matriz (P-70)

#### 4. Prevencao de ciclo de correcao (a 4.a nao nasce)

Veredito: **PASSA (parcial: ver impedimento)** (estado PARCIAL).

- suites: 48 testes em 2 suite(s) (server/changes, server/automation); estados {'ok': 48}
- prova nominal `server/automation::the_fourth_correction_in_a_day_does_not_exist`: 1 teste(s), passou
- **Impedimento/limite:** laboratorio ponta a ponta NAO alcanca: o ciclo conta mudancas NAO manuais (aprovacao ou automatica) por (ativo, politica, regra) em 24 h, o que exige politica `fix_*` com `remediation`, opt-in da organizacao e da regra e autorizacao de automacao com TOTP; nao foi montado no laboratorio (custo) -- a prova e Rust, com controle positivo na 3.a

#### 5. Correcao automatica presa ao hash do que foi autorizado (07-T18, remediation_changed)

Veredito: **PASSA (parcial: ver impedimento)** (estado PARCIAL).

- suites: 49 testes em 2 suite(s) (server/automation, server/write_authorizations); estados {'ok': 49}
- prova nominal `server/automation::a_policy_republished_with_other_parameters_is_not_covered_until_the_administrator_renews`: 1 teste(s), passou
- prova nominal `server/automation::an_authorization_without_the_hash_of_what_it_authorizes_covers_nothing_until_renewed`: 1 teste(s), passou
- prova nominal `server/automation::the_database_confirms_only_the_remediation_the_administrator_authorized`: 1 teste(s), passou
- **Impedimento/limite:** laboratorio ponta a ponta NAO alcanca a correcao automatica (mesmo motivo do item 4; alem disso nenhum modelo de PRODUCAO declara `error_patterns`, entao nenhuma acao e gravavel fora do laboratorio, 07-T16); provado em Rust: republicar a politica com outros parametros nao e coberto ate o administrador renovar, autorizacao sem hash nao cobre nada, o banco confirma so a correcao autorizada

#### 6. SMTP e webhook falsos locais (relé de laboratorio), nunca rede real

Veredito: **PASSA (parcial: ver impedimento)** (estado PARCIAL).

- suites: 65 testes em 4 suite(s) (server/notifications, server/notifications_egress, server/notifications_inapp, server/alerts_sources); estados {'ok': 65}
- prova nominal `server/notifications::`: 34 teste(s), passou
- prova nominal `server/notifications_egress::`: 7 teste(s), passou
- **Impedimento/limite:** laboratorio ponta a ponta IMPEDIDO: o webhook so fala HTTPS com a cadeia publica (`webpki-roots`; sem CA configuravel na v1, divida registrada em 04-T9) e o relé SMTP exige TLS validado; um receptor de laboratorio com CA propria nao e aceito pelo SERVER real. Os receptores FALSOS locais (HTTPS e SMTP com STARTTLS/TLS implicito, CA de teste, resolvedor roteirizado) estao nas suites Rust acima, em loopback, sem rede real

#### 7. Carga de avaliacao medida (volume moderado, sem afirmar capacidade)

Veredito: **PASSA** (estado EXECUTADO).

- suites: 1 testes em 1 suite(s) (server/evaluation_perf); estados {'ok': 1}
- prova nominal `server/evaluation_perf::measure_the_evaluation_of_many_assets_by_sixty_rules`: 1 teste(s), passou
- carga: EVAL_PERF_ASSETS=500 ativos x 60 regras, banco descartavel do verificar, saida do proprio teste: perf: assets=500 rules=60 pairs=30000 setup=5.3s first_pass=36.75s (13.6 assets/s, 816 results/s, 30000 changes) second_pass=31.70s (15.8 assets/s) profile=dev
- NAO e capacidade: nao ha SLA, nem projecao para 10 000 ativos (DEC-015); o teste so afirma o que vale em qualquer tamanho: todo par e avaliado, a segunda passada nao escreve e a trilha tem uma mudanca por regra.

## Executados × ignorados (suítes) e carga

`python -X utf8 tools/verificar.py run --suites <suítes dos 7 itens>` com `EVAL_PERF_ASSETS=500` em 13/11/2026 (232 s): **`RESUMO: VERDE | passou 299, falhou 0, ignorado 2 | puladas 0 | impedidas 0`**; fmt e clippy limpos. Os 2 **ignorados** são medições manuais marcadas `#[ignore]` no próprio teste (`policy_simulation::measure_a_reference_of_four_mebibytes_of_distinct_words` e `measure_four_mebibytes_of_minimal_refused_blocks`), **não executadas** e listadas no item 1. Carga (saída literal do teste `evaluation_perf`, banco descartável do verificar, perfil `dev`, esta máquina): `perf: assets=500 rules=60 pairs=30000 setup=5.3s first_pass=36.75s (13.6 assets/s, 816 results/s, 30000 changes) second_pass=31.70s (15.8 assets/s) profile=dev`. **Não é capacidade** (DEC-015): sem SLA, sem projeção para 10 000 ativos, um só banco, uma só máquina.


## Achados para o Gerente (nada foi corrigido: a trilha não altera código de produto)

1. **Falha de mudança não gera alerta ainda.** Depois de uma mudança `failed` com `partial_effect`, de uma `failed(precondition_changed)` e de uma `uncertain`, os alertas abertos da organização foram só `agent_offline` e `auth_failure` (de outros cenários); nenhum `change_failed`/`change_uncertain`. É o que o contrato já registra (`04-T5-mudancas.md`, "Alertas de T8: ... `awaiting_04_t5`: falta o consumidor chamar `alert_raise`/`alert_clear`"); o aceite **observa** e não fecha: a degradação fica visível só pela API/WEB da mudança (estado e eventos), não por alerta/notificação.
2. **`partial_effect=true` mesmo quando a única coisa executada antes da recusa foi `configure terminal`.** A rejeição do primeiro comando útil (`vlan 1002`) termina `failed` com `closed_code=partial` e `partial_effect=true`, embora a leitura independente mostre que a VLAN **não** foi criada. É **conservador** (o AGENT declara efeito parcial se algum comando foi aceito), não é erro de segurança; a consequência é o alerta crítico de `partial` quando o T8 for ligado. Decisão do Gerente: manter ou distinguir "nenhum efeito" de "efeito parcial".
3. **A autorização offline só se exercita no laboratório com um gatilho de tempo.** O AGENT só **segura** o job (`change_deferred`/`time_untrusted`) quando a última amostra de hora é **anterior** ao início da autorização; com amostra fresca ele escreve na hora, ainda online (observado: duas confirmações foram seguradas por 2 ciclos de 3 s e uma não, nas execuções desta trilha). Por isso o cenário 42 para o NTS **logo antes** da confirmação: é a única forma determinística de obter "AGENT com a mudança em mãos e sem prova de hora" sem alterar produto. Não é defeito; é o desenho de DEC-036 visto do laboratório.
4. **`agent/lab_write_t15` está vermelha neste HEAD (6 de 7 testes), pré-existente e fora desta trilha.** `python -X utf8 tools/verificar.py run --suites agent/lab_write_t15` dá `RESUMO: FALHOU | passou 1, falhou 6`, todos com `outcome: Refused`/`refusal_code: precondition_failed`, `commands_total: 0` (nada chega à persona; p.ex. `Tarantula-AGENT/tests/lab_write_t15.rs:517` e `:870`). **Isolado por experimento descartável:** com os dois modelos de laboratório (`docs/desenvolvimento/lab-sim/models/lab.write-ios.{ssh,telnet}.json`) restaurados para a versão anterior à TFIX (`git checkout 48b3463~1 -- ...`) a suíte dá `VERDE | passou 7, falhou 0`; com a persona antiga (sem a correção da paginação desta trilha) e o modelo atual ela continua com 6 falhas. Logo a causa é a edição do modelo de laboratório da TFIX (a captura `show version` passou para o fluxo `running_config` e o fato `firmware` para `running_config.version`, necessária ao laboratório ponta a ponta), **não** a persona. Arquivos restaurados depois (diff vazio). Decisão do Gerente: adaptar o teste ao novo modelo (arquivo de teste do AGENT, fora desta trilha) ou dar ao teste o seu próprio modelo.

## O que continua NÃO provado

- **E4/E5.** Nenhuma máquina nativa da matriz (P-70). A persona de escrita **não é equipamento de fabricante**; em produção nenhuma ação é gravável enquanto nenhum modelo de catálogo declarar `error_patterns` (07-T16).
- **Correção automática e ciclo de correção ponta a ponta** (itens 4 e 5): exigem política `fix_*` com `remediation`, opt-in da organização e da regra e autorização de automação (TOTP) e não foram montados no laboratório; a prova é Rust.
- **Webhook e SMTP reais** (item 6): o SERVER real só fala HTTPS com a cadeia pública e SMTP com TLS validado; sem CA configurável na v1 (dívida do 04-T9) o laboratório não tem receptor que o SERVER aceite. Os receptores falsos locais (loopback, CA de teste) são das suítes.
- **Autorização offline vencida no laboratório** (teto mínimo de 900 s): a prova de 13/11/2026 (cenário 4) é anterior; a regra é Rust.
- **Capacidade.** A medição de carga é de um banco descartável em perfil `dev` com a carga que o teste gera; **não** é SLA nem projeção para 10 000 ativos (DEC-015).
- **Terminal, descoberta e topologia** (OND-05) e alertas por e-mail/sino de mudança falha: os tipos `change_failed`/`change_uncertain` ainda estavam `awaiting_04_t5` no 04-T8 quando o contrato foi escrito; o cenário 41 só **observa** os alertas.
