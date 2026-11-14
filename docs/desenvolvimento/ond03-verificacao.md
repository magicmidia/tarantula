# OND-03 — verificação e aceite (03-T22)

Executado em **13/11/2026** sobre o `HEAD` `47fc9f1` (base; as alterações da trilha estão no commit local que o segue) (worktree da trilha `ACE34`, slot de build `e3`, prefixo do laboratório `tarantula_ace34_`, perfil `dev`), por `Tarantula-SERVER/tools/accept_ond03.py`. Este registro consolida só o que foi **executado** nesta máquina de desenvolvimento (Windows 11 Pro, Podman 6.1.0 sobre WSL2, Python 3.13): nível de evidência **E3** (SERVER e AGENT reais em contêineres Linux, mTLS e inscrição reais, personas do laboratório, rede Podman interna) e **E2** (suítes Rust com PostgreSQL 18.6 e NATS 2.15.1 descartáveis do `tools/verificar.py`). **Não é E4/E5**: nenhuma máquina nativa da matriz (P-70), nenhum equipamento de fabricante; simulador não certifica suporte (DEC-016/113) e "compilado" não é "validado" (LIÇÕES 18). O roteiro é o de [QUALIDADE](QUALIDADE.md) ("Aceite do fluxo completo", segundo parágrafo): cadastro, credencial, coleta, versão de configuração, diff, retenção/finalização, **com** falha de autenticação, disco cheio e artefato corrompido, e a varredura de segredo nos logs.

## Veredito

**A onda passa o aceite desta execução, com ressalvas declaradas.** Dos **7 itens**, **6 foram executados** (1, 2, 3, 4, 5, 7) e **1 ficou parcial** (6: ACK perdido e replay só nas suítes Rust e a evidência do cenário offline do laboratório é de 13/11/2026, não reexecutada); todos com veredito **PASSA** e nenhum **FALHA** nem **IMPEDIDO** por ambiente. Cada falha injetada apareceu como **degradação, nunca como sucesso**: a senha errada termina o job `failed` com `authentication_failed` (nenhuma versão nasce, alerta `auth_failure` aberto); o disco com pouco espaço pausa o AGENT e a coleta termina `failed` com `storage_full`; com o volume **100% cheio** a coleta **nunca** termina `completed` (o job fica sem conclusão em 120 s e o AGENT segue de pé); 1 byte adulterado no armazenamento dá `503` e o conteúdo **não** é entregue. A varredura de segredo achou **0** ocorrências dos 55 segredos conhecidos em 8 fontes (logs do SERVER, AGENT, NTS, PostgreSQL, NATS, segundo AGENT e as evidências dos cenários) e **os dois controles positivos acham** o segredo plantado. **Quatro achados** (abaixo) ficam abertos para o Gerente, nenhum de segurança do produto.

### Gates de saída ("cada falha visível como degradação, nunca sucesso")

| Gate | Resultado | Onde |
|---|---|---|
| Uma falha injetada termina em **sucesso** (job `completed`, versão criada ou conteúdo servido) | **não**: autenticação `failed`, disco `failed`/sem conclusão, artefato `503` | itens 2, 3, 4 |
| A falha **não** é visível (sem job `failed`, sem estado de configuração, sem alerta) | **visível** em autenticação (job, `last_attempt` e alerta `auth_failure`) e em disco com pausa (job `storage_full` e `last_attempt`); com o volume 100% cheio só como **job sem conclusão** (achado 4) | itens 2, 3 |
| Segredo plantado aparece onde não deve, ou o controle positivo **não** o acha | **não**: 0 ocorrências de 55 segredos em 8 fontes; controle 1 (contador) e controle 2 (`secret_scan.py`, regra `url-with-password`) acham | item 5 |
| O controle positivo de cada recusa falha (a recusa passaria por erro de montagem) | **não**: coleta com a senha certa completa; coleta antes do enchimento completa; conteúdo restaurado igual ao de antes; conteúdo de outro ativo íntegro | itens 2, 3, 4 |
| Suíte que o roteiro cita passou "verde" **pulando** o caso | ver "Executados × ignorados" (3 puladas, declaradas) | item 3 e 6 |

## Como reproduzir

```
# laboratório de personas e laboratório ponta a ponta (imagem Linux, ~10 min na primeira vez; sem rede além do cache de imagens)
python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py up --telnet
set TARANTULA_E2ELAB_PREFIX=tarantula_ace34_ & set TARANTULA_E2ELAB_TARGET_VOLUME=tarantula_ace34_target
python -X utf8 tools/e2e-lab/e2e_lab.py build
python -X utf8 tools/e2e-lab/e2e_lab.py up
# aceite
set CARGO_TARGET_DIR=C:/tarantula-target-e3
python -X utf8 Tarantula-SERVER/tools/accept_ond03.py --md .local/accept_ond03/resultados.md
# limpeza
python -X utf8 tools/e2e-lab/e2e_lab.py down --purge
python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py down --purge
```

O script roda **uma** vez `tools/verificar.py run --suites ...` (banco/NATS descartáveis do próprio verificar), os cenários 31 a 34 de `tools/e2e-lab/lab_ace.py` contra o laboratório no ar, o `storage_guard` no contêiner Linux com um tmpfs de 16 MiB (volume de compilação **próprio**, `tarantula_ace34_linux`; nunca o `tarantula-linux-target` de `tools/agent-linux-test.py`) e a varredura de segredo. Opções: `--itens 1,2`, `--reusar-suites`, `--sem-laboratorio`, `--sem-linux`, `--md ARQUIVO`, `--autoteste`. O relatório bruto fica em `.local/accept_ond03/` (ignorado pelo Git): `resultado.json`, `resultado.txt`, `suites.json`, `logs/`. Código de saída: 0 nenhum item falhou, 1 algum falhou, 2 uso/ambiente. Nunca toca em `tarantula_lab`, `down.ps1`, `tarantula-ond01-visual-*`, `tarantula-linux-target`, `tarantula-ond00-*` nem `tarantula_vfy_*` (exceto **usar** o PostgreSQL/NATS do verificar). Segredos de laboratório ficam só em `.local/` e nunca saem em log, saída ou este documento.

## O que cada cenário injeta (de fora, sem tocar em código de produto)

| Falha | Como é provocada | Onde |
|---|---|---|
| Autenticação | ativo cadastrado com uma **senha errada** na persona `ssh-mikrotik` (o segredo plantado é procurado em todos os logs) | `lab_ace.ace03_autenticacao` |
| Disco cheio | um **segundo AGENT** real (identidade e inscrição próprias) com o `state_dir` num **tmpfs de 16 MiB** (`--tmpfs`), `[storage]` com limiares compatíveis; o volume é enchido com `dd` até sobrar menos que o piso de pausa e depois até o ENOSPC | `lab_ace.ace03_disco` |
| Artefato corrompido | **1 byte** de cada arquivo novo em `/srv/artifacts` trocado (cabeçalho e meio), restaurado depois | `lab_ace.ace03_artefato` |

## Resultado por item (gerado por `accept_ond03.py --md`, 13/11/2026)

Cada item traz a suíte, a saída literal curta de cada verificação do laboratório (`[ok]`/`[FALHOU]`, tipo, evidência) e o estado. O relatório bruto fica em `.local/accept_ond03/` e não é versionado.

| # | Item | Veredito | Estado | Achados |
|---:|---|---|---|---:|
| 1 | Fluxo completo: cadastro, credencial, coleta, versao, diff, retencao e finalizacao | **PASSA** | EXECUTADO | 0 |
| 2 | Falha de autenticacao e visivel como degradacao, nunca sucesso | **PASSA** | EXECUTADO | 0 |
| 3 | Disco cheio: coleta nova falha visivel, nada e descartado, recupera ao liberar espaco | **PASSA** | EXECUTADO | 0 |
| 4 | Artefato corrompido: erro visivel, nunca servido como sucesso | **PASSA** | EXECUTADO | 0 |
| 5 | Varredura de segredo nos logs (com controle positivo) | **PASSA** | EXECUTADO | 0 |
| 6 | Roteiro offline: SERVER ausente, reinicio, ACK perdido e replay (suites + evidencia anterior) | **PASSA (parcial: ver impedimento)** | PARCIAL | 0 |
| 7 | Relogio regressivo: nenhuma validade extra (DEC-036) | **PASSA** | EXECUTADO | 0 |

#### 1. Fluxo completo: cadastro, credencial, coleta, versao, diff, retencao e finalizacao

Veredito: **PASSA** (estado EXECUTADO).

- suites: 129 testes em 7 suite(s) (server/collections_api, server/config_ingest, server/diff, server/diff_api, server/retention, server/credentials, server/assets_api); estados {'ok': 129}
- laboratorio: cenario 31 EXECUTADO, 17/17 verificacoes
  - [ok] (positivo) cadastro: o ativo existe com hostname, IP interno da persona e o cadastro ativo -- HTTP 200 ip=10.89.2.13 status=active
  - [ok] (positivo) credencial cadastrada e vinculada ao ativo; a leitura NUNCA devolve o segredo -- HTTP 200 campos=['created_at_unix_seconds', 'description', 'expires_at_unix_seconds', 'id', 'name', 'organization_id', 'purpose', 'revision', 'secret_revision', 'state', 'type', 'updated_at_unix_seconds', 'username']
  - [ok] (positivo) coleta 1 (AGENT real, persona de escrita): job completed e versao 1 gravada -- state=completed result={"error_code": null, "observed_skewed": false, "outcome": "changed", "version_id": "c490d879c2e04040a5500c0fc26683fa"}
  - [ok] (positivo) versao corrente gravada com hashes e contagem 1 -- versoes=1 atual=['c490d879']
  - [ok] (positivo) mudanca de configuracao no equipamento (grant + TOTP + autorizacao assinada): completed -- confirmacao=HTTP 200 estado=completed eventos=['requested', 'authorized', 'prepared', 'started', 'verifying', 'completed']
  - [ok] (positivo) leitura independente no equipamento: a VLAN 131 existe -- {"131": "ACE-FLUXO-131"}
  - [ok] (positivo) coleta 2: a configuracao nova vira versao (a historia cresce, a anterior nao some) -- versoes 1->2 outcome=unchanged
  - [ok] (positivo) diff entre a versao 1 e a atual mostra a VLAN acrescentada (nada removido) -- HTTP 200 resumo={'added': 3, 'removed': 0, 'changed': 0}
  - [ok] (negativo) controle: a mesma versao contra si mesma e identica (o diff nao inventa mudanca) -- HTTP 200
  - [ok] (observacao) retencao desligada por padrao (nada e apagado enquanto desligada, DEC-027) -- {"enabled": false, "keep_versions": null, "max_age_days": null, "organization_id": "c0d71f5f-8576-4be2-8bc8-ec9833501404", "revision": 7}
  - [ok] (positivo) what-if (keep_versions=1) mostra o que sairia e NAO grava nada -- HTTP 200 totals={'artifact_bytes': 0, 'artifacts': 0, 'assets': 5, 'assets_with_protected_versions': 0, 'logical_bytes': 37995, 'versions': 26, 'versions_in_grace': 26, 'versions_protected': 0}
  - [ok] (positivo) politica de retencao ligada (keep_versions=1) por administrador -- HTTP 200 {"enabled": true, "keep_versions": 1, "max_age_days": null, "organization_id": "c0d71f5f-8576-4be2-8bc8-ec9833501404", "revision": 8}
  - [ok] (positivo) execucao da retencao: a versao corrente e a historia continuam (carencia de 24 h da politica nova; nunca apaga a corrente) -- HTTP 200 {"artifact_bytes": 0, "artifacts": 0, "assets": 0, "collections": 0, "complete": true, "files_failed": 0, "files_removed": 0, "logical_bytes": 0, "organization_id": "c0d71f5f-8576-4be2-8bc8-ec9833501404", "tombstones_removed": 0, "versions" versoes 2-
  - [ok] (positivo) o conteudo da versao corrente continua legivel e identico apos a retencao -- 456 bytes
  - [ok] (positivo) finalizacao: o ativo e desativado (decommissioned) por administrador -- HTTP 200
  - [ok] (negativo) ativo desativado: nova coleta e RECUSADA (nao vira sucesso) -- HTTP 422 asset_unavailable
  - [ok] (positivo) a historia de versoes do ativo desativado continua consultavel -- versoes=2
- o que o laboratorio nao alcanca: retencao com versoes ANTIGAS removidas (carencia de 24 h da politica nova) -- provada em Rust (`retention`); diff de duas versoes pela WEB; exportacao Git (sem `git` na imagem de laboratorio).

#### 2. Falha de autenticacao e visivel como degradacao, nunca sucesso

Veredito: **PASSA** (estado EXECUTADO).

- suites: 21 testes em 2 suite(s) (agent/collector_ssh_lab, server/alerts_sources); estados {'ok': 21}
- laboratorio: cenario 32 EXECUTADO, 7/7 verificacoes
  - [ok] (negativo) coleta com a SENHA ERRADA: o job termina failed (nunca completed) -- state=failed falha=authentication_failed result={"error_code": "authentication_failed", "observed_skewed": false, "outcome": "failed", "version_id": null}
  - [ok] (observacao) o codigo de falha e de autenticacao (nao um erro generico) -- failure_code=authentication_failed
  - [ok] (negativo) nenhuma versao de configuracao nasce da coleta que falhou -- versoes=0
  - [ok] (positivo) o estado de configuracao do ativo mostra a tentativa recente FALHA e nenhuma coleta bem-sucedida (degradacao visivel) -- HTTP 200 {"asset_id": "f132fd45-1a91-4502-88a9-2d328c4757d6", "current_version": null, "last_attempt": {"error_code": "authentication_failed", "observed_at_unix_seconds": 1794619855, "ok": false}, "last_collected_at_unix_seconds": null, "last_collection": {"du
  - [ok] (observacao) alerta de coleta falha para este ativo (04-T8) -- HTTP 200 alertas do ativo=[('auth_failure', 'open')]
  - [ok] (positivo) controle positivo: a mesma persona com a senha CERTA coleta (completed) -- state=completed
  - [ok] (negativo) a senha errada plantada nao aparece em nenhum log do SERVER nem do AGENT, nem na resposta do job -- ocorrencias=0 (logs 539060 bytes)

#### 3. Disco cheio: coleta nova falha visivel, nada e descartado, recupera ao liberar espaco

Veredito: **PASSA** (estado EXECUTADO).

- suites (Windows: o ENOSPC fisico fica de fora, ver abaixo): 15 testes em 1 suite(s) (agent/storage_guard); estados {'ok': 15}
- Linux (Podman, tmpfs de 16 MiB em TARANTULA_TEST_SMALL_VOLUME, `cargo test -p tarantula-agent --test storage_guard --test artifacts`): codigo 0; test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.92s || test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.23s
- laboratorio (segundo AGENT com o estado num tmpfs de 16 MiB): cenario 34 EXECUTADO, 10/10 verificacoes
  - [ok] (positivo) segundo AGENT (estado em tmpfs de 16 MiB) inscrito por mTLS e online -- presence=online livre=14328 KiB
  - [ok] (positivo) controle: com espaco livre a coleta pelo AGENT pequeno conclui -- state=completed falha=None livre=13724 KiB
  - [ok] (positivo) o AGENT detecta o pouco espaco livre e PAUSA (log storage_paused) sem cair -- livre=1488 KiB
  - [ok] (negativo) coleta nova com o disco CHEIO: o job termina FAILED (storage_full), nunca completed -- state=failed falha=storage_full result={"error_code": "storage_full", "observed_skewed": false, "outcome": "failed", "version_id": null}
  - [ok] (negativo) nenhuma versao nova nasce da coleta sem espaco; a historia anterior continua -- versoes 1->1
  - [ok] (negativo) volume 100% CHEIO (ENOSPC fisico): a coleta NUNCA termina completed (falha ou fica sem conclusao) e o AGENT continua de pe -- livre=0 KiB state=sem_conclusao falha=o job nao terminou em 120 s (tempo esgotado esperando job da coleta ace-disco-9d9b) agent_up=True
  - [ok] (positivo) o estado de configuracao do ativo mostra a ultima tentativa FALHA (degradacao visivel ao operador) -- {"error_code": "storage_full", "observed_at_unix_seconds": 1794620013, "ok": false}
  - [ok] (positivo) liberado o espaco o AGENT RETOMA (log storage_resumed) -- livre=13628 KiB
  - [ok] (positivo) depois de liberar o espaco a coleta volta a concluir (nada preso) -- state=completed outcome=unchanged
  - [ok] (positivo) a versao anterior segue legivel (nada foi descartado para abrir espaco, DEC-025) -- versoes=1
  - nota: limite: o heartbeat nao leva o estado de armazenamento (agent-disco.md); a degradacao visivel ao operador e o job `failed` com `storage_full` e o log do AGENT. A preservacao de pendencias duraveis e a retomada com a reserva recriada estao provadas em Rust (`agent/storage_guard`).

#### 4. Artefato corrompido: erro visivel, nunca servido como sucesso

Veredito: **PASSA** (estado EXECUTADO).

- suites: 38 testes em 4 suite(s) (server/artifacts, agent/artifacts, agent/artifacts_e2e, server/evaluation); estados {'ok': 38}
- laboratorio: cenario 33 EXECUTADO, 13/13 verificacoes
  - [ok] (positivo) coleta nova cria a versao e arquivos novos no armazenamento de artefatos -- state=completed arquivos novos=47
  - [ok] (positivo) antes da adulteracao: o conteudo e servido (controle) -- 1528 bytes
  - [ok] (negativo) 1 byte adulterado em o PRIMEIRO byte (cabecalho do arquivo): 503 e o conteudo NAO e entregue (nunca 200) -- HTTP 503 database_unavailable campos=['code', 'detail', 'status', 'title', 'type'] (codigo documentado: artifact_corrupt)
  - [ok] (negativo) a representacao bruta (administrador) tambem recusa (inicio) -- HTTP 503 database_unavailable
  - [ok] (observacao) cabecalho adulterado: o codigo devolvido pelo SERVER -- code=database_unavailable (o contrato documenta `artifact_corrupt` para conteudo que falha a verificacao)
  - [ok] (observacao) a lista de versoes continua respondendo (inicio): o dano e do artefato, nao do cadastro -- versoes=1
  - [ok] (positivo) restaurado o byte original (inicio), o mesmo conteudo volta, igual ao de antes (a adulteracao era a causa) -- HTTP 200
  - [ok] (negativo) 1 byte adulterado em um byte do MEIO (carga): 503 e o conteudo NAO e entregue (nunca 200) -- HTTP 503 artifact_corrupt campos=['code', 'detail', 'status', 'title', 'type'] (codigo documentado: artifact_corrupt)
  - [ok] (negativo) a representacao bruta (administrador) tambem recusa (meio) -- HTTP 503 artifact_corrupt
  - [ok] (observacao) a carga adulterada e o caso do codigo documentado `artifact_corrupt` -- code=artifact_corrupt
  - [ok] (observacao) a lista de versoes continua respondendo (meio): o dano e do artefato, nao do cadastro -- versoes=1
  - [ok] (positivo) restaurado o byte original (meio), o mesmo conteudo volta, igual ao de antes (a adulteracao era a causa) -- HTTP 200
  - [ok] (positivo) o dano nao se espalha: o conteudo de OUTRO ativo continuou integro e servido -- ativo `mikrotik` do laboratorio
  - nota: ACHADO (nao e falha de seguranca: continua fechado, 503): cabecalho do arquivo adulterado devolve `database_unavailable` em vez de `artifact_corrupt`; causa provavel `Tarantula-SERVER/src/artifact_service.rs:1009-1011` (`open_read` com erro vira `Problem::unavailable()`); so a carga adulterada (verificada ao ler) devolve `artifact_corrupt`.
- nao alcancado: artefato corrompido no SPOOL do AGENT (antes do upload) e o hash divergente no upload: `agent/artifacts`, `agent/artifacts_e2e` (e `server/artifacts`) -- contados acima.

#### 5. Varredura de segredo nos logs (com controle positivo)

Veredito: **PASSA** (estado EXECUTADO).

- logs varridos: server 461443 B, agent 133519 B, nts 19488 B, postgres 11943 B, nats 1690 B, client 0 B, agent_small.log 4070 B, evidencias_dos_cenarios 9870 B; 55 segredos conhecidos do laboratorio (so contagem, nunca impressos)
- ocorrencias dos segredos conhecidos por log: {'server': 0, 'agent': 0, 'nts': 0, 'postgres': 0, 'nats': 0, 'client': 0, 'agent_small.log': 0, 'evidencias_dos_cenarios': 0}
- controle positivo 1 (segredo conhecido plantado numa COPIA do log do SERVER): ocorrencias=1 (tem de ser >= 1): ok
- secret_scan.py scan --extra logs/ => codigo 0; arquivos versionados lidos: 1621; achados brutos: 66; na allowlist: 66 | OK: nenhum achado fora da allowlist
- controle positivo 2 (URL com senha plantada numa COPIA do log, mesmo scan): codigo 1 (tem de ser 1, regra url-with-password): ok
- limite: varre texto de log e as evidencias dos cenarios; NAO varre a memoria dos processos nem o disco do banco (a varredura ponta a ponta de tabelas/artefatos com a senha plantada e Rust: `credentials`, `credential_delivery`, `evaluation`).

#### 6. Roteiro offline: SERVER ausente, reinicio, ACK perdido e replay (suites + evidencia anterior)

Veredito: **PASSA (parcial: ver impedimento)** (estado PARCIAL).

- suites: 103 testes em 6 suite(s) (agent/spool_recovery, agent/session_protocol, agent/schedule_e2e, agent/jobs_e2e, server/dispatch, server/outbox); estados {'ok': 103}
- evidencia ANTERIOR do laboratorio ponta a ponta (NAO reexecutada nesta rodada: o cenario 4 espera 15 min): SERVER parado 75 s, AGENT segue vivo (`sync_unavailable`), volta (`sync_restored`) e entrega `8/8/0` e `4/4/0`; AGENT parado e religado conclui o mesmo job pendente; ver `homologacao/e2e-linux-lab-13-11-2026.md` 4.4
- **Impedimento/limite:** ACK perdido, replay e relogio alterado so existem nas suites Rust (nenhum cenario do laboratorio perde ACK de proposito); a prova de 30 dias offline e dimensionamento nao existe (P-70: sem VMs da matriz)

#### 7. Relogio regressivo: nenhuma validade extra (DEC-036)

Veredito: **PASSA** (estado EXECUTADO).

- suites: 24 testes em 3 suite(s) (agent/time_anchor, agent/time_anchor_ahead, agent/nts_time); estados {'ok': 24}
- regra: apos reinicio com relogio regressivo o AGENT recusa a amostra e fica `Untrusted`; autorizacao/credencial nao ganha validade (`time_anchor`, `time_anchor_ahead`); fonte NTS autenticada (`nts_time`).
- **Impedimento/limite:** o mecanismo da referencia entre reinicios e a protecao do relogio do SO continuam PEN-018 (QUALIDADE.md); regressao de relogio de VM/host Windows nao exercitada (sem VM da matriz)

## Executados × ignorados (suítes)

`python -X utf8 tools/verificar.py run --suites <24 suítes>` em 13/11/2026 (192 s): **`RESUMO: VERDE COM RESSALVAS | passou 330, falhou 0, ignorado 0 | puladas 3 em 3 suíte(s) | impedidas 0`**; fmt e clippy (`agent,server`) limpos; `TARANTULA_TEST_REQUIRE_DB=1` definido pelo verificar para toda suíte com banco (falha em vez de pular). Por suíte (todas `ok`): `server/collections_api`, `config_ingest`, `diff`, `diff_api`, `retention`, `credentials`, `assets_api` somam 129 (item 1); `agent/collector_ssh_lab` e `server/alerts_sources` 21 (2); `agent/storage_guard` 15 (3); `server/artifacts`, `agent/artifacts`, `agent/artifacts_e2e` e `server/evaluation` 38 (4); `agent/spool_recovery`, `session_protocol`, `schedule_e2e`, `jobs_e2e` e `server/dispatch`, `outbox` 103 (6); `agent/time_anchor`, `time_anchor_ahead`, `nts_time` 24 (7). **Puladas (3), todas explicadas:** `agent/artifacts` e `agent/storage_guard` (1 cada, `TARANTULA_TEST_SMALL_VOLUME` não definida no Windows: são os ENOSPC físicos, que o item 3 roda **no Linux** (contêiner Rust, tmpfs de 16 MiB, volume de compilação próprio): `storage_guard` 15 e `artifacts` 7 testes, 0 falhas, 0 ignorados, nenhum pulado) e `agent/schedule_e2e` (1: "no zone changes its clock in the next 40 days", teste de horário de verão sem zona com mudança próxima; **não executado**, sem relação com o roteiro além da agenda).


## Achados para o Gerente (nada foi corrigido: a trilha não altera código de produto)

1. **Cabeçalho do artefato adulterado devolve o código errado, mas fecha.** Com o **primeiro byte** de cada arquivo novo em `/srv/artifacts` trocado, `GET .../versions/{id}/content` responde `503` com o código **`database_unavailable`**; com um byte do **meio** (a carga), responde `503 artifact_corrupt`, que é o documentado em `Tarantula-SERVER/protocol/admin.openapi.yaml` (`getAssetVersionContent`: "the content is verified against its SHA-256 before it is served (`503 artifact_corrupt`)"). Nos dois casos o conteúdo **não** é entregue e restaurar o byte devolve o mesmo texto (a adulteração era a causa). Causa provável (hipótese, não isolada alterando o produto): `Tarantula-SERVER/src/artifact_service.rs:1009-1011`, onde o erro de `open_read` vira `Problem::unavailable()`; só a leitura em blocos verifica o hash e devolve `artifact_corrupt` (`src/config_versions.rs:487-494`). Gravidade baixa (diagnóstico enganoso: um operador procuraria o banco), sem efeito de segurança.
2. **O estado de armazenamento do AGENT não chega ao SERVER.** O disco cheio é visível ao operador pelo **job `failed` com `storage_full`**, pelo estado de configuração do ativo (`last_attempt`) e pelo alerta, mas o heartbeat não leva o espaço livre nem a pausa (`docs/desenvolvimento/agent-disco.md`, "Estado consultável"); um ativo cuja coleta é **agendada** e não é pedida por pessoa só mostraria a falta de coleta nova. Já registrado como dívida (G1: mudança de protocolo); o aceite não a fecha.
3. **`verificar.py selftest` sai com 30/31** neste HEAD: `tabela: todo módulo do SERVER tem regra ou é hub ['automation', 'automation_api']` (as duas fontes da trilha `AUTO` não estão na tabela arquivo→suítes de `tools/verificar.py`). Pré-existente, fora desta trilha; o efeito é `--afetados` tratar mudança em `automation*.rs` como "sem regra" (roda o crate inteiro).

4. **Com o volume 100% cheio o job de coleta não termina nem como `failed`.** Com pouco espaço livre (1,5 MiB num tmpfs de 16 MiB, abaixo do piso de pausa de 3 MiB) a guarda pausa e a coleta termina `failed` com `storage_full` (visível). Com o volume **cheio de verdade** (0 KiB livres) a coleta pedida ficou **sem conclusão** por 120 s (`state` nunca `completed`; o AGENT continuou de pé; liberado o espaço, o log `storage_resumed` apareceu e a coleta seguinte completou). Não vira sucesso, mas também **não vira falha visível** no SERVER enquanto durar: é o limite do achado 2 (o SERVER só vê "o job não concluiu"). Hipótese não isolada: sem espaço nem para gravar o resultado/a falha o AGENT não tem como reportar; a reserva crítica (`critical_reserve_mib`, aqui 1 MiB) é liberada para escritas críticas, não para uma coleta nova. Provas em Rust do ENOSPC físico (reserva liberada, pendências preservadas, retomada): `agent/storage_guard::physical_enospc_releases_the_reserve_keeps_pending_and_recovers`, executada **no Linux** (item 3).

## O que continua NÃO provado

- **E4/E5.** Nenhuma máquina nativa da matriz (DEC-018/039/040; P-70); AGENT e SERVER rodaram em Debian bookworm de contêiner, sem systemd, como root. A persona e o servidor NTS do laboratório são do repositório e **não** são equipamento nem relógio reais.
- **Disco cheio no Windows** (VHD pequeno, Windows Server) e cotas por organização (M4 do 02-T15, sem valor aprovado). O ENOSPC do aceite é de tmpfs no Linux.
- **ACK perdido, replay duplicado e relógio alterado** só existem nas suítes Rust (item 6): nenhum cenário do laboratório perde ACK de propósito. Ensaio de **30 dias offline** e dimensionamento: não há.
- **Retenção que remove versões antigas** no laboratório: a política nova tem **carência de 24 h** (contada pelo banco); a remoção real é de Rust (`retention`).
- **Diff pela WEB**, exportação Git (a imagem de laboratório não tem `git`) e S3.
- **Hardware dos fabricantes aprovados** (QUALIDADE: "simulador não certifica suporte físico").
- A varredura de segredo olha **texto de log** (e as evidências dos cenários); não olha memória de processo nem disco do PostgreSQL (isso é das suítes: `credentials`, `credential_delivery`, `evaluation`).
