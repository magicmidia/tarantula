# Laboratório 3: personas paginadas corrigidas (trilha ACE34, 13/11/2026)

Trilha `ACE34`, slot de build `e3`, prefixo do laboratório ponta a ponta `tarantula_ace34_` (variável `TARANTULA_E2ELAB_PREFIX`, novidade desta trilha em `tools/e2e-lab/lab_core.py`: duas trilhas não dividem contêineres, pod, rede nem volumes). Fecha o achado 3 do [laboratório ponta a ponta](e2e-linux-lab-13-11-2026.md) (`huawei.vrp` falhava por `step_timeout` pelo caminho de job) e a limitação "as personas paginam por linha" de [LAB-SIMULADORES](../LAB-SIMULADORES.md) 8.x. **E3** (simulador de laboratório): nada aqui é compatibilidade com equipamento (DEC-016/113) nem E4/E5 (P-70: máquinas nativas da matriz continuam sem VMs). Nenhum código de produto foi alterado.

## 1. A causa, confirmada

O diagnóstico da trilha TFIX estava certo: a persona (`personas/engine.py`, `Session.emit`) escrevia o marcador de página **seguido de `\n`** e então bloqueava em `readline()`, esperando uma **linha**. O AGENT (`collector/engine.rs`, `read_loop`) só reconhece a página quando o marcador é a **linha em andamento** (o fim do texto lido) e avança enviando a tecla do modelo (`" "`, `ssh.rs`, `send_key`) **sem** fim de linha. Com o `\n` o marcador nunca era o fim do texto: o AGENT esperava o prompt, a persona esperava um Enter e nenhum lado avançava até o `step_timeout`. O equipamento real deixa o marcador sem quebra e avança com **um** caractere.

## 2. A correção (só a persona)

| Arquivo | Mudança |
|---|---|
| `docs/desenvolvimento/lab-sim/personas/engine.py` | `Session.emit` escreve o marcador **sem** fim de linha, lê **uma** tecla (`LineIO.read_key`: um byte), apaga o marcador (CR, espaços, CR; o mesmo que o `PagerShim` do teste fazia) e segue. `q`, `Q` e Ctrl-C interrompem; qualquer outra tecla avança, inclusive uma linha vazia (Enter): os clientes que avançavam por linha continuam funcionando. |
| `docs/desenvolvimento/lab-sim/personas/telnet_server.py` | `TelnetIO.read_key` (um byte de dados, com a negociação IAC recusada como antes; um CR seguido de LF/NUL já recebido conta como uma tecla). A negociação saiu de `readline` para `_data_byte`, compartilhada. |
| `docs/desenvolvimento/lab-sim/test_engine.py` | `FakeIO.read_key`; os 6 testes de paginação passam a esperar o marcador sem quebra + apagamento; **3 testes novos** (`PagerKeyTests`): um espaço **sem** fim de linha avança todas as páginas do VRP e não sobra prompt extra; `q` como tecla avulsa para e a sessão segue; a tecla Telnet é um byte e CRLF conta como uma. |
| `docs/desenvolvimento/lab-sim/smoke_sim.py` | `paged()` espera o novo marcador; as transcrições exatas por SSH e Telnet continuam comparadas byte a byte. |
| `LAB-SIMULADORES.md`, `lab-sim/README.md` | texto atualizado (a limitação antiga vira nota histórica). |

Sem dependência nova, sem migração, sem mudança de fixture.

## 3. Prova

| Prova | Resultado (saída literal, 13/11/2026) |
|---|---|
| `python -X utf8 -B docs/desenvolvimento/lab-sim/test_engine.py` | `Ran 36 tests ... OK` |
| Mutação do motor (voltar ao `emit` antigo, marcador + quebra + espera de linha) | `executados 3 falhas 2 erros 0`: **morta** pelos testes novos (o que mostra que eles falham quando a lógica quebra) |
| 4 mutações (CR LF como duas teclas; marcador não apagado; `q` não interrompe; marcador com quebra) sobre `PagerKeyTests`, `EngineTests` e `VendorTests` | **4 de 4 mortas** (1, 7, 2 e 7 falhas), controle sem mutação passa (20 testes) |
| Imagem das personas reconstruída por `lab_sim.py up --telnet` (camada `apt` do cache, **sem rede**) e `lab_sim.py smoke-sim --telnet` | `RESULTADO: 103 aprovadas, 0 falhas, 3 não executadas (de 106)`; as 3 são o SNMP v2c pelo host (UDP publicado do Podman no WSL não alcança o host; já registrado) |
| `run_model_evidence.py` (validação do catálogo, motor do AGENT, Net-SNMP) | `validação do catálogo: 14 passed; motor: 1 passed; execuções: 59 aprovadas, 0 falhas, 0 não executadas`; evidência `evidence/20261114T001120Z-catalogo.json` (imagem `5144434b46eb`) |
| `run_evidence.py --telnet` | `testes unitários: PASS; smoke: 103 aprovadas, 0 falhas, 3 não executadas`; evidência `evidence/20261114T001239Z-sim.json` |
| `tools/verificar.py run --suites agent/catalog_lab` (com o `PagerShim` no teste) | `RESUMO: VERDE | passou 1, falhou 0, ignorado 0 | puladas 0 | impedidas 0` |
| **Experimento descartável sem o `PagerShim`**: as duas ocorrências de `PagerShim::new(transport)` de `Tarantula-AGENT/tests/catalog_lab.rs` trocadas por `transport`, `cargo test -p tarantula-agent --test catalog_lab -- --nocapture` com `TARANTULA_TEST_REQUIRE_LAB=1` e `TARANTULA_TEST_LAB_TELNET=1` | `executado: 27 fluxos contra as personas do laboratorio` e `test result: ok. 1 passed; 0 failed`, incluindo `huawei.vrp` por SSH e Telnet, `aruba.*`, `fortinet.fortios` e `juniper.junos` (todas paginam). Arquivo restaurado por `git checkout` (diff vazio) |
| Cenário 1 do laboratório ponta a ponta (SERVER e AGENT reais em contêineres Linux), `huawei.vrp` contra a persona paginada | ver a seção 4 |

## 4. Pelo caminho de job (SERVER e AGENT reais)

Cenário 1 de `tools/e2e-lab/e2e_lab.py run --cenarios 1` (SERVER e AGENT reais em contêineres Linux, prefixo `tarantula_ace34_`), saída literal:

- `coleta com modelo do CATALOGO PAGINADO (huawei.vrp) contra a persona que pagina: job completed (sem step_timeout)`: `state=completed falha=None result={"error_code": null, "observed_skewed": false, "outcome": "unchanged", "version_id": "f7e297df8ee54251851efbc02f0c3f5c"}`
- `o conteudo gravado e a configuracao INTEIRA (todas as paginas) e nao carrega o marcador de pagina`: `61/63 linhas da fixture (63 no total, 24 por pagina) em 1701 bytes; marcador presente: False`
- `RESUMO: cenario 1 EXECUTADO (13/13)` (as 11 verificações de antes mais as 2 novas, que **substituíram** a nota informativa do achado 3).

Antes da correção o mesmo cenário registrava `huawei.vrp` como `failed`/`step_timeout` (e2e-linux-lab, seção 4.1 e 9). As duas linhas que faltam das 63 da fixture não foram isoladas (provavelmente as que o modelo normaliza como voláteis). O `outcome: unchanged` é porque a primeira execução do cenário 1 neste laboratório (13/11/2026, antes de a verificação virar exigência) já tinha gravado a versão com `state=completed`; a coleta é a mesma e o conteúdo conferido é o da versão corrente.

## 5. O `PagerShim` de teste: o que fazer

**Não foi removido.** O experimento acima prova que ele deixou de ser necessário (as personas paginam como o equipamento real e o motor do AGENT passa os 27 fluxos sem ele), mas `Tarantula-AGENT/tests/catalog_lab.rs` e a marcação `adaptacoes`/`ADAPTATION_PAGER` do `run_model_evidence.py` (que torna as execuções que paginaram inelegíveis a `validated_simulator`) mudam juntos e a elegibilidade é decisão do Gerente. Passos, se aprovados: tirar o `PagerShim` do teste (as duas chamadas e o tipo), tirar `ADAPTATION_PAGER` e a coluna de adaptação do runner, rodar `run_model_evidence.py` e `check_docs.py --gerar`. O arquivo do teste fica fora desta trilha.

## 6. Limites

- Persona com PTY em modo canônico (`ssh-lab-pty`): a tecla só chega com Enter (a linha), como num terminal real sem `cbreak`; o roteiro do terminal não pagina (`show version`). Não foi exercitado com paginação.
- Telnet: um CR seguido de LF em segmentos TCP diferentes contaria como duas teclas (o LF extra viraria uma linha vazia); o laboratório envia os dois no mesmo segmento.
- As fixtures e os marcadores continuam **sintéticos** e não conferidos contra a documentação dos fabricantes (LAB-SIMULADORES 8.5): "paginar como o equipamento real" vale para o **mecanismo** (marcador em andamento e uma tecla), não para o texto de cada fabricante.

## 7. Registro: suíte vermelha pré-existente (não causada pela persona)

`agent/lab_write_t15` falha em 6 de 7 testes neste HEAD (`precondition_failed`, nenhuma chamada chega à persona). Com a persona **antiga** e o modelo atual são as mesmas 6 falhas; com os modelos `lab.write-ios.{ssh,telnet}.json` anteriores à TFIX (`48b3463~1`) são `7 passed`. A causa é o ajuste do modelo de laboratório da TFIX (captura da versão no fluxo `running_config`), não esta correção; detalhes e decisão pendente em [ond04-verificacao](../ond04-verificacao.md) (achado 4). Modelos e persona foram restaurados depois do experimento.
