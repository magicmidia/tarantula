# Motor de coleta do AGENT (OND-03, 03-T4)

Código: `Tarantula-AGENT/src/collector/{mod,engine,expect,normalize,sanitize,facts}.rs`. Testes: unitários dos módulos e `Tarantula-AGENT/tests/collector_{engine,fixtures,inject,fuzz}.rs` (apoio em `tests/collector_support/`). Modelo executado: `tarantula.model/v1` do crate `tarantula-device-model` ([CONTRATO-OND-03](../arquitetura/CONTRATO-OND-03.md), [seção 1](../arquitetura/ond03/03-T3-modelos.md)), aberto pelo AGENT com `Published::open`.

**Estado em uma linha:** o motor está implementado e testado contra um transporte **roteirizado em memória** (`FakeTransport`) e fixtures sintéticas do laboratório. **Nada foi homologado contra SSH, Telnet ou equipamento** (não existem transportes reais: 03-T5..T8) e nenhuma compatibilidade com fabricante é declarada (DEC-016/017/113). (Atualização 03-T5: o transporte SSH existe e foi exercitado contra as personas SSH do laboratório; ver [agent-ssh.md](agent-ssh.md). A frase acima descreve o estado da 03-T4.)

## 1. Decidido (semântica congelada aqui)

O contrato 1.5/1.16 deixou para esta tarefa "onde cada padrão se aplica". Decisões:

- **Todo padrão do modelo é de LINHA**: `volatile_lines`, `sanitization.*.pattern` e extração de fatos por regex rodam em cada linha, sem `(?m)`; `^`/`$` são início/fim de linha. Um segredo que atravessa linhas (chave PEM) não é expressável: o modelo precisa de uma regra por linha.
- **`expect`/`capture.until`/`paginate.pattern` valem só para a linha em andamento** (depois do último `\n`), renderizada como um terminal a mostraria (ANSI removido, `\r` volta o cursor, `\b` recua) e limitada a 1 KiB. O padrão precisa casar a linha em andamento **inteira** (o motor o compila como `\A(?:fonte)\z` com os mesmos tetos de `pattern::compile`): `interface description SW1#` não é o prompt `[A-Za-z0-9_-]+# ?$`. Texto parecido com o prompt no meio de uma linha, numa linha já terminada, ou no fim de uma linha maior que a janela de 1 KiB, nunca encerra o passo. Consequência para a autoria: o padrão de `expect`/`until`/`paginate` descreve a linha toda (`Password: ?$`, `--More--`), não um sufixo dela.
- **Prompt aprendido**: o texto exato (renderizado) da linha em andamento no último `expect` bem-sucedido do `session_init` é guardado; o fim de cada **captura** cujo `until` casa esse texto exige **igualdade** com ele (um equipamento que "fala" como um prompt, ou um modo diferente, não encerra a captura). Se o `session_init` termina em outro tipo de linha (`Password: `), ou não há `expect` nele, só vale a âncora de linha inteira. Efeito: um fluxo que muda de modo (`(config)#`) precisa de `session_init`/modelo coerente com isso.
- **Casamento é provisório; o silêncio confirma, medido pelo motor.** Depois de um possível prompt/marca de página o motor espera `EngineConfig::settle` (padrão **300 ms**) sem novos bytes, no **relógio do próprio motor**: um `Timeout` devolvido pelo transporte antes de `settle` ter passado é tratado como leitura perdida e a leitura é repetida com o tempo restante (o mesmo vale para as leituras comuns); `Closed` durante a confirmação é **erro** (um prompt nunca é aceito sobre sessão encerrada). Se chegar mais texto o passo continua. Compromisso: um prompt falso que chegue em duas leituras separadas por mais que `settle` é aceito, e cada página paginada custa `settle` (2 000 páginas = 600 s: o `timeout_ms` do `capture` de um modelo que pagina muito precisa refletir isso). **Proposta de campo** (não implementada; o esquema `tarantula.model/v1` não tem o campo e mudá-lo é decisão do contrato): `limits.settle_ms` (inteiro, 50 a 5 000), por modelo; até lá o valor vem só de `EngineConfig`.
- **Paginação**: ao confirmar `paginate.pattern`, o motor envia `paginate.send` **sem fim de linha** (`send_key`), conta a página (acima de `max_pages`: `LimitExceeded(Pages)`) e recomeça a busca depois da tecla. A marca só some da representação normalizada quando é a linha inteira (o caso real: `--More--` sozinho); `foo --More--` fica como está.
- **Eco**: se a captura segue um `send` não secreto e a primeira linha termina com o comando, ela é descartada (cobre `prompt + eco`). Sem eco do equipamento nada é descartado. A **última** linha é descartada se casa `until` (o prompt).
- **Fim de linha**: `\r\n`, `\n`, `\r\r\n` viram `\n`; `\r` isolado é retorno de cursor (sobrescreve), não quebra de linha.
- **Tetos** (o que o modelo declara, dentro dos tetos do contrato): `max_bytes`/`max_lines` por captura e do fluxo todo (`session_init` + fluxo = uma execução), `max_pages`, `timeout_ms`/`step_timeout_ms` por passo (prazo **total** do passo, não de ociosidade) e `max_duration_ms` da execução. Estouro de bytes/linhas/páginas/duração = `LimitExceeded{limit, step}`; prazo do passo = `Timeout{step}`. As leituras pedem ao transporte no máximo `teto restante + 1` bytes: a memória retida nunca passa de `teto + 1`.
- **Parcial nunca é sucesso**: `run_flow` devolve `Result<CollectionOutcome, CollectFailure>`; `CollectFailure.partial` traz o que existia (capturas com `complete: false`, registro de passos, `status = Partial(erro)`, **sem fatos**). Depois de qualquer falha a sessão fica **inutilizada** (`Transport(Closed)` nas chamadas seguintes): sobras no transporte contaminariam a próxima coleta.
- **Segredos**: `password` e `enable_secret` nunca aparecem em erro, `Debug`, registro de passos (`detail` do envio secreto é `<secret>`; os demais mostram o texto do MODELO, com `{{...}}` literal) nem em representação retida. As ocorrências literais desses valores na saída recebida são trocadas por `********` (marca de **tamanho fixo**: o comprimento da senha não vaza; ocorrências que se tocam viram uma marca; KMP, linear) na bruta e, de novo, nas representações normalizada e sanitizada (segunda barreira: o segredo pode chegar partido por ANSI e só se formar depois da renderização). **Só valores com 6 caracteres ou mais** são trocados (abaixo disso apagaria texto comum): com credencial curta o registro do passo `capture` leva `note = short_secret_not_scrubbed` e a proteção depende só das regras `sanitization` do modelo. `Capture.scrubbed` conta os trechos trocados; diferente de zero significa que o texto retido **não é** o que o equipamento enviou, e a restauração futura (OND-04) deve recusar essa captura. Numa captura **interrompida**, o sufixo da bruta que seja prefixo de uma credencial também é trocado (a saída pode ter sido cortada no meio do segredo). Credencial vazia, com mais de 256 caracteres, com controle, invisível ou de direção é recusada **antes** de qualquer envio.
- **Interpolação**: `{{nome}}` é substituído uma vez (o valor inserido nunca é reexpandido), com texto final ≤ 4 096 bytes e sem controle. Em fluxos: `username`/`password`/`enable_secret`, e `password`/`enable_secret` exigem `secret: true` (`SecretFlagRequired`). Em comandos de ação (OND-04): `render_action_command` só aceita `{{nome}}` de parâmetro declarado e valor aprovado por **`Param::accepts`**; o erro leva só o nome do parâmetro.
- **Fatos** saem do texto **sanitizado** (nunca do que a redação removeu), por linha (regex), por RFC 6901 (JSON) ou por linha `<oid> = <valor>` (formato provisório que os transportes SNMP devem produzir). Valor: uma linha, 1 a 256 caracteres, sem controle/invisível; o que não cabe vai para `missing_facts`.
- **Hashes**: SHA-256 (`tarantula_device_model::sha256`) de cada representação, por captura. A bruta preserva ANSI/CRLF/eco/prompt/marcas de página; a normalizada é função pura da bruta (sem segredos conhecidos e sem linhas voláteis); a sanitizada é a normalizada com as redações do modelo. A normalização é idempotente e independe do fim de linha, de ANSI e do tamanho das leituras.
- **Redação** não pode multiplicar o texto além de `max_bytes` (`LimitExceeded(Bytes)`). O estouro **não perde a captura** (volta com `complete: false` e sanitizada vazia) e **não troca** o erro de leitura que já existia.

### Transporte abstrato

`trait Transport` (async, `Send`): `send_line(&str)` (o transporte acrescenta o fim de linha e **nunca registra o argumento**), `send_key(&str)` (sem fim de linha), `read_chunk(max_bytes, timeout)` (1 a `max_bytes` bytes, `Timeout` ou `Closed`) e `close()`. **Exigência de cancel-safety** (documentada no trait e em `read_chunk`): o motor impõe os prazos por conta própria (`tokio::time::timeout` com 50 ms de folga) e descarta o futuro que passar do prazo; cancelar `read_chunk` nunca pode perder bytes já recebidos e cancelar um envio não pode deixar a sessão inconsistente. Desvio do pedido: no lugar de `read_until` o transporte entrega bytes e o **motor** procura o padrão (precisa ver bytes parciais para o prompt falso, os tetos e o `settle`).

### Autoria do modelo (consequência)

Cada `send` precisa ser seguido de um `expect`/`capture` que consuma o prompt seguinte; o motor lê só nos passos de leitura, então um `send` sem leitura deixa eco e prompt na entrada do passo seguinte (o exemplo `cli-minimal.json` tem `terminal length 0` sem `expect`: serve ao esquema, não como modelo de produção).

## 2. Implementado

`Collector::new(&Published, Transport, Credentials, EngineConfig)` compila uma vez as expressões válidas para qualquer fluxo (voláteis, redações, fatos) e recusa o modelo inteiro se alguma exceder os tetos; `run_flow(nome)` executa `session_init` (uma vez por sessão) e o fluxo; fluxos `rest`/`snmp` retornam `UnsupportedTransport`. `FakeTransport` + `Event` (`Data`, `Quiet`, `EarlyTimeout`, `Eof`, `Stall`, `Endless`, `Delay`, `AfterSends`) ficam no crate para os testes dos transportes reais reusarem. `Quiet` espera de fato o `timeout` pedido (como um transporte correto); `EarlyTimeout` devolve `Timeout` na hora (transporte defeituoso). Os testes de prazo usam `#[tokio::test(start_paused = true)]` (feature `test-util` do tokio já fixado, só em `dev-dependencies`): tempo virtual, determinístico e instantâneo. Não implementado, por escopo: transportes reais, entrega ao SERVER/spool, supervisor, `request`/`snmp_*`, execução de ações.

## 3. Testado (executado)

- **Unitário** (`cargo test -p tarantula-agent --lib collector`): renderização de terminal, ANSI/OSC sem engolir quebra de linha, UTF-8 inválido, idempotência, linha em andamento/âncora de fim de linha, corte de marca de página, janela limitada do leitor, KMP do apagamento (marca fixa, fusão, sufixo parcial), `push_checked`/`interpolate` direto (teto antes de cada escrita, capacidade intacta, controle vindo do valor), redação por linha e teto de expansão, extração de fatos.
- **Motor** (`collector_engine.rs`): fluxo completo com `session_init`, três representações e hashes distintos, registro de passos sem segredo, `session_init` uma vez, hashes iguais com `\r\n`/`\n`/`\r\r\n`/ANSI, saída parcial (sessão fechada e prazo), prompt falso partido entre leituras e linha terminada igual ao prompt, paginação (teclas enviadas, representação igual à sem paginação), marca no meio de linha, estouro de páginas/bytes/linhas/bytes do modelo, limite exato, prazo do passo e do fluxo com transporte que ignora o prazo (`Stall`), prompt só de linha inteira (pausa de 500 ms no meio da linha; linha maior que a janela), prompt aprendido no `session_init` (e ignorado quando de outro tipo), silêncio medido pelo motor (`EarlyTimeout`, dado dentro da janela de `settle`, `Eof` na confirmação), credencial curta, `scrubbed`, sufixo de segredo cortado numa captura parcial, estouro da redação sem perder a captura nem o erro original, segredos em todas as representações (inclusive partidos por ANSI e na falha), credencial inválida/ausente sem envio, fluxo desconhecido/SNMP, sessão abortada, fatos da sanitizada.
- **Fixtures** (`collector_fixtures.rs`): 6 `running-config` sintéticos (Cisco IOS, Aruba AOS-CX e OS, Huawei VRP, FortiOS, Junos) com regras de redação: nenhum `REDACTED-SIM-` na sanitizada, presença na normalizada (prova que a barreira é a redação), mesmas linhas; controle sem regras vaza; linha volátil não muda o hash normalizado; leituras de 7 bytes dão os mesmos hashes; o `cli-minimal.json` roda de ponta a ponta.
- **Injeção** (`collector_inject.rs`): `ok\nreload`, `\r`, NUL, ESC, U+202E, U+0085, `;`, vazio, acima de `max_len`, inteiros não canônicos, enum/booleano fora do conjunto, `Param::accepts` mesmo com padrão permissivo, sem reexpansão, placeholder desconhecido/aberto/nome inválido/sem valor, teto do texto final, erro sem o valor.
- **Fuzz determinístico** (`collector_fuzz.rs`, semente fixa, gerador próprio): 600 roteiros aleatórios (bytes aleatórios, ANSI/OSC truncados, `--More--`, prompts, segredos, `Endless`, `Eof`, `AfterSends`) com tetos pequenos: sempre termina, memória ≤ teto + 1, sem controle nem segredo em nenhuma representação, hashes coerentes, normalizada ponto fixo; 3 000 normalizações aleatórias idempotentes e sem controle.

### Mutação provada

Cada proteção foi quebrada no código, a suíte rodada e a alteração revertida (`git checkout`); "morta" = ao menos um teste falhou.

| Proteção quebrada | Resultado | Testes que falharam (amostra) |
|---|---|---|
| teto de bytes (passo e fluxo) | morta | `exactly_at_the_byte_limit_still_completes`, `byte_line_and_model_limits_*`, fuzz |
| teto de páginas | morta | `too_many_pages_is_limit_exceeded_not_a_long_collection` |
| espera de silêncio (prompt aceito na hora; execução original) | morta | `text_that_looks_like_the_prompt_in_the_middle_of_a_line_*`, `a_finished_line_*`, `a_partial_result_*`, +3 |
| âncora de linha inteira (`\A...\z`) | morta | `expect::the_pattern_must_cover_the_whole_unfinished_line` (o teste de motor também depende do prompt aprendido, que sozinho já segura o caso) |
| prompt só na linha em andamento | morta | `expect::only_the_unfinished_line_can_be_a_prompt`, `a_marker_inside_a_longer_line_*`, paginação, +3 |
| `Param::accepts` | morta | `the_gate_is_param_accepts_*`, `a_value_that_would_start_another_command_*` |
| redação por linha | morta | `known_secrets_of_every_fixture_*`, `sanitize::*`, `facts_are_extracted_from_the_sanitized_text_*` |
| apagamento do segredo na bruta | morta | `secrets_never_survive_in_any_retained_representation`, fuzz |
| segunda barreira (segredo partido por ANSI) | morta | `secrets_never_survive_*`, fuzz |
| validação da credencial | morta | `credentials_that_could_break_the_command_*` |
| segredo no registro de passos | morta | `secrets_never_survive_*`, `a_full_flow_*` |
| fatos da normalizada (não da sanitizada) | morta | `facts_are_extracted_from_the_sanitized_text_*` |
| captura parcial marcada como completa | morta | `too_many_pages_*`, `a_partial_result_*`, fuzz |
| prazo imposto pelo motor (sem `tokio::time::timeout`) | morta (a suíte **trava**: o transporte `Stall` nunca retorna) | `the_engine_enforces_step_and_flow_deadlines_*` |
| verificação do texto final interpolado (`is_hidden`) | **sobreviveu** | nenhum: é a 2ª camada, atrás da validação da credencial e de `Param::accepts`, sem caminho público que a alcance sozinha |

Revisão do Sênior (mesma técnica, 13 mutações, todas **mortas**; a suíte do lib `collector` + os quatro `collector_*`):

| Proteção quebrada | Testes que falharam (amostra) |
|---|---|
| A1(b) igualdade com o prompt aprendido | `the_end_of_a_capture_must_equal_the_prompt_learned_in_session_init` |
| A1(b) prompt aprendido só se do mesmo tipo do `until` | o mesmo + `the_example_model_runs_end_to_end_on_a_text_flow` |
| A1 linha maior que a janela nunca é prompt | `a_line_longer_than_the_window_is_never_taken_for_a_prompt` |
| M1 `Timeout` precoce aceito como silêncio | `the_engine_measures_the_silence_itself_*`, `data_arriving_inside_the_settle_window_*` |
| M1 `Closed` na confirmação aceita o prompt | `a_closed_session_never_confirms_a_prompt` |
| M2 teto conferido antes de cada `push_str` | `push_checked_refuses_before_writing_*`, `literals_values_and_the_tail_are_all_bounded` |
| M2 verificação final de controle (o mutante sobrevivente da 1ª rodada) | `a_value_with_a_line_break_or_control_never_survives_interpolation` |
| M3 tamanho mínimo do segredo | `a_short_credential_is_not_scrubbed_by_value_and_the_log_says_so` |
| M3 marca de tamanho fixo | `scrub_uses_a_fixed_mark_*`, `secrets_never_survive_*` |
| M3 contagem `scrubbed` | `scrub_uses_a_fixed_mark_*`, `secrets_never_survive_*` |
| M4 sufixo que é prefixo de segredo | `a_cut_off_secret_at_the_end_*` (unitário e de motor) |
| B2 erro do estouro da redação sobrepõe o da leitura | `a_redaction_that_overflows_keeps_the_capture_and_the_original_error` |

Comando e script usados: mutação por substituição de texto no arquivo, `cargo test` do lib `collector` e dos quatro `collector_*`, `git checkout -- <arquivo>` (o script ficou fora do repositório; a lista acima é o registro).

## 4. Não homologado / limitações conhecidas

- **Nenhum transporte real e nenhum equipamento.** `FakeTransport` não reproduz temporização, MTU, eco, negociação Telnet, redimensionamento de terminal nem a latência de uma sessão SSH; o valor de `settle` (300 ms) é uma estimativa sem medição.
- Um equipamento **hostil** pode encerrar a saída cedo escrevendo uma linha parecida com o prompt e calando por mais que `settle`: o resultado seria "completo" e truncado. Mitigação possível só fora do motor (comparar tamanho/hash com coletas anteriores).
- Segredo conhecido **partido por ANSI** permanece na representação **bruta** (os bytes recebidos são preservados); nas demais é trocado. Credencial com menos de 6 caracteres não é trocada por valor (ver seção 1).
- **A normalizada pode esconder texto do equipamento**: o que vier depois de um ESC solto, de uma sequência OSC/DCS sem terminador (até 256 bytes) ou de `\r` + espaços (que sobrescrevem o início da linha) não aparece na normalizada, como num terminal. Quem precisar auditar compara o **hash da bruta**, que preserva tudo (inclusive o que a normalização cobriu). Segredos que o motor **não conhece** (hash de enable na configuração) dependem das regras de `sanitization` do modelo; o motor não detecta segredo novo.
- ANSI de 8 bits (C1 `U+009B` codificado em UTF-8) não é interpretado como CSI: o caractere sai, os parâmetros viram texto. `\t` é mantido. Caracteres de controle e invisíveis (incluindo direção de texto) são removidos da normalizada, não da bruta.
- Padrões do modelo com `(?x)` e comentário `#` são recusados na compilação do motor (`PatternRejected`) porque o fecho `)\z` entraria no comentário; a validação do SERVER não os distingue.
- Memória: a captura guarda a bruta e, durante o fechamento, cópias (sem ANSI, texto decodificado, linhas, normalizada, sanitizada): estimativa por leitura do código de **5 a 7 vezes** o tamanho capturado (até ~50 MiB no padrão de 8 MiB; centenas de MiB no teto de 64 MiB por captura concorrente). **Não medido.** Capturas concorrentes e interação com o spool (L1) não foram exercitadas.
- Fatos SNMP (`<oid> = <valor>`) e JSON Pointer têm só teste unitário: nenhum transporte os produz ainda.
- `render_action_command` existe e é testado, mas nenhuma ação é executada (OND-04): precondições, confirmação e escopo de escrita não foram implementados.
- Não há `Logger` no motor: quem o chamar deve registrar `CollectError::code()`/`StepRecord`, nunca representações.

## 5. Pontos para a revisão do Sênior

1. `expect.rs`: `anchored_line` (`\A(?:fonte)\z`), janela de 1 KiB e `tail_truncated`, prompt aprendido (`learned_prompt`/`exact_prompt`) e o ciclo provisório/`settle` em `engine.rs::read_loop` (o ponto de maior risco: define quando um passo termina com entrada hostil).
2. `engine.rs::read_more`: limites antes de reter (`want = restante + 1`), `chunk.len() > want` e leitura vazia como erro de contrato do transporte, prazo imposto com `tokio::time::timeout` (exige `read_chunk` cancel-safe), o laço de `Timeout` precoce (silêncio medido pelo motor, `Closed` como erro) e a distinção `Timeout` x `LimitExceeded(Duration)`.
3. `scrub` (KMP, marca fixa, fusão de trechos; os cortes de marca de página são aplicados aos bytes originais antes da troca), a segunda barreira `scrub_text`, `Capture.scrubbed` e a nota `short_secret_not_scrubbed`; `push_checked`/`interpolate` (capacidade fixa de 4 096 bytes para o `Zeroizing<String>` nunca realocar) e `credential`.
4. `normalize.rs::strip_ansi`: nenhuma sequência pode consumir `\n`; OSC limitado a 256 bytes.
5. Sessão abortada após qualquer falha e `CollectFailure.partial` sem fatos.
6. Semântica de linha da redação/voláteis/fatos (seção 1) e o teto de expansão da redação.

## 6. Dívida registrada (não feita)

- **B1 — custo de CPU com leituras de 1 byte**: `read_loop` renderiza e casa a linha em andamento a cada leitura, mesmo sem byte novo útil; reavaliar o prompt só quando chegar byte novo e cachear `render_tail`. Hoje o custo é limitado por `TAIL_WINDOW` (1 KiB) por leitura.
- **B5 — eco do último comando sem zerar**: `last_command` guarda o texto do comando NÃO secreto em `String` comum; não há segredo nele, mas o texto vem do modelo/parâmetros.
- **B6 — REST/SNMP**: exigem outro trait (pedido/resposta, não fluxo de bytes) e a redação por linha não serve a JSON (valores em estruturas aninhadas); o desenho é das tarefas 03-T5..T8.
- Campo `limits.settle_ms` no esquema do modelo (seção 1).
