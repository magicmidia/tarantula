# Motor de coleta do AGENT (OND-03, 03-T4)

Código: `Tarantula-AGENT/src/collector/{mod,engine,expect,normalize,sanitize,facts}.rs`. Testes: unitários dos módulos e `Tarantula-AGENT/tests/collector_{engine,fixtures,inject,fuzz}.rs` (apoio em `tests/collector_support/`). Modelo executado: `tarantula.model/v1` do crate `tarantula-device-model` ([CONTRATO-OND-03](../arquitetura/CONTRATO-OND-03.md) seção 1), aberto pelo AGENT com `Published::open`.

**Estado em uma linha:** o motor está implementado e testado contra um transporte **roteirizado em memória** (`FakeTransport`) e fixtures sintéticas do laboratório. **Nada foi homologado contra SSH, Telnet ou equipamento** (não existem transportes reais: 03-T5..T8) e nenhuma compatibilidade com fabricante é declarada (DEC-016/017/113).

## 1. Decidido (semântica congelada aqui)

O contrato 1.5/1.16 deixou para esta tarefa "onde cada padrão se aplica". Decisões:

- **Todo padrão do modelo é de LINHA**: `volatile_lines`, `sanitization.*.pattern` e extração de fatos por regex rodam em cada linha, sem `(?m)`; `^`/`$` são início/fim de linha. Um segredo que atravessa linhas (chave PEM) não é expressável: o modelo precisa de uma regra por linha.
- **`expect`/`capture.until`/`paginate.pattern` valem só para a linha em andamento** (depois do último `\n`), renderizada como um terminal a mostraria (ANSI removido, `\r` volta o cursor, `\b` recua) e limitada a 1 KiB. O padrão precisa casar **até o fim** dessa linha (o motor o compila como `(?:fonte)\z` com os mesmos tetos de `pattern::compile`). Texto parecido com o prompt no meio de uma linha, ou numa linha já terminada, nunca encerra o passo.
- **Casamento é provisório; o silêncio confirma.** Depois de um possível prompt/marca de página o motor espera `EngineConfig::settle` (padrão 100 ms) sem novos bytes; se chegar mais texto o passo continua. Compromisso: um prompt falso que chegue em duas leituras separadas por mais que `settle` é aceito, e cada página paginada custa `settle` (2 000 páginas = 200 s: o `timeout_ms` do `capture` de um modelo que pagina muito precisa refletir isso).
- **Paginação**: ao confirmar `paginate.pattern`, o motor envia `paginate.send` **sem fim de linha** (`send_key`), conta a página (acima de `max_pages`: `LimitExceeded(Pages)`) e recomeça a busca depois da tecla. A marca só some da representação normalizada quando é a linha inteira (o caso real: `--More--` sozinho); `foo --More--` fica como está.
- **Eco**: se a captura segue um `send` não secreto e a primeira linha termina com o comando, ela é descartada (cobre `prompt + eco`). Sem eco do equipamento nada é descartado. A **última** linha é descartada se casa `until` (o prompt).
- **Fim de linha**: `\r\n`, `\n`, `\r\r\n` viram `\n`; `\r` isolado é retorno de cursor (sobrescreve), não quebra de linha.
- **Tetos** (o que o modelo declara, dentro dos tetos do contrato): `max_bytes`/`max_lines` por captura e do fluxo todo (`session_init` + fluxo = uma execução), `max_pages`, `timeout_ms`/`step_timeout_ms` por passo (prazo **total** do passo, não de ociosidade) e `max_duration_ms` da execução. Estouro de bytes/linhas/páginas/duração = `LimitExceeded{limit, step}`; prazo do passo = `Timeout{step}`. As leituras pedem ao transporte no máximo `teto restante + 1` bytes: a memória retida nunca passa de `teto + 1`.
- **Parcial nunca é sucesso**: `run_flow` devolve `Result<CollectionOutcome, CollectFailure>`; `CollectFailure.partial` traz o que existia (capturas com `complete: false`, registro de passos, `status = Partial(erro)`, **sem fatos**). Depois de qualquer falha a sessão fica **inutilizada** (`Transport(Closed)` nas chamadas seguintes): sobras no transporte contaminariam a próxima coleta.
- **Segredos**: `password` e `enable_secret` nunca aparecem em erro, `Debug`, registro de passos (`detail` do envio secreto é `<secret>`; os demais mostram o texto do MODELO, com `{{...}}` literal) nem em representação retida. Todas as ocorrências literais desses valores na saída recebida são trocadas por `*` do mesmo tamanho (KMP, linear) na bruta e, de novo, nas representações normalizada e sanitizada (segunda barreira: o segredo pode chegar partido por ANSI e só se formar depois da renderização). Credencial vazia, com mais de 256 caracteres, com controle, invisível ou de direção é recusada **antes** de qualquer envio.
- **Interpolação**: `{{nome}}` é substituído uma vez (o valor inserido nunca é reexpandido), com texto final ≤ 4 096 bytes e sem controle. Em fluxos: `username`/`password`/`enable_secret`, e `password`/`enable_secret` exigem `secret: true` (`SecretFlagRequired`). Em comandos de ação (OND-04): `render_action_command` só aceita `{{nome}}` de parâmetro declarado e valor aprovado por **`Param::accepts`**; o erro leva só o nome do parâmetro.
- **Fatos** saem do texto **sanitizado** (nunca do que a redação removeu), por linha (regex), por RFC 6901 (JSON) ou por linha `<oid> = <valor>` (formato provisório que os transportes SNMP devem produzir). Valor: uma linha, 1 a 256 caracteres, sem controle/invisível; o que não cabe vai para `missing_facts`.
- **Hashes**: SHA-256 (`tarantula_device_model::sha256`) de cada representação, por captura. A bruta preserva ANSI/CRLF/eco/prompt/marcas de página; a normalizada é função pura da bruta (sem segredos conhecidos e sem linhas voláteis); a sanitizada é a normalizada com as redações do modelo. A normalização é idempotente e independe do fim de linha, de ANSI e do tamanho das leituras.
- **Redação** não pode multiplicar o texto além de `max_bytes` (`LimitExceeded(Bytes)`).

### Transporte abstrato

`trait Transport` (async, `Send`): `send_line(&str)` (o transporte acrescenta o fim de linha e **nunca registra o argumento**), `send_key(&str)` (sem fim de linha), `read_chunk(max_bytes, timeout)` (1 a `max_bytes` bytes, `Timeout` ou `Closed`; **cancel-safe**, pois o motor impõe o prazo por conta própria com 50 ms de folga) e `close()`. Desvio do pedido: no lugar de `read_until` o transporte entrega bytes e o **motor** procura o padrão (precisa ver bytes parciais para o prompt falso, os tetos e o `settle`).

### Autoria do modelo (consequência)

Cada `send` precisa ser seguido de um `expect`/`capture` que consuma o prompt seguinte; o motor lê só nos passos de leitura, então um `send` sem leitura deixa eco e prompt na entrada do passo seguinte (o exemplo `cli-minimal.json` tem `terminal length 0` sem `expect`: serve ao esquema, não como modelo de produção).

## 2. Implementado

`Collector::new(&Published, Transport, Credentials, EngineConfig)` compila uma vez as expressões válidas para qualquer fluxo (voláteis, redações, fatos) e recusa o modelo inteiro se alguma exceder os tetos; `run_flow(nome)` executa `session_init` (uma vez por sessão) e o fluxo; fluxos `rest`/`snmp` retornam `UnsupportedTransport`. `FakeTransport` + `Event` (`Data`, `Quiet`, `Eof`, `Stall`, `Endless`, `Delay`, `AfterSends`) ficam no crate para os testes dos transportes reais reusarem. Não implementado, por escopo: transportes reais, entrega ao SERVER/spool, supervisor, `request`/`snmp_*`, execução de ações.

## 3. Testado (executado)

- **Unitário** (`cargo test -p tarantula-agent --lib collector`): renderização de terminal, ANSI/OSC sem engolir quebra de linha, UTF-8 inválido, idempotência, linha em andamento/âncora de fim de linha, corte de marca de página, janela limitada do leitor, KMP do apagamento, redação por linha e teto de expansão, extração de fatos.
- **Motor** (`collector_engine.rs`): fluxo completo com `session_init`, três representações e hashes distintos, registro de passos sem segredo, `session_init` uma vez, hashes iguais com `\r\n`/`\n`/`\r\r\n`/ANSI, saída parcial (sessão fechada e prazo), prompt falso partido entre leituras e linha terminada igual ao prompt, paginação (teclas enviadas, representação igual à sem paginação), marca no meio de linha, estouro de páginas/bytes/linhas/bytes do modelo, limite exato, prazo do passo e do fluxo com transporte que ignora o prazo (`Stall`), segredos em todas as representações (inclusive partidos por ANSI e na falha), credencial inválida/ausente sem envio, fluxo desconhecido/SNMP, sessão abortada, fatos da sanitizada.
- **Fixtures** (`collector_fixtures.rs`): 6 `running-config` sintéticos (Cisco IOS, Aruba AOS-CX e OS, Huawei VRP, FortiOS, Junos) com regras de redação: nenhum `REDACTED-SIM-` na sanitizada, presença na normalizada (prova que a barreira é a redação), mesmas linhas; controle sem regras vaza; linha volátil não muda o hash normalizado; leituras de 7 bytes dão os mesmos hashes; o `cli-minimal.json` roda de ponta a ponta.
- **Injeção** (`collector_inject.rs`): `ok\nreload`, `\r`, NUL, ESC, U+202E, U+0085, `;`, vazio, acima de `max_len`, inteiros não canônicos, enum/booleano fora do conjunto, `Param::accepts` mesmo com padrão permissivo, sem reexpansão, placeholder desconhecido/aberto/nome inválido/sem valor, teto do texto final, erro sem o valor.
- **Fuzz determinístico** (`collector_fuzz.rs`, semente fixa, gerador próprio): 600 roteiros aleatórios (bytes aleatórios, ANSI/OSC truncados, `--More--`, prompts, segredos, `Endless`, `Eof`, `AfterSends`) com tetos pequenos: sempre termina, memória ≤ teto + 1, sem controle nem segredo em nenhuma representação, hashes coerentes, normalizada ponto fixo; 3 000 normalizações aleatórias idempotentes e sem controle.

### Mutação provada

Cada proteção foi quebrada no código, a suíte rodada e a alteração revertida (`git checkout`); "morta" = ao menos um teste falhou.

| Proteção quebrada | Resultado | Testes que falharam (amostra) |
|---|---|---|
| teto de bytes (passo e fluxo) | morta | `exactly_at_the_byte_limit_still_completes`, `byte_line_and_model_limits_*`, fuzz |
| teto de páginas | morta | `too_many_pages_is_limit_exceeded_not_a_long_collection` |
| espera de silêncio (prompt aceito na hora) | morta | `text_that_looks_like_the_prompt_in_the_middle_of_a_line_*`, `a_finished_line_*`, `a_partial_result_*`, +3 |
| âncora no fim da linha (`\z`) | morta | `expect::the_pattern_must_reach_the_end_of_the_line` |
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

Comando e script usados: mutação por substituição de texto no arquivo, `cargo test` do lib `collector` e dos quatro `collector_*`, `git checkout -- <arquivo>` (o script ficou fora do repositório; a lista acima é o registro).

## 4. Não homologado / limitações conhecidas

- **Nenhum transporte real e nenhum equipamento.** `FakeTransport` não reproduz temporização, MTU, eco, negociação Telnet, redimensionamento de terminal nem a latência de uma sessão SSH; o valor de `settle` (100 ms) é uma estimativa sem medição.
- Um equipamento **hostil** pode encerrar a saída cedo escrevendo uma linha parecida com o prompt e calando por mais que `settle`: o resultado seria "completo" e truncado. Mitigação possível só fora do motor (comparar tamanho/hash com coletas anteriores).
- Segredo conhecido **partido por ANSI** permanece na representação **bruta** (os bytes recebidos são preservados); nas demais é apagado. Segredos que o motor **não conhece** (hash de enable na configuração) dependem das regras de `sanitization` do modelo; o motor não detecta segredo novo.
- ANSI de 8 bits (C1 `U+009B` codificado em UTF-8) não é interpretado como CSI: o caractere sai, os parâmetros viram texto. `\t` é mantido. Caracteres de controle e invisíveis (incluindo direção de texto) são removidos da normalizada, não da bruta.
- Padrões do modelo com `(?x)` e comentário `#` são recusados na compilação do motor (`PatternRejected`) porque o fecho `)\z` entraria no comentário; a validação do SERVER não os distingue.
- Memória: a captura guarda a bruta e, durante o fechamento, cópias (sem ANSI, texto decodificado, linhas, normalizada, sanitizada): estimativa por leitura do código de **5 a 7 vezes** o tamanho capturado (até ~50 MiB no padrão de 8 MiB; centenas de MiB no teto de 64 MiB por captura concorrente). **Não medido.** Capturas concorrentes e interação com o spool (L1) não foram exercitadas.
- Fatos SNMP (`<oid> = <valor>`) e JSON Pointer têm só teste unitário: nenhum transporte os produz ainda.
- `render_action_command` existe e é testado, mas nenhuma ação é executada (OND-04): precondições, confirmação e escopo de escrita não foram implementados.
- Não há `Logger` no motor: quem o chamar deve registrar `CollectError::code()`/`StepRecord`, nunca representações.

## 5. Pontos para a revisão do Sênior

1. `expect.rs`: `anchored_end` (`(?:fonte)\z`), janela de 1 KiB, `tail_start` e o ciclo provisório/`settle` em `engine.rs::read_loop` (o ponto de maior risco: define quando um passo termina com entrada hostil).
2. `engine.rs::read_more`: limites antes de reter (`want = restante + 1`), `chunk.len() > want` e leitura vazia como erro de contrato do transporte, prazo imposto com `tokio::time::timeout` (exige `read_chunk` cancel-safe) e a distinção `Timeout` x `LimitExceeded(Duration)`.
3. `scrub_in_place` (KMP, mesmo tamanho para não deslocar os cortes de marca de página) e a segunda barreira `scrub_text`; `interpolate` (capacidade fixa de 4 096 bytes para o `Zeroizing<String>` nunca realocar) e `credential`.
4. `normalize.rs::strip_ansi`: nenhuma sequência pode consumir `\n`; OSC limitado a 256 bytes.
5. Sessão abortada após qualquer falha e `CollectFailure.partial` sem fatos.
6. Semântica de linha da redação/voláteis/fatos (seção 1) e o teto de expansão da redação.
