> Parte do roteiro da OND-07 ([roadmap 3.7](../../superpowers/plans/2026-10-22-roadmap-produto-completo.md)). Um arquivo por tarefa. **Implementado (07-T7, 13/11/2026; ver "Implementação" ao fim). Revisão do Sênior feita; correção OBS2 aplicada (D8, D9 e o rótulo do minor; ver "Revisão do Sênior" ao fim).**

## Observabilidade (07-T7)

Fontes: roadmap 3.7 (07-T7: "`/metrics`, logs correlacionados, pacote de diagnóstico do AGENT; sem ID de ativo/usuário como rótulo; sem segredo no pacote"; decisões técnicas: "`/metrics` com baixa cardinalidade protegido; logs JSON com correlação"), [LICOES-REVISAO](../../desenvolvimento/LICOES-REVISAO.md) 9 e 13, [06-T6](../ond06/06-T6-comandos-do-servidor.md) (`doctor`: mesma disciplina de saída sanitizada), `Tarantula-AGENT/src/log.rs` (log JSON já existente do AGENT), `src/main.rs` ("SERVER currently accepts loopback only"). **Nenhuma crate nova** (formato texto do Prometheus escrito à mão; `ring`, `serde_json`, `zeroize`, `axum` já no lockfile).

### Contrato

**1. `/metrics` fora da API pública.** Listener **próprio** do SERVER, não uma rota de `router()`:

| Variável | Efeito |
|---|---|
| nenhuma das duas | o `/metrics` **não existe** (nenhum listener, nada na API) |
| `TARANTULA_METRICS_BIND` (`IP:porta`, **só loopback**) e `TARANTULA_METRICS_TOKEN_FILE` | listener só com `GET /metrics`; o resto responde `404`/`405` vazio |
| uma sem a outra, bind fora do loopback, bind ilegível, arquivo ausente/ilegível, token fora de 32–256 caracteres ASCII imprimíveis | **o SERVER não sobe** (falha fechada; mensagem fixa, nunca o endereço, o caminho nem o token) |

**Arquivo do token (D8).** Lido com no máximo 1 KiB (`MAX_TOKEN_FILE_BYTES`: mais que isso é recusado sem ler o resto) e tem de ser um arquivo comum; em **Unix** com qualquer permissão de grupo ou de outros (`mode & 0o077`) o SERVER **não sobe** (`TARANTULA_METRICS_TOKEN_FILE must not be accessible by group or others (mode 0600)`). No **Windows** a ACL do arquivo é do operador e **não é conferida** (dívida declarada).

Credencial: `Authorization: Bearer <token>`, **um** cabeçalho, comparado em tempo constante pelo SHA-256 (só o resumo fica em memória; o conteúdo lido do arquivo é `Zeroizing`). Sem token ou token errado: `401` + `WWW-Authenticate: Bearer`, **sem corpo**; cada recusa conta em `tarantula_metrics_scrape_denied_total`. Justificativa do desenho: porta e credencial próprias separam a leitura de métricas do poder administrativo (o token do `/metrics` não abre `/api/v1` e nenhum token da API abre o `/metrics`); loopback porque o SERVER inteiro só escuta em loopback e exige proxy TLS (o token trafegaria em claro fora disso); um coletor remoto passa pelo proxy TLS do operador ou por um agente local do coletor.

**2. Baixa cardinalidade por construção.** Todo rótulo vem de lista fechada no código: `method` (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, `other`), `class` (`2xx`, `3xx`, `4xx`, `5xx`, `other`), `le` do histograma, `status` do barramento (`ok`, `degraded`, `unavailable`) e `version` do pacote. **Nunca** ativo, usuário, organização, AGENT, caminho, consulta, cabeçalho ou token. Teto explícito: `metrics::MAX_SERIES` (100); o conjunto atual é fixo (a contagem vem do teste, não deste texto). Famílias: `tarantula_build_info`, `tarantula_process_uptime_seconds`, `tarantula_http_requests_total`, `tarantula_http_requests_in_flight`, `tarantula_http_request_duration_seconds` (histograma por classe), `tarantula_messaging_status`, `tarantula_maintenance_mode` (acrescentada pela [07-T6](07-T6-manutencao-upgrade.md): 1 enquanto a escrita está bloqueada), `tarantula_metrics_scrape_denied_total`. Métricas por organização/ativo **não** entram (dívida 1).

**3. Log JSON com correlação.** Uma linha por requisição da API (a saúde `/healthz/*` conta nas métricas mas não vai ao log), em stderr, campos fixos: `ts_ms`, `level` (`error` a partir de 5xx), `event` = `http_request`, `request_id`, `method`, `route`, `status`, `duration_ms`. `route` é o **modelo** da rota (`/api/v1/organizations/{organization_id}/assets`) ou `unmatched`; o caminho, a consulta, os cabeçalhos e o corpo **nunca** entram. `request_id`: o `X-Request-Id` de entrada **só se** for um único valor `[A-Za-z0-9._-]` de 8 a 64 caracteres (cabe um UUID); senão um ID novo de 32 hexadecimais; a resposta devolve o ID no `X-Request-Id`. A camada `observe` é a **mais externa** do `router`: vê também a recusa das camadas de baixo.

**4. Propagação, sem protocolo novo.** WEB → SERVER: o cabeçalho HTTP `X-Request-Id` (a WEB **ainda não o envia**: dívida 2). SERVER → AGENT: **nada novo**; o gRPC não tem campo de correlação e acrescentá-lo é mudança de protocolo (fora da tarefa); a correlação com o AGENT usa os identificadores que já existem (`job_id`/tentativa no despacho e no log do AGENT). Sem decisão nova.

**5. Pacote de diagnóstico do AGENT.** `tarantula-agent diag --config <arquivo.toml> --out <arquivo.json>`: local, sem rede, sem abrir o spool nem a chave mestre, sem a trava de instância (roda com o serviço no ar). Esquema `tarantula.agent.diag/v1`, **lista fechada** de números, booleanos e códigos fixos:

| Seção | Conteúdo | Por que |
|---|---|---|
| `build` | versão, `protocol_major`, `protocol_minor_max` (**o máximo do binário**, não o negociado: o que a sessão anuncia depende da configuração, ver [07-T6](07-T6-manutencao-upgrade.md) 2), SO, arquitetura | suporte sabe a versão e o teto do que ela fala |
| `config` | `valid` e `detail_code` (`ok`, `file_rejected`, `syntax_error`, `invalid_value`) | por que não sobe, sem repetir o texto do erro |
| `settings` | nº de organizações, intervalos, esquema do SERVER (`https`/`other`), `enroll_configured`, nº de chaves de pacote, porta NTS, limiares de disco | comportamento esperado |
| `state_dir` | existe/é diretório, bytes totais e livres do volume, identidade e reserva presentes, nº de armazenamentos de organização, nº de arquivos e bytes (teto de 100 000 **entradas, diretórios incluídos**, e profundidade 8: acima disso `truncated: true`) | espaço (DEC-025) e crescimento do spool |

**Fora do pacote, por definição:** identificador do AGENT, identificador de organização, nome de máquina, endereço do SERVER, qualquer caminho ou nome de arquivo, chave (inclusive pública), token, certificado, conteúdo de evento, texto de erro de biblioteca. O arquivo é escrito num **temporário** ao lado (`<destino>.<pid>.partial`, `create_new`, `0600` em Unix), sincronizado e só então renomeado: o destino nunca aparece parcial, e um destino que já existe **nunca** é sobrescrito (a checagem e o rename não são atômicos entre dois criadores concorrentes: declarado, `shortcut` no código). Saída: `0` gravado; `3` gravado com configuração inválida; `1` não gravou; `2` uso (token como argumento não existe).

### Implementação

- SERVER: `src/metrics.rs` (contadores atômicos, texto Prometheus, camada `observe`, log, `MetricsConfig`, `ScrapeAuth`, `scrape_router`); `src/http.rs` (campo `observability`, `with_observability`, camada mais externa); `src/lib.rs`; `src/main.rs` (configuração antes de qualquer conexão, bind do listener e tarefa com desligamento ordenado). `AppState::new` mantém o log **desligado** (as suítes não enchem o stderr); `serve` liga o de stderr.
- AGENT: `src/diag.rs` (+ `src/lib.rs`, despacho em `src/main.rs` **antes** de carregar a configuração, porque o comando relata configuração inválida).
- Testes: `Tarantula-SERVER/tests/metrics.rs` (12) e testes unitários em `metrics.rs` (3); `Tarantula-AGENT/tests/diag.rs` (3, binário real) e 2 unitários em `diag.rs`.

### Provado, não provado e dívidas

**Executado em 13/11/2026** (`CARGO_TARGET_DIR=C:/tarantula-target-e3b`, Windows, sem banco: nada aqui depende dele): `cargo test --offline -p tarantula-server --test metrics`: 12 passaram, 0 falharam; `--lib` do SERVER: 297 passaram (3 novos em `metrics.rs`); `-p tarantula-agent --test diag`: 3 passaram; `--lib diag`: 2 passaram; `--test contract`: 6 passaram; `cargo fmt --all -- --check` e `cargo clippy --offline -p tarantula-server -p tarantula-agent --all-targets -- -D warnings` limpos.

**Provado**

- *Autenticação do `/metrics`*: só o token exato abre; ausente, vazio, esquema errado, prefixo, token com um caractere a mais ou a menos, dois cabeçalhos: `401` sem corpo, com controle positivo no mesmo cenário (o token certo lê; o esquema `bearer` em minúsculas também, RFC 7235). O listener só serve `GET /metrics` (`404`/`405` no resto). O roteador **público** responde `404` a `/metrics`, `/api/v1/metrics` e `/healthz/metrics` mesmo com o token certo.
- *Falha fechada da configuração*: ausente = desligado; metade do par, bind fora do loopback (`0.0.0.0`, LAN, `[::]`, IPv6 público), bind ilegível, arquivo ausente, token curto, com espaço, com controle, binário ou vazio: erro tipado; a mensagem nunca repete endereço, caminho nem conteúdo.
- *Baixa cardinalidade*: 400 requisições hostis (10 métodos, entre eles `PROPFIND`, `MKCOL`, `XCUSTOM`; IDs de ativo, organização e usuário no caminho, consulta, `Authorization`, cabeçalho e corpo com canários) deixam o **mesmo número de séries** (teto `MAX_SERIES`) e nenhum canário no texto; controle positivo do varredor. O texto é válido (famílias com `HELP`/`TYPE`, histograma acumulado e monótono, `+Inf` = `_count`).
- *Log e correlação*: `X-Request-Id` bem formado volta na resposta e no log; ausente, curto, longo, com espaço ou com `;,=`, ou duplicado: ID novo (32 hexadecimais, distinto por requisição). A linha tem 8 campos fixos; o caminho cru, a consulta, o `Authorization` e o corpo (canários) **não** aparecem; rota inexistente vira `unmatched`; 401 é `info` e 503 é `error`; saúde não é logada.
- *Pacote do AGENT* (binário real): nenhum de 7 canários (ID do AGENT, duas organizações, servidor, caminho do certificado, nome de arquivo, chave pública de pacote) nem o conteúdo do segredo mestre no arquivo, em stdout ou em stderr; os números esperados estão lá; configuração com campo desconhecido: `syntax_error` fixo, saída `3`, texto do erro não repetido; arquivo existente não é sobrescrito (`1`); uso inválido `2`. Controle positivo do varredor.

**Mutações (6 de 8; todas mortas; restauradas e conferidas por hash)**: M1 token sempre aceito (`the_scrape_needs_the_exact_token...`, `a_denied_scrape_is_counted...`); M2 bind fora do loopback aceito (`the_configuration_fails_closed`); M3 `X-Request-Id` sem validação (`the_correlation_id_is_kept...`); M4 log com o caminho cru (`the_log_line_carries_the_route_template...`); M5 método fora da lista vira índice cru (`hostile_input_cannot_grow_the_series...`; esta morreu por pânico, então prova pouco sobre rótulo novo: o teste de cardinalidade é a prova, a mutação é fraca); M6 IDs de organização no pacote do AGENT (`the_report_has_the_numbers...`). Duas mutações ficam para a 07-T6 (limite de 8 da trilha).

**Não provado**

- `/metrics` atrás de proxy TLS e coletor Prometheus real: só o formato foi conferido por teste, nenhum Prometheus leu o texto. O tempo constante da comparação é por construção (OR dos XOR sobre resumos de mesmo tamanho), não medido.
- Pacote do AGENT em Linux e em Windows real de outras versões: só esta máquina; o `statvfs` (Unix) compila por `cfg` e não foi executado aqui.
- Linha de log com o gerenciador de serviço (journald, Event Log): só stderr.

**Dívidas e pontos para o Gerente**

1. **Sem métricas por domínio** (fila do outbox, trabalhos por estado, AGENTs conectados, espaço, tamanho do spool): exigiriam consulta ao banco por leitura e agregação por organização sem rótulo de organização; fica para uma medição que a 07-T8 mostrar necessária. As famílias de hoje são as de requisição, barramento e versão.
2. **WEB não envia `X-Request-Id`** (`app/Services/ServerApi.php` fora desta trilha): o SERVER gera um ID por requisição, mas a correlação WEB→SERVER só existe quando a WEB o repassar (uma linha no cliente HTTP). Sem isso, o log do SERVER e o da WEB não se juntam.
3. **Correlação SERVER→AGENT**: sem campo no gRPC (mudança de protocolo, fora do escopo); usa `job_id`/tentativa. Se o Gerente quiser um campo, é decisão de protocolo (versão menor nova).
4. **`config check`/`doctor` não conhecem `TARANTULA_METRICS_*`**: `serve` recusa a configuração errada, mas `config check` (arquivo `server_config.rs` da 06-T6, fora desta trilha) não a valida. Acrescentar uma regra exige mexer no *golden* de `tests/doctor.rs`.
5. **Limite do conteúdo do pacote do AGENT**: não traz contadores do spool (exigiria abrir o SQLite com a chave mestre) nem as últimas linhas de log (o AGENT só escreve em stderr; o anel do `LogHub` é em memória do processo). Se o suporte precisar disso, é uma segunda versão do esquema (`diag/v2`) e decisão sobre o que sai.
6. Outras saídas do SERVER continuam texto livre em `eprintln!` (mensagens de subida); só a requisição HTTP tem linha JSON correlacionada.
7. `tests/contract.rs`: uma exceção de uma linha para `metrics.rs` (como a de `agent_enroll_http.rs`), porque o leitor de rotas varre todo `src/`.

### Revisão do Sênior (correção OBS2, 13/11/2026)

A revisão cobriu 07-T6 e 07-T7 juntas; a tabela completa (A1 a A4, D1 a D9, mutações e o que não foi provado) está em [07-T6](07-T6-manutencao-upgrade.md), "Revisão do Sênior". O que tocou **esta** tarefa:

- **D8 (`/metrics`)**: o arquivo do token é lido com no máximo 1 KiB (`MAX_TOKEN_FILE_BYTES`) e tem de ser arquivo comum; em Unix, qualquer bit de grupo ou outros (`mode_too_open`: `mode & 0o077`) impede a subida (`TokenFileMode`, mensagem fixa). Teste: `metrics::tests::a_token_file_open_to_group_or_others_is_refused_and_the_read_is_bounded` (o predicado em todas as plataformas, com controle positivo do token certo do dono; arquivo de 4 KiB e diretório recusados; o caso Unix sob `cfg(unix)`, **não executado aqui**: só Windows). Os testes que escrevem o token (`tests/metrics.rs`, unidades) o criam `0600` em Unix. Mutação O5 (predicado sempre falso): morta. Windows: ACL não conferida (dívida).
- **D9 (diag do AGENT)**: o relatório é escrito num temporário `<destino>.<pid>.partial` (`create_new`, `0600` em Unix), sincronizado e renomeado (nunca parcial no destino; destino existente continua recusado, sem deixar temporário). O teto de 100 000 entradas conta **diretórios também** (`Tree::entries`). Testes: `diag::tests::the_report_appears_whole_and_leaves_nothing_behind` (um temporário do mesmo nome já no lugar bloqueia a escrita e nada nasce no destino) e `the_cap_counts_directories_too` (200 diretórios vazios, teto 50: `truncated`; controle positivo com teto 1 000). Mutação O6: morta.
- **Rótulo do minor**: o diag trazia `build.protocol_minor` (o máximo do binário) como se fosse o negociado; agora é `build.protocol_minor_max` e o contrato diz que o anunciado depende da configuração (07-T6, 2). `tests/diag.rs` confere o campo novo e a ausência do antigo.
- **Dívidas mantidas**: log síncrono sob carga; ACL do diag e do arquivo do token no Windows; métricas por domínio.
