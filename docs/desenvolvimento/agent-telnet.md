# Transporte Telnet legado do AGENT e política de transporte (OND-03, 03-T6)

Código do AGENT: `Tarantula-AGENT/src/collector/telnet.rs`. Testes: unitários do módulo, `Tarantula-AGENT/tests/collector_telnet.rs` (TCP em loopback com um "equipamento" Telnet escrito no teste, fluxos em memória e as personas Telnet do laboratório). SERVER: [`src/transport_policy.rs`](../../Tarantula-SERVER/src/transport_policy.rs), migração `0110_transport_policy.sql`, contrato em [CONTRATO-OND-03](../arquitetura/CONTRATO-OND-03.md) (seção "Política de transporte", [ond03/03-T6-transporte-telnet.md](../arquitetura/ond03/03-T6-transporte-telnet.md)). Decisão de origem: DEC-038; permissões de operação: DEC-074/DEC-126 #4.

**Estado em uma linha:** o transporte funciona contra o motor de coleta (03-T4) sobre TCP em loopback e contra as três personas Telnet do laboratório (Cisco IOS, ArubaOS-Switch, Huawei VRP, `lab_sim.py up --telnet`). **Nada foi homologado contra equipamento** (DEC-016/017/113: simulador não certifica suporte físico) e **nenhum despacho usa a política ainda** (03-T13 e o pacote assinado de 02-T13 virão depois).

## AVISO: Telnet não tem criptografia

Usuário, **senha**, comandos e a configuração lida trafegam **em claro** (RFC 4248). Só use em rede de gestão confiável, em ativos legados que não oferecem SSH, e só depois de a organização **e** o ativo habilitarem o transporte. Cada sessão aberta grava um evento `warn` no log estruturado do AGENT:

```json
{"level":"warn","event":"telnet_cleartext_session","peer":"192.0.2.10:23","risk":"credentials_and_data_in_clear"}
```

O aviso traz só o destino; nunca usuário, senha, comando nem dado recebido. Habilitar o transporte **não concede permissão de operação** (DEC-038/DEC-074): coleta, terminal e alterações continuam exigindo grant com escopo e validade (`authorization::require`), confirmação e as autorizações de escrita offline de DEC-019/020/035/036.

## 1. Política (organização E ativo)

O SERVER guarda dois interruptores (padrão **desligados**): um por organização, outro por ativo. Telnet só é permitido quando **os dois** estão ligados (`transport_policy::telnet_allowed`). Um só ligado, ou nenhum, bloqueia ("habilitação incompleta"). Desligar o da organização não apaga os dos ativos: ficam guardados e deixam de valer.

O pacote/job assinado que o SERVER entregar ao AGENT deve carregar **os dois valores separados** (não um "permitido" já calculado), na estrutura `TransportPolicy`:

```json
{"telnet_organization_enabled": true, "telnet_asset_enabled": true}
```

O AGENT confere de novo: `TelnetTransport::connect` recusa **antes de tocar a rede** (erro `telnet_not_allowed`) e `TelnetTransport::new` recusa também ao envolver um fluxo já aberto. Campo ausente na leitura = desligado; campo desconhecido é recusado (`deny_unknown_fields`): nada habilita por engano. Quem monta o pacote (02-T13) e o despachante (03-T13) **devem** chamar `transport_policy::telnet_allowed_for` (ou `load_for_asset` + `telnet_allowed`) no contexto transacional do pedido e **nunca** copiar a regra.

## 2. Protocolo (RFC 854/855 mínimo, sem dependência)

| Situação | Resposta |
|---|---|
| `WILL ECHO`, `WILL SGA` (equipamento) | `DO` (uma vez; repetição não gera resposta) |
| `DO SGA` | `WILL SGA` (uma vez) |
| `DO ECHO`, `DO NAWS`, `DO TTYPE`, `DO` binário, `DO` desconhecida | `WONT` (uma vez por opção) |
| `WILL` de qualquer outra opção | `DONT` (uma vez por opção) |
| `WONT`/`DONT` de algo que estava ligado | confirma; se não estava ligado, silêncio |
| `IAC IAC` | o byte 255 literal |
| `CR NUL` | `CR` |
| `IAC NOP … GA` (241–249) | descartado |
| `IAC SB … IAC SE` | descartado; corpo até 256 bytes (acima: `telnet_subnegotiation_too_long`) |
| `IAC` + byte inválido, `IAC SE` fora de subnegociação, `IAC` + comando dentro de subnegociação | `telnet_malformed` |
| mais de 1 024 respostas de negociação na sessão | `telnet_negotiation_limit` |
| mais de 64 KiB de controle sem nenhum byte de dado | `telnet_control_flood` |
| fim da conexão no meio de uma sequência | `Closed` (os dados anteriores já foram entregues) |

`NAWS` e `TTYPE` são **recusados** (resposta segura, sem anunciar tamanho de terminal nem tipo): o fluxo do modelo desliga a paginação (`terminal length 0`). Se algum equipamento exigir `NAWS`/`TTYPE`, isso é decisão nova (não foi preciso nas três personas).

Depois de qualquer erro de protocolo ou de E/S a sessão fica **fechada** (`send_line`/`read_chunk` devolvem o mesmo erro): o motor já abandona a sessão e o transporte não deixa estado ambíguo. Erros são códigos estáticos (`TransportError::Io("telnet_…")`); nunca texto do equipamento.

Envio: `send_line` acrescenta `CR LF`; recusa linha com `CR`, `LF` ou NUL (outro comando para o equipamento: `telnet_line_invalid`) e acima de 4 096 bytes; `send_key` não acrescenta nada (até 64 bytes). Um `&str` nunca contém o byte 255, então não há `IAC` a duplicar no envio. **Cancel-safety:** o analisador e os bytes já decodificados ficam no transporte; as escritas entram numa fila que `write` (cancel-safe) esvazia aos poucos: cancelar `read_chunk`, `send_line` ou `send_key` não perde nem repete byte. `read_chunk` respeita o prazo pedido mesmo quando só chega controle.

## 3. Limites e valores

| Limite | Valor |
|---|---|
| corpo de subnegociação | 256 bytes |
| respostas de negociação por sessão | 1 024 |
| bytes de controle seguidos sem dado | 64 KiB |
| linha / tecla enviada | 4 096 / 64 bytes |
| leitura crua por vez | 4 096 bytes (o resto fica na fila interna) |
| prazo de conexão / de escrita (padrão) | 10 s / 10 s (`TelnetConfig`) |

O teto de bytes, linhas, páginas e duração da coleta continua sendo do motor (03-T4): o transporte só devolve dados decodificados.

## 4. Segredos

`send_line`/`send_key` nunca registram o argumento (a senha é enviada por aqui). Nenhum dado recebido vai para log, erro ou `Debug` (`TelnetTransport` imprime `TelnetTransport(..)`). Os testes procuram a senha e o `enable` no log em memória, no `Debug` da saída, no `Debug` da falha e no registro de passos, com controle positivo (a mutação que registra a linha é detectada).

## 5. Provas

- Unitários (`cargo test -p tarantula-agent --lib collector::telnet`): `IAC IAC`, `CR NUL`, política de negociação, `WONT`/`DONT`, subnegociação (inclusive o limite exato e um byte acima), sequências malformadas, ping-pong de `WILL`/`WONT`, enxurrada de controle, política (4 combinações, padrão e leitura de JSON) e **fuzz determinístico** (20 000 entradas, semente fixa, gerador próprio): nunca entra em pânico, saída nunca maior que a entrada e o resultado independe de como a entrada é cortada.
- Integração (`cargo test -p tarantula-agent --test collector_telnet`): coleta completa pelo motor sobre TCP em loopback com negociação inicial hostil; login errado termina em `step_timeout` sem segredo; política incompleta não abre nenhuma conexão (o ouvinte não vê `accept`); sequência cortada pelo fim da sessão; sequências hostis sobre TCP; leituras canceladas centenas de vezes sem perder byte; escrita cancelada a meio mantém o fluxo íntegro; linhas inválidas; escrita bloqueada.
- Laboratório (`TARANTULA_TEST_LAB_TELNET=1`, com `lab_sim.py up --telnet`): o roteiro do motor sobre `telnet-cisco-ios` (`show running-config` igual à fixture normalizada), `telnet-aruba-os-switch` (`show system`) e `telnet-huawei-vrp` (`display version`), cada um com `enable`/usuário-senha pelas credenciais de teste geradas em `.local/lab-sim`; login errado em `telnet-cisco-ios`. Sem a variável o teste só avisa que foi pulado.

### Mutação provada

Cada proteção foi quebrada no código, os testes rodados e o arquivo restaurado (`git checkout`); "morta" = ao menos um teste falhou.

| Proteção quebrada (42 mutações, todas mortas) | Onde |
|---|---|
| decisão da política `&&` virando `\|\|`, ou só o interruptor da organização, ou só o do ativo (AGENT e SERVER) | unitários e integração dos dois lados |
| `connect` sem conferir a política antes da rede; `new` sem conferir | `an_incomplete_policy_refuses_before_touching_the_network`, `a_stream_cannot_be_wrapped_without_the_policy_either` |
| sem o aviso `telnet_cleartext_session` | `a_full_collection_over_tcp_*` |
| aceitar `WILL NAWS` / `DO NAWS`; recusa repetida a cada pedido; sem teto de respostas de negociação | unitário `echo_and_sga_*`, ping-pong |
| sem teto de subnegociação; sem teto de controle sem dados | unitários e `hostile_sequences_*` |
| `IAC` inválido ignorado; `IAC` dentro de subnegociação ignorado; `IAC IAC` que não é o byte 255; `CR NUL` mantido | unitários |
| `send_line` aceitando `CR`/`LF`/NUL; sem teto de tamanho da linha | `lines_that_would_become_other_commands_*` |
| escrita não cancel-safe (`write_all` + limpar depois); leitura que descarta a sobra | `a_cancelled_send_keeps_the_rest_queued_*`, `what_does_not_fit_*` |
| a linha enviada (senha) indo para o log | `a_full_collection_over_tcp_negotiates_safely_and_never_logs_a_secret` |
| erro de protocolo que não fecha a sessão | `hostile_sequences_*` |
| SERVER: padrão ligado sem linha; ativo excluído ainda decidindo; ativo de outra organização decidindo (global); `If-Match` ignorado no PUT e no PATCH; sem auditoria; auditoria com campo a mais; corpo validado antes da autorização; operador gerenciando; leitor sem leitura; política virando grant de operação | `tests/transport_policy.rs`, `tests/authorization.rs` |
| banco: sem gatilho de revisão, sem gatilho do ativo, policies de INSERT/UPDATE permissivas, leitura aberta a qualquer organização, `DELETE` ao runtime | `tests/transport_policy.rs` (a mutação foi aplicada no banco descartável e revertida) |

Ordem do primeiro ciclo: 6 mutantes sobreviveram (NAWS oferecido pelo equipamento, sobra de leitura, filtro de organização do ativo para o administrador global, `If-Match` de registro já guardado no PUT e no PATCH, e uma mutação mal escrita); os testes foram reforçados e todo o conjunto foi reexecutado.

## 6. Não homologado / limitações

- **Nenhum equipamento real.** As personas do laboratório não enviam negociação própria e são sintéticas; a negociação foi exercitada contra um servidor escrito no teste (e a persona prova só o caminho sem negociação do lado dela). Temporização, eco, modos binário/linha e paginação de firmwares reais não foram observados.
- A persona pagina por linha (espera `Enter` depois de `--More--`) e a tecla de paginação do modelo não pode conter `LF`: o roteiro de laboratório desliga a paginação (Cisco) ou usa saídas curtas (Aruba/Huawei). Uma coleta paginada sobre Telnet fica sem prova no laboratório.
- Não há `NAWS`/`TTYPE`: um equipamento que exija tamanho de terminal pode paginar ou recusar.
- `CR LF` é o fim de linha enviado; um equipamento que trate `CR LF` como duas teclas ("Enter" duplo) precisaria de ajuste por modelo (não implementado).
- A política só é aplicada na abertura do transporte (e pelo SERVER antes de despachar): uma sessão já aberta não é derrubada quando o administrador desliga o interruptor. O pacote assinado deve ter validade; o encerramento na revogação é do despachante (03-T13).
- Não há log de eventos por mensagem (por desenho, para não registrar dados); só `telnet_cleartext_session` e `telnet_protocol_violation` (código estático).

## 7. Pontos para a revisão do Sênior (obrigatória)

1. `telnet.rs::IacParser::feed`: máquina de estados (`Data`/`Iac`/`Negotiate`/`SbOption`/`SbBody`/`SbIac`), tetos (`control`, `subnegotiation_byte`, `replies`), `CR NUL` e a regra de que o byte NUL só é descartado depois de `CR`.
2. `negotiate`: resposta única por opção e direção (RFC 1143 simplificada); confirmar que o equipamento não consegue forçar laços nem amplificação além de `MAX_NEGOTIATION_REPLIES`.
3. `read_chunk`/`flush`: cancel-safety (nenhum `await` entre ler do soquete e analisar; fila `out` esvaziada com `write`), e o que acontece com os dados já decodificados quando um erro de protocolo chega no mesmo bloco cru (são descartados: falha fechada).
4. Política: `TransportPolicy` (AGENT) e `telnet_allowed`/`load_for_asset` (SERVER); falha fechada de `load_for_asset`; que `connect` confere antes de resolver/abrir o soquete.
5. Segredos em log/erro/`Debug` (o aviso `telnet_cleartext_session` e `telnet_protocol_violation`).
