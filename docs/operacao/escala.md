# Limites de escala do SERVER (07-T8b)

Parte de [docs/operacao](README.md). Os valores que a carga da 07-T8 mostrou serem os que decidem quantos AGENTs uma instalação atende ficavam **fixos em código**; agora são variáveis `TARANTULA_*` do SERVER (`serve`). **Nada aqui é capacidade**: DEC-015 não fixa teto nem estimativa, e nenhum número deste arquivo foi medido como "quantos AGENTs cabem". O padrão de cada variável é exatamente o valor que era fixo; **sem a variável, o comportamento não muda**.

## O que é configurável

| Variável | Padrão | Faixa aceita | O que limita |
|---|---|---|---|
| `TARANTULA_DB_POOL_MAX` | `32` | 1 a 262143 | Conexões do pool de runtime: cada sessão de AGENT e cada requisição da API seguram uma enquanto trabalham. O teto é o do `max_connections` do PostgreSQL |
| `TARANTULA_DB_ACQUIRE_TIMEOUT_SECONDS` | `3` | 1 a 30 | Quanto uma operação espera por uma conexão livre antes de falhar com erro temporário (o AGENT tenta no ciclo seguinte) |
| `TARANTULA_ENROLL_RATE_GLOBAL` | `600` | 1 a 100000 | Inscrições aceitas por janela, de todas as origens somadas |
| `TARANTULA_ENROLL_RATE_PER_ADDRESS` | `10` | 1 a 100000, e não acima do limite global | Inscrições por janela de um mesmo endereço de origem do socket |
| `TARANTULA_ENROLL_RATE_WINDOW_SECONDS` | `60` | 1 a 86400 | A janela dos dois limites acima |
| `TARANTULA_ENROLL_MAX_TRACKED_ADDRESSES` | maior entre `4096` e o limite global | 1 a 1000000 | Origens acompanhadas ao mesmo tempo; mapa cheio de origens ativas recusa as novas (falha fechada) |
| `TARANTULA_ENROLL_MAX_CONNECTIONS` | `256` | 1 a 65535 | Conexões simultâneas no listener de inscrição |
| `TARANTULA_ENROLL_MAX_CONNECTIONS_PER_ADDRESS` | `8` | 1 a 65535, e não acima do total de conexões | Conexões simultâneas por origem, contadas antes do handshake TLS |

Regras:

- **Valor inválido impede a subida** (não numérico, zero, negativo ou acima do teto da faixa): o `serve` sai com erro que cita a variável e a faixa, nunca o valor, antes de abrir a primeira conexão. `tarantula-server config check` aplica a mesma leitura e acusa a regra `scale_limits` (`bad_format`) sem imprimir valor.
- **Os tetos são proteção escolhida (07-T16), não capacidade e não limite de produto (DEC-015).** Inscrições por janela no total: no máximo 100000 (e a janela mínima é de 1 s); conexões simultâneas do listener de inscrição: no máximo 65535 (uma por porta de origem, e perto do que um processo comum sustenta em descritores); origens acompanhadas: no máximo 1000000 (memória da tabela de origens). O pool de runtime vai até o `max_connections` do PostgreSQL e a espera dele só até o corte de sessão do AGENT (mais que isso nunca devolveria erro útil). Os limites **por origem** seguem o teto do total e um limite por origem **acima do total** (taxa ou conexões) é recusado por incoerente. Quem precisar de mais que um teto deve pedir a decisão do responsável: o teto não é uma estimativa do que o sistema aguenta, só barra o absurdo na porta sem mTLS. Uma configuração antiga acima do teto (por exemplo `TARANTULA_ENROLL_RATE_GLOBAL=1000000` dos ensaios de escala) **deixa de subir** e acusa `scale_limits`/`bad_format`: baixe o valor.
- **Pool acima do `max_connections` do PostgreSQL** não é recusado na subida: só falha em execução, quando o PostgreSQL recusa a conexão que passa do limite, e as conexões do SERVER podem ocupar vagas que o console de recuperação (DEC-062) precisa. Deixe folga no `max_connections` para o console e a manutenção.
- **Elevar um limite é decisão do operador, não medida de capacidade.** O pool maior só ajuda se o PostgreSQL aceitar as conexões (`max_connections` e memória dele): some o pool do SERVER, as conexões de manutenção e a folga. Na frota de dez mil AGENTs do laboratório, o pool maior **não** reduziu a saturação (A/B, `docs/arquitetura/ond07/07-T8b-escala.md`: o limite medido ali foi a durabilidade em disco e o relé do ambiente, não o pool). Detalhe em [07-T8b-escala.md](../arquitetura/ond07/07-T8b-escala.md).
- **Os limites de inscrição são defesa contra abuso** (DoS da porta sem mTLS): elevá-los para inscrever uma frota grande de uma vez é razoável numa janela de implantação controlada; deixá-los altos em operação normal amplia a superfície. Volte ao padrão depois da implantação.
- O limite global de inscrição só vale por **instalação com a inscrição aberta** (modo `managed`); no modo `external` não há listener de inscrição.

## Nota de upgrade (07-T16): tetos novos

Os tetos de inscrição desta versão são **menores** que os da anterior (taxa global e por origem 100000, conexões 65535, origens acompanhadas 1000000; a janela mínima segue 1 s). Quem tinha configurado um valor **acima** do novo teto (por exemplo `TARANTULA_ENROLL_RATE_GLOBAL=1000000`, usado nos ensaios de escala) **não consegue mais subir o `serve`** depois da atualização: ele sai citando a variável e a faixa, e `tarantula-server config check` acusa `scale_limits`/`bad_format`. Antes de atualizar, confira as variáveis `TARANTULA_ENROLL_*` do serviço e baixe o que passar do teto (`tarantula-server config check` com o ambiente novo, antes de reiniciar). Os tetos são proteção, não capacidade (DEC-015).

## O que continua fixo (e por quê)

Estes limites existem no código, **não impedem escalar o número de AGENTs** e não foram transformados em variável (sem abstração especulativa; a carga não os atingiu):

- por **sessão** de AGENT: quadros de `JobPoll` e de `LogBatch`, referências pendentes no `AgentHello`, tamanho de quadro e capacidade da fila de saída, em `Tarantula-SERVER/src/agents.rs`; são proteção contra uma sessão abusiva, não soma entre AGENTs;
- do **corpo** da inscrição, prazos do handshake e vida da conexão de inscrição, `DispatchConfig` (ofertas por `JobPoll`, lease), lote do publicador do outbox e `STREAM_*` do JetStream: dimensionam um recurso, não o número de AGENTs. Se uma medição futura mostrar que um deles limita, vira variável com o mesmo padrão (uma linha em `RANGES`, uma regra no `config check`).

## Como conferir

```bash
tarantula-server config check
```

Com as variáveis do serviço no ambiente. A regra `scale_limits` é `ok` ou `fail` (`bad_format`); o resto do comando segue como descrito em [operacao.md](operacao.md).

## Dívidas

- Nenhuma variável aqui foi exercitada com uma frota de vinte mil AGENTs: a rodada de escala registra o que foi e o que não foi medido (`docs/arquitetura/ond07/07-T8b-escala.md`).
- Os padrões continuam provisórios (DEC-015): a definição de valores por porte de instalação depende de medição na matriz de plataformas (P-70), que ainda não existe.
