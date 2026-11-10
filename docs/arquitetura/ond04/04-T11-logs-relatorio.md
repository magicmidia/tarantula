> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Revisão do Sênior recomendada (sanitização, isolamento entre organizações em AGENT compartilhado).**

## Logs do AGENT e relatório de problema (04-T11)

Fontes: DEC-025/030/082/105/129 (P-46), roadmap 3.4 ("logs do AGENT enviados em lote limitado e sanitizado", "polling para 'ao vivo' (2 s)", "pacote de diagnóstico sanitizado… destino webhook opcional"), mockup ("Log do coletor", "Baixar", "Reportar bug"), `Tarantula-AGENT/src/log.rs`. Código novo: `Tarantula-AGENT/src/log_shipper.rs`, migração do AGENT **0020–0024** (`log_ring`; a faixa 0015–0019 é do T6), `Tarantula-SERVER/src/agent_logs.rs` e `problem_reports.rs`, migração `0290_agent_logs.sql`, testes de ambos. **Lacuna do roadmap:** `/problem-reports` não tem tarefa de SERVER própria; fica aqui.

### Log estruturado, não texto livre

O AGENT envia entradas **estruturadas com vocabulário fechado**, nunca a linha de log bruta e nunca saída de equipamento:

```json
{ "ts_unix": 0, "level": "error|warn|info", "component": "session|collector|scheduler|vault|storage|time|package|change",
  "code": "<código estável do catálogo do AGENT>", "organization_id": "<hex>|null",
  "fields": { "<chave do vocabulário>": "<escalar ≤ 64 caracteres>" } }
```

`code` e as chaves de `fields` vêm de um catálogo compilado (`log::Catalog`); código/chave fora dele vira `code = "unknown"` **sem** `fields`. Valores: só escalares curtos de classes permitidas (`asset_id`, `job_id`, números, enum); qualquer valor que case com a varredura de segredos ou contenha controle é **descartado** e contado. Teto por entrada 512 bytes. Entrada de nível do AGENT (`organization_id = null`: partida, tempo, disco) é entregue a **cada organização vinculada**, sem identificadores de outra organização por construção.

### Anel local e envio

- **Anel (AGENT):** tabela `log_ring` em SQLite, no máximo 10 000 entradas e 8 MiB; a mais antiga é sobrescrita (**log pode ser descartado**; resultados, não: DEC-025 continua valendo e o anel é separado do *spool* de resultados). Um contador de `dropped` vai junto no próximo lote, visível na tela.
- **Lote:** `TARANTULA_AGENT_LOG_V1\n` + JSON `{v:1, batch_id, dropped, entries:[…]}`, ≤ 200 entradas **e** ≤ 48 KiB (< 64 KiB, DEC-082), no máximo 1 lote por 10 s e 600 entradas/min por vínculo de organização; excedente é descartado **com contagem**. Envio em quadro de **melhor esforço** (sem repetição durável; perdido não volta; o SERVER é idempotente por `batch_id`). Sem sessão: acumula só no anel.
- **Entrada hostil/volume:** o SERVER revalida o lote inteiro (vocabulário, tamanho, taxa por AGENT, ≤ 200 entradas); lote inválido é recusado e contado (`log_batches_rejected`); reentrega do mesmo `batch_id` não duplica.

### SERVER (migração 0290)

`agent_log_entries` (id, organização, `agent_instance_id`, `received_at` central, `observed_at` (evidência), `level`, `component`, `code`, `fields` jsonb ≤ 512 B, `batch_id`), com FK composta ao vínculo AGENT–organização, RLS `FORCE`, `PTA20`; runtime só `SELECT`; escrita por `agent_log_ingest` (`SECURITY DEFINER`, confere AGENT autenticado × vínculo ativo × `organization_id` da entrada). **Teto por (organização, AGENT): 200 000 linhas** (a mais antiga cai; provisório, contabilizado e visível como `evicted`) e **retenção 30 dias** (P-46) por `received_at`, purga item a item pelo agendador. Organização suspensa: não grava novas; as existentes seguem legíveis conforme DEC-067.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET agents/{id}/logs` | `agent_log.read` | `?level=&component=&code=&since=&until=&after=<cursor>&limit≤200`; ordem por (`received_at`, id); "ao vivo" = `after` do último recebido, a cada 2 s pela WEB; AGENT de outra organização `404` |
| `GET agents/{id}/logs/download` | `agent_log.read` | NDJSON ≤ 10 MiB e ≤ 7 dias por pedido, `Content-Disposition`, **auditado**; excedente ⇒ `413 range_too_large` |
| `POST problem-reports` | `problem_report.create` | gera o pacote de diagnóstico (abaixo); `Idempotency-Key`; `202` + id |
| `GET problem-reports/{id}`, `GET …/{id}/download` | `problem_report.create` (**só os do próprio autor**) ou `problem_report.read_all` (**nova**, A*/A/—/—: Administrador lê os da organização) | estado e arquivo (24 h). `change.manage` não tem relação com relatório de problema e **não** é exigida aqui |
| `GET problem-reports` | idem (autor: os próprios; `problem_report.read_all`: todos) | lista com cursor |

Limite de leitura: 1 consulta/s por sessão e AGENT em *polling* (`429` com `Retry-After`).

### Relatório de problema (pacote de diagnóstico sanitizado)

JSON ≤ 1 MiB `tarantula.problem-report/v1`, gerado do estado **da organização** do contexto: versões do SERVER/AGENT/protocolo, `readiness`/saúde dos componentes, contagens de jobs/alertas por estado, **códigos** de alertas abertos, últimas 200 entradas de log do AGENT escolhido (já sanitizadas), limiares efetivos, a tela e a descrição escritas pelo usuário (≤ 2 000 caracteres, **varredura de segredo**: suspeita ⇒ `400 secret_suspected`, o usuário edita). **Nunca:** configuração de equipamento, comandos, evidência, segredos, certificados, endereços internos de rede dos ativos (só ids), e-mails de outros usuários. Armazenado como artefato com TTL de 24 h (200 pacotes por organização, mais antigo cai); download autenticado e auditado. **Destino webhook opcional:** o relatório escolhe um **canal** `webhook` já existente da organização (T9; a mesma lista de destinos e as mesmas guardas de SSRF/TLS/assinatura) e envia só `{id, resumo, link}`, nunca o pacote. Não existe "Bugtracker" do mockup: a integração com sistema externo é o webhook.

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `agent_log.read` | A* | A | A | — |
| `problem_report.create` | A* | A | A | — |
| `problem_report.read_all` (**nova**) | A* | A | — | — |

(Operador e leitor: Pergunta 9, provisório.) Leitura de log pelo global sem vínculo é auditada.

### Auditoria

`agent_logs.downloaded` (AGENT, intervalo, tamanho; sem conteúdo), `problem_report.created|downloaded|sent` (`downloaded` registra se foi o autor ou `read_all`), `agent_log.listed` só para global sem vínculo. Rejeição/descarte de lote e `evicted` ficam em contadores e na tela, não na auditoria de usuário.

### Invariantes de segurança

1. **Isolamento em AGENT compartilhado (DEC-030):** entrada com `organization_id` que o AGENT não serve, ou lote misturando organizações, é recusada; uma organização nunca lê entrada de outra nem identificadores dela.
2. **Sem segredo, sem saída de equipamento:** teste planta senha, *community* SNMP e linha de configuração em cada ponto (campo, mensagem de erro de coleta, saída de comando) e varre anel, lote, tabela, resposta, download e relatório; o teste precisa achar a senha quando plantada de propósito.
3. Limites que descartam têm contador visível (`dropped`, `evicted`, `rejected`).
4. Vocabulário fechado: código desconhecido é `unknown` sem campos.
5. `after`/`since` hostis (fora de faixa, não monotônico) falham fechados sem varredura global.

### Provas exigidas

AGENT: anel limitado (sobrescrita, contador), taxa (excedente descartado e contado), sanitização (cada classe), lote ≤ 48 KiB com 200 entradas de 512 B, sem sessão acumula. SERVER: ingestão idempotente; vínculo/organização cruzados; teto 200 000 e retenção 30 d com relógio injetado; `after` em *polling*; download limites e auditoria; relatório (varredura, TTL, webhook por canal com SSRF herdado); isolamento entre duas organizações no mesmo AGENT; matriz (inclui: Operador autor lê o próprio e `403/404` no de outro; Administrador lê todos). **Mutações:** aceitar `organization_id` não servido; leitura de relatório alheio por quem só tem `problem_report.create`; vocabulário aberto; sanitização desligada; lote sem teto; retenção por `observed_at` (relógio do AGENT); relatório incluindo configuração.

### Riscos

Logs sem durabilidade perdem o motivo de uma falha que ocorreu offline (aceito; o alerta de T8 e o estado do job são a fonte durável); 600 entradas/min × AGENTs de milhares de ativos pode superar o teto de armazenamento: medir; catálogo de `code` do AGENT é contrato e cresce com cada módulo (um teste exige que todo `log::` do AGENT use código do catálogo).
