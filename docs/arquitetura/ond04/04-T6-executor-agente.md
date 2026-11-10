> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1). Revisão do Sênior obrigatória.**

## Executor de escrita no AGENT (04-T6)

Fontes: DEC-019/020/025/026/036/038/071/128 #5, ARQUITETURA ("Registro local de início precede efeito externo. Queda após envio não prova falha nem permite repetir automaticamente; reconciliar por leitura quando seguro"), [04-T5](04-T5-mudancas.md) (estados), [04-T7](04-T7-autorizacoes-escrita.md) (`write_gate`), 03-T5/T6 (SSH, chaves de host, Telnet), 03-T10 (cofre), [agent-coletor](../../desenvolvimento/agent-coletor.md) (`render_action_command` já existe e é testado, sem execução). Código novo: `Tarantula-AGENT/src/collector/actions.rs`, `Tarantula-AGENT/src/intent_log.rs`, migração do AGENT **0015+** (`change_intents`), `Tarantula-AGENT/tests/change_e2e.rs`. Pontos de contato em arquivo alheio (um escritor): `jobs.rs` (despacho do `kind`), `session.rs`/`package.rs` (quadros), `main.rs`.

### O que o AGENT faz e não faz

Executa **somente** o `JobAssignment kind="change.apply"` cuja `WriteAuthorization` o `write_gate` (T7) aceitou. Não decide **o que** corrigir (a política é do SERVER; Pergunta 1), não renova prazo, não tenta de novo, não faz rollback. Uma mudança tem 1–20 passos; executa na ordem e **para no primeiro que não for provadamente aplicado**.

### Contrato da execução (ordem fixa; cada etapa fecha em falha)

1. **Gate (T7):** assinatura, organização, AGENT, ativo servido, validade com tempo comprovado, uso único, `model_sha256` do pacote, *digest* dos comandos, transporte permitido (Telnet: as duas chaves do pacote), `offline_ok` quando sem sessão, cofre/credencial vigente (DEC-026), disco (DEC-025). Recusa ⇒ relatório `refused` com código; **nada** é aberto no equipamento.
2. **Renderização local** de cada passo por `render_action_command` do modelo assinado (só `{{param}}` declarado e valor aprovado por `Param::accepts`); o *digest* dos comandos tem de igualar o da autorização, senão `refused(digest_mismatch)`.
3. **Sessão** pelo mesmo caminho da coleta (SSH/Telnet, chave de host aprovada; chave alterada ⇒ `refused(host_key_changed)`; credencial só do cofre, `Zeroizing`).
4. **Leitura prévia** (pré-condições do modelo + estado-base): coleta os fatos citados em `preconditions` e a configuração normalizada; compara o *hash* com `expected_base_sha256` da autorização. Divergência ⇒ `refused(precondition_failed)` — **nunca sobrescreve às cegas**.
5. **Intenção durável** (`intent_log`): grava `intent_recorded` com `fsync` **antes do primeiro byte de escrita**. Antes de **cada** comando grava `sending(index)`; depois da resposta, `acked(index)`/`rejected(index)`. SQLite em modo WAL com `synchronous = FULL`.
6. **Envio** comando a comando: espera o *prompt* do modelo e classifica a resposta com os `error_patterns` da ação (ação sem eles nem chega aqui: `action_not_writable`). Resposta ambígua, *timeout* ou fechamento da sessão ⇒ `uncertain` (nunca `rejected`).
7. **Leitura de verificação** dentro da mesma autorização (`verify_read`), só para registrar o *hash* pós-aplicação no relatório; a **avaliação** é do SERVER (T5 `verifying`).
8. **Relatório** (abaixo), persistido antes do envio e reenviado até o recibo (idempotente por `job_id`+`attempt`).

### Estados da intenção (AGENT) e o que cada um permite

`intent_recorded → sending(i) → acked(i) … → done` \| `rejected(i)` \| `uncertain`. Terminais: `done`, `rejected`, `uncertain`. **Reinício/queda:** qualquer intenção em `intent_recorded` ou `sending` sem terminal vira `uncertain` na partida (o AGENT **não reenvia**), e o relatório sai com `commands_attempted = i`. Proibido: voltar de terminal; apagar a intenção antes do recibo do SERVER (DEC-025: preserva o resultado); iniciar um segundo `intent` para a mesma mudança (`UNIQUE(change_id)`); iniciar escrita em ativo com `intent` não terminal.

**Reconciliação por leitura:** ao voltar a sessão e dentro da mesma autorização (`verify_read`), o AGENT coleta e relata o *hash* atual; o SERVER só fecha `uncertain → completed (reconciled)` se o estado esperado estiver **provado**; caso contrário, fica à decisão da pessoa (`resolve`, T5). O AGENT nunca conclui sozinho.

### Relatório `TARANTULA_AGENT_CHANGE_RESULT_V1`

Carga `TARANTULA_AGENT_CHANGE_RESULT_V1\n` + JSON no `JobFinish` (molde de `TARANTULA_AGENT_FACTS_V1`, 03-T14). Teto: 16 KiB (bem abaixo dos 64 KiB do evento, DEC-082). Chave desconhecida ou campo faltando ⇒ o SERVER recusa o relatório e fecha o job `failed/report_rejected` (DEC-128; o resultado do AGENT fica preservado, não perdido).

```json
{ "v": 1, "job_id": "…", "change_id": "…", "attempt": 1, "authorization_id": "<32 hex>",
  "asset_id": "…", "outcome": "applied|rejected|partial|uncertain|refused",
  "refusal_code": "not_authorized|expired|time_untrusted|replay|scope|digest_mismatch|model_mismatch|precondition_failed|host_key_changed|telnet_not_enabled|offline_not_allowed|credential_unavailable|storage_paused|action_not_writable|busy",
  "steps_total": 3, "steps_applied": 1, "commands_total": 7, "commands_attempted": 4, "commands_acked": 3,
  "first_failed_index": 3, "base_sha256": "<hex>", "post_sha256": "<hex|null>",
  "time_proof": "trusted|untrusted", "started_at_unix": 0, "finished_at_unix": 0,
  "output": "<sanitizado, ≤ 8192 bytes>", "offline": false }
```

`started_at/finished_at` são **evidência** do AGENT, nunca autoridade (DEC-036; o SERVER registra `observed_skewed`). `output` passa pela sanitização do modelo **e** pelas ocorrências literais da credencial (marca fixa), e é truncada; texto do equipamento é dado. `partial` quando ao menos um comando foi `acked` e a execução parou antes do fim; `rejected` só quando **nenhum** comando teve efeito provado; dúvida ⇒ `uncertain`. Campos com credencial, comando literal e saída bruta **não existem** no esquema.

### Dados do AGENT (migração 0015+)

`change_intents` (change_id único, job_id, attempt, authorization_id, asset_id, `state`, `commands_total`, `commands_attempted`, `commands_acked`, `base_sha256`, `report_pending` bool, timestamps locais), `write_authorization_uses` (T7). Sem coluna de comando nem de saída. Retenção local: até o recibo do SERVER, depois o prazo comum de histórico (DEC-025: nunca antes do recibo).

### Provas exigidas

`tests/change_e2e.rs` com SERVER real, AGENT real e **simulador de laboratório com persona de escrita** (a estender, T15; sem isso o E3 é impossível): (1) queda **após enviar** o comando *i* (ponto de falha injetado em cada fronteira: após `intent_recorded`, entre `sending` e envio, após envio e antes do `ack`, após o último comando) ⇒ na partida `uncertain`, **zero reenvio** (o simulador conta comandos recebidos); (2) comando rejeitado pelo simulador ⇒ `rejected`/`partial` conforme o índice, sem continuar; (3) aplicação parcial; (4) Telnet com uma chave ⇒ `refused(telnet_not_enabled)` e nenhum soquete aberto; (5) *digest* divergente, base divergente (alguém mudou o equipamento) ⇒ `refused`, nada escrito; (6) host key alterada; (7) relatório reenviado após queda é aceito uma vez; (8) segredo plantado (senha) não aparece em `change_intents`, relatório, log nem arquivo temporário. **Mutações:** gravar a intenção depois do envio; reenvio de intenção `sending` na partida; classificar resposta ambígua como `rejected`; pular a leitura prévia; `output` sem sanitização; ignorar `UNIQUE(change_id)`.

### Dependências e riscos

Depende de T5 (campos do `JobAssignment` e quadro de relatório congelados), T7 (`write_gate`), 03-T5/T6 e do cofre (03-T10); **`error_patterns` e passos de escrita no modelo (Pergunta 6) e personas de escrita no laboratório**. Risco principal: classificação de erro depende de *regex* por modelo/firmware (falso `applied` num equipamento que aceita e ignora silenciosamente é detectável só pela verificação do SERVER); sem atomicidade em equipamento sem transação; E3 não é E5.
