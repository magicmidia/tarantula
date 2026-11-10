> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1).**

## Simulação e importação de referência (04-T4)

Fontes: roadmap 3.4 ("simulação sem efeito", "Importar de referência", "Gerar política a partir das diferenças"), [04-T2](04-T2-politicas.md) (documento), [04-T3](04-T3-avaliacao.md) (motor puro), 03-T15 (diff), 03-T17 (varredura de segredos). Código: `Tarantula-SERVER/src/policy_simulation.rs`, migração `0220_policy_simulation.sql`, `tests/policy_simulation.rs`.

### Simulação

Pergunta que responde: "se eu publicar este rascunho, quantos ativos violam cada regra?". Roda o **mesmo** `evaluate_asset` de T3 sobre os dados correntes, com a revisão a simular (rascunho ou revisão `n`), e **não produz efeito**: não escreve `compliance_*`, `evaluation_runs`, alertas, mudanças, notificações, outbox nem auditoria de domínio além de `policy.simulated`; não abre conexão de rede nem chama o AGENT.

Para paginar sem recalcular e sem efeito sobre os dados canônicos, o resultado fica numa **tabela de rascunho própria** (`policy_simulations` + `policy_simulation_hits`), com `expires_at` = +1 h e purga pelo agendador (item a item). Teste de "sem efeito" compara um *hash* das tabelas de T3/T5/T8/outbox antes e depois e prova que nenhum soquete foi aberto (injeção de conector que falha o teste).

| Item | Regra |
|---|---|
| Estados | `running` → `completed` \| `failed` \| `cancelled`; `completed`/`failed`/`cancelled` finais; expirada some. Cancelar entre lotes de 200 ativos |
| Concorrência | no máximo 2 simulações em andamento por organização e 1 por política (excesso `429 simulation_busy`); mesma `Idempotency-Key` devolve a mesma simulação |
| Limites | ≤ 5 000 acertos guardados por regra e por simulação (excedeu: `truncated: true` e a **contagem total continua exata**); o teto vale para o armazenamento, não para o escopo (DEC-015) |
| Conteúdo | `counts` por regra e `outcome` (as 5 saídas, incluindo `insufficient_data` à vista), `affected` paginado por (regra, ativo) com `outcome`, severidade, **evidência sanitizada** (≤ 5 linhas), `parse_errors` (regex/ação/escopo inválidos com ponteiro JSON: a simulação **falha a regra**, não a simulação) |
| Escopo e acesso | só ativos da organização; `policy.manage`; modelos do escopo precisam estar publicados |

Retorno consumido pelo assistente de 3 etapas (T13): "N dispositivos no escopo", "já cobertos por outra política: M" (Pergunta 4), contagens por regra, lista afetada.

### Importar de referência e gerar a partir das diferenças

Funções **puras** que só produzem **candidatos** a regra; nada é gravado: o usuário os revê e coloca no rascunho (`PUT draft`).

- `POST policies/{p}/import-reference` `{asset_id, version_id?}`: candidatos a partir da representação **sanitizada normalizada** de uma versão do ativo (a corrente por padrão): cada bloco de nível superior vira `block_present`, cada linha isolada vira `lines_present` (agrupadas por palavra-chave), marcadas `selected: false`. ≤ 200 candidatos; excedente informado em `omitted`.
- `POST policies/{p}/from-diff` `{asset_id, from_version, to_version}`: linhas acrescentadas ⇒ `lines_present`; removidas ⇒ `lines_absent` (diff de 03-T15, normalizado). ≤ 200 candidatos.

Regras de segurança: (1) só a representação sanitizada é lida (`artifact.read`) e a varredura de segredos descarta qualquer linha suspeita, contada em `skipped_sensitive`; linha que o modelo marca como volátil (`volatile_lines`) também é descartada (relógios, contadores); (2) o texto do equipamento é **dado**: vira `text` literal de regra com `match: exact`; nunca vira regex, `remediation` ou parâmetro (o candidato não sugere ação de correção); (3) ativo/versões de outra organização `404`; (4) a rota exige `policy.manage` **e** acesso de leitura ao artefato sanitizado do ativo (mesmo guard de `diff_api`); versão excluída/retida ⇒ `410` como no diff.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST policies/{p}/simulate` | `policy.manage` | `{source: "draft"\|{revision:n}}` ⇒ `202` + `simulation_id` (`Idempotency-Key`) |
| `GET policies/{p}/simulations/{id}` | `policy.manage` | estado, contagens, `parse_errors` |
| `GET policies/{p}/simulations/{id}/affected` | `policy.manage` | acertos (cursor; filtros `rule`, `outcome`) |
| `POST policies/{p}/simulations/{id}/cancel` | `policy.manage` | cancela |
| `POST policies/{p}/import-reference` | `policy.manage` | candidatos (nada gravado) |
| `POST policies/{p}/from-diff` | `policy.manage` | candidatos (nada gravado) |

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `policy.manage` (todas as rotas acima) | A* | A | — | — |

Simulação revela quais ativos violam (inventário + estado): por isso `policy.manage` e não `policy.read`.

### Auditoria

`policy.simulated` (política, origem, contagens agregadas), `policy.reference_imported`, `policy.diff_generated` (identificadores e contagem de candidatos e de `skipped_sensitive`; **nunca** o texto).

### Invariantes de segurança

1. Efeito nulo comprovado por teste (tabelas canônicas, outbox, soquetes).
2. Mesma função de avaliação que a produção: um teste executa a mesma entrada pelos dois caminhos e exige resultado idêntico (impede divergência "simulou ok, publicou diferente"). O orçamento é de **trabalho**, não de relógio (T3): o mesmo ativo estoura nos dois ou em nenhum; só o watchdog do worker usa tempo e ele não grava resultado.
3. Candidatos sem segredo: fixture com senha plantada (linha, bloco e diff) não aparece em candidato, resposta nem tabela.
4. Isolamento: simulação de outra organização não é legível nem por `id` (RLS e `404`).
5. Expiração e cancelamento não deixam acertos órfãos.

### Provas exigidas

`tests/policy_simulation.rs`: contagens corretas por regra e `outcome` (com os cinco valores presentes), `insufficient_data` à vista; sem efeito (hash + soquete); concorrência (3.ª simulação `429`; controle positivo com a anterior concluída); cancelamento entre lotes; expiração; truncamento com contagem exata; candidato descartado por segredo (controle positivo: linha comum entra); volátil descartada; ativo/versão alheios `404`; matriz. **Mutações:** simulação gravando `compliance_*`; varredura de segredo desligada; segunda implementação de avaliação (divergência); teto de acertos; acesso a `policy.read`.

### Riscos

Simulação de escopo muito grande ocupa o worker: limitada pelos mesmos semáforos de T3 (a simulação cede a vez à avaliação de produção); candidatos de importação só refletem o estado de **um** ativo (não provam que é o padrão certo), por isso nascem desmarcados.
