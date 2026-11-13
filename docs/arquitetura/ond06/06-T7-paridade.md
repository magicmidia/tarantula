> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (06-T1); nada implementado. Revisão do Sênior não obrigatória.**

## Ferramenta de paridade `check_parity.py` (06-T7)

Fontes: roadmap 3.6 e 5.4 (critério 3: "toda operação da OpenAPI tem teste de servidor, matriz de autorização T-04, evento de auditoria, CLI e TUI (paridade)"), 0.3 T-05 (Python só em ferramentas), [06-T4](06-T4-cli.md) (manifesto `parity.json`, inventário), [06-T5](06-T5-tui.md) (registro de telas), `Tarantula-SERVER/tools/openapi_lint.py` (leitor de YAML **sem biblioteca**; funções `ler_contrato` e `_operacoes`, reaproveitadas), `tools/verificar.py` e [QUALIDADE](../../desenvolvimento/QUALIDADE.md) (como o lint entra na verificação). Código novo: `Tarantula-SERVER/tools/check_parity.py` e `Tarantula-SERVER/tools/test_check_parity.py` (dono: T7). Dependências: **nenhuma** (biblioteca padrão do Python; `import openapi_lint` da mesma pasta, sem PyYAML).

### O que a ferramenta decide

Entradas: `Tarantula-SERVER/protocol/admin.openapi.yaml` (via `openapi_lint.ler_contrato`) e `Tarantula-SERVER/crates/cli/parity.json`. **Falha (código 1)** quando:

1. **Operação sem entrada** no manifesto (OpenAPI nova sem comando/tela/isenção): lista as `operationId`.
2. **Sem CLI e sem isenção de CLI** (`cli` ausente e sem `exempt.cli`), ou **sem TUI e sem isenção de TUI**. Isenção citada tem de existir em `exemptions` com `text`, `decision` (DEC ou Pergunta) e `approved_by`; isenção **órfã** (código sem uso) também falha.
3. **Entrada obsoleta:** chave do manifesto sem operação na OpenAPI (rota removida/renomeada).
4. **`x-service-access` ausente** em operação ([T2](06-T2-contas-de-servico.md)), ou valor fora de `role`/`denied`/`self`.
5. **Colisão:** dois comandos CLI iguais para operações diferentes sem `shared: true` justificado (a exceção é o par `whoami`, que une duas operações de propósito).
6. **`pending` mal formado:** item de `pending` (capacidade prevista e ainda sem operação) sem onda e sem data, ou que **já** tem operação na OpenAPI (passou a existir: precisa sair de `pending`).

Saída: relatório por categoria com contagens (`operações`, `com CLI`, `com TUI`, `isenções`, `pending`) e as `operationId` faltantes; **sem** segredo nem trecho do corpo da OpenAPI. Códigos de saída: `0` conforme, `1` violações, `2` documento ou manifesto fora do subconjunto lido (nenhuma regra avaliada), igual ao `openapi_lint.py`.

```
python -X utf8 Tarantula-SERVER/tools/check_parity.py [--estrito | --informativo] [--tabela] [--verificar-doc] [--json]
python -X utf8 Tarantula-SERVER/tools/check_parity.py --autoteste
```

- `--informativo` (**padrão até o aceite da OND-06**): imprime as lacunas e sai com `0`; roda desde já no `tools/verificar.py` (roadmap, calendário das ondas: "já roda em modo informativo desde a 03, para que a OND-06 não encontre dívida"). `--estrito`: falha com `1` (o **CI**); vira o padrão no aceite ([T11](06-T11-aceite.md)).
- `--tabela`: gera a tabela de inventário (a mesma de [06-T4](06-T4-cli.md), entre `<!-- parity:begin -->` e `<!-- parity:end -->`) a partir da OpenAPI e do manifesto.
- `--verificar-doc`: compara o trecho entre os marcadores de `06-T4-cli.md` com o que `--tabela` geraria e **falha** se divergir (impede o inventário de envelhecer, [LICOES](../../desenvolvimento/LICOES-REVISAO.md) 17). Em modo `--estrito` o trecho divergente é violação.
- `--autoteste`: casos embutidos (como `openapi_lint.py --autoteste`) que provam cada regra com um par **bom/ruim** (a ferramenta falha no ruim e passa no bom).

### Duas pontas, um manifesto

O Python liga **OpenAPI ↔ manifesto**. A ponta **manifesto ↔ código** é de **testes Rust**: T4 prova que toda folha do `clap` está no manifesto e todo comando do manifesto existe; T5 prova o mesmo para telas. Nenhum dos três depende de compilar o outro, e o Python **não** exige binário construído (a CI do manifesto roda em segundos, sem banco). Se alguém editar só o `clap`, o teste Rust falha; só o manifesto, o teste Rust ou o Python falha; só a OpenAPI, o Python falha.

### Integração

- `tools/verificar.py`: nova suíte `parity` (`python … --informativo`, `--estrito` no `--completo` depois do aceite) e regra de `--afetados`: tocar `admin.openapi.yaml`, `crates/cli/parity.json` ou `tools/check_parity.py` roda a suíte; é arquivo compartilhado (Integrador).
- **Operações novas das ondas seguintes** (OND-05: descoberta, topologia, terminal) entram no manifesto **na mesma mudança** que as cria na OpenAPI; a trilha dona da operação entrega a linha; o `--estrito` impede esquecer.

### Provas exigidas

- **Autoteste:** uma OpenAPI mínima e um manifesto mínimo por regra (1–6), cada um com o caso que **falha** e o caso irmão que **passa** (controle positivo): operação sem CLI; sem TUI; isenção inexistente; isenção órfã; entrada obsoleta; `x-service-access` ausente; colisão; `pending` já existente.
- **Sobre os arquivos reais:** com `parity.json` completo e o OpenAPI atual a execução `--estrito` sai `0` e imprime o total de operações (**o número vem da saída**, não deste texto: 214 antes da T2, 224 depois, em 11/11/2026); remover **uma** entrada de teste do manifesto falha com exatamente aquela `operationId` (**mutação**); acrescentar uma operação falsa à OpenAPI temporária falha.
- **`--verificar-doc`:** alterar uma célula do inventário em cópia do `06-T4-cli.md` falha; restaurar passa (confere por hash).
- **Mutações provadas (até 4, é ferramenta pequena):** (M1) aceitar operação sem entrada; (M2) aceitar isenção sem decisão; (M3) ignorar entrada obsoleta; (M4) `--estrito` saindo com `0`.

### Dívidas e riscos

- A ferramenta só enxerga o que a **OpenAPI** descreve: capacidades que ainda não têm operação (backend S3, escopo de descoberta, sessão de terminal, backup) ficam em `pending` **com a onda dona**, e o relatório as lista (não as declara cobertas).
- Paridade de **nomes e telas**, não de **comportamento**: a equivalência de comportamento entre CLI, TUI e WEB é do [T8](06-T8-continuidade-sem-web.md) e do [T11](06-T11-aceite.md).
- O `openapi_lint.py` lê um **subconjunto** de YAML; um recurso do YAML fora dele dá código `2` (não é ignorado em silêncio).

## Implementação (06-T7): o que entrou, provado, não provado, dívidas

Entrega de 12/11/2026 (trilha CLI3). Os números abaixo vêm da saída de `python -X utf8 Tarantula-SERVER/tools/check_parity.py --estrito --json` nessa data (não deste texto): **268** operações, **267** com comando da CLI, **262** com tela da TUI, **7** isenções usadas (E-CLI-1, E-TUI-1, E-TUI-2), **0** pendentes, 0 violações.

- `Tarantula-SERVER/tools/check_parity.py` (stdlib; lê o YAML por `openapi_lint.ler_contrato`): regras 1–6 do contrato como categorias (`sem_entrada`, `sem_cli`, `sem_tui`, `isencao`, `isencao_conflito`, `isencao_orfa`, `obsoleta`, `acesso`, `colisao`, `pending`), `--estrito`/`--informativo` (padrão), `--json`, `--tabela`, `--verificar-doc`, `--atualizar-doc` (reescreve só o trecho entre os marcadores) e `--autoteste` (um par bom/ruim por regra, incluindo a operação fantasma). Códigos 0/1/2 como no contrato; a saída não traz corpo da OpenAPI.
- `Tarantula-SERVER/tools/test_check_parity.py` (unittest): prova sobre os arquivos **reais** (manifesto cobre toda a OpenAPI; remover uma entrada falha com exatamente aquela `operationId`; operação nova na OpenAPI falha; apagar um comando sem isenção falha; uma célula do inventário alterada falha e restaurar passa; a ferramenta como processo sai 0).
- `tools/verificar.py`: a verificação `parity` (`--estrito --verificar-doc`) roda em `--completo` e em `--afetados` quando muda `admin.openapi.yaml`, `parity.json`, `06-T4-cli.md` ou a própria ferramenta; o `selftest` roda o `--autoteste`.
- `crates/cli/parity.json`: as duas entradas do `whoami` (`getCurrentIdentity`, `getOwnServiceToken`) ganharam `"shared": true` (a colisão intencional que a regra 5 exige declarar; o Rust ignora a chave).
- `06-T4-cli.md`: o trecho entre `parity:begin`/`parity:end` foi **regenerado** por `--atualizar-doc` (estava com 224 linhas e 30 divergências; agora tem uma linha por operação mais a linha de totais gerada). A prosa fora dos marcadores ("Contagem… 214", "224 depois da T2") continua escrita à mão e velha: é do dono do T4/Gerente, a ferramenta só vigia o trecho.

**Decisões de implementação.** (1) O padrão é `--informativo` (contrato), mas `tools/verificar.py` usa `--estrito`; virar o padrão é uma linha em `principal` no aceite (T11). (2) `exempt` é o objeto `{"cli": código, "tui": código}` do manifesto real (o rascunho dizia o contrário); `shared: true` vale por entrada e as duas pontas precisam declará-lo. (3) `pending` é lista de `{capability, wave, date, operations?}`: a lista `operations` é como a ferramenta sabe que a capacidade passou a existir. (4) O inventário ganhou `--atualizar-doc` (não previsto) porque sem ele a falha de `--verificar-doc` só poderia ser corrigida à mão.

**Provado (executado).** `--autoteste` OK; 8/8 do unittest; `--estrito` e `--estrito --verificar-doc` saem 0 nos arquivos reais; `verificar.py run --afetados` sobre `parity.json` + `06-T4-cli.md` (verde, 142 testes, estágio `parity` 0,2 s); `verificar.py selftest` 31/31. **Mutações (8, todas mortas pelo autoteste e pelo unittest):** aceitar operação sem entrada; isenção sem decisão; ignorar entrada obsoleta; `--estrito` saindo 0; ignorar isenção órfã; aceitar colisão; ignorar `x-service-access`; aceitar `pending` que já existe; arquivo restaurado e conferido por hash.

**Não provado / dívidas.** A ferramenta liga OpenAPI ↔ manifesto; que o comando ou a tela citados **existem** é dos testes Rust (T4/T5). O nome da tela em `tui` não é conferido aqui. Paridade de nomes, não de comportamento (T8/T11). Capacidades sem operação ainda não estão em `pending` (a lista está vazia: quem as cria na OpenAPI entrega a linha do manifesto na mesma mudança).

### Revisão do Sênior (CLI4)

Correções de 12/11/2026 (trilha CLI4). Os achados de T8 estão na seção própria de [06-T8](06-T8-continuidade-sem-web.md); aqui, os de T7.

- **`test_check_parity.py` estava fora do gate** (achado 6): `tools/verificar.py` ganhou o estágio `parity-testes` (`unittest discover`, 11 testes) junto de `parity`, no `--completo` e quando a ferramenta, o manifesto, a OpenAPI ou o inventário mudam. Antes só o `--autoteste` rodava, no `selftest`.
- **`shared: true`** (achado 7) exige `shared_reason` não vazio e só vale para o comando que o contrato nomeia (`COMPARTILHADOS = {"whoami"}`); nova categoria `shared`. As duas entradas do `whoami` em `parity.json` ganharam `shared_reason` (a única edição do manifesto).
- **`pending.operations`** que não é lista é violação `pending`; **`cli`/`tui` vazios** (texto em branco, lista ou objeto vazio) são violação `vazio` (antes, uma lista vazia dava código 2, "fora do formato").
- **`--exigir-decisao`** (achado 4; a decisão do usuário continua pendente): recusa isenção cujo `approved_by` contém "pendente" ou cuja `decision` não cita `DEC-n`/`Pergunta n` (categoria `decisao`). **Desligada** no padrão e no `verificar.py`. Hoje, com a flag, E-TUI-1, E-CLI-1 e E-TUI-2 são acusadas.
- **Provas:** autoteste (pares novos: `shared` com e sem motivo e fora do comando nomeado, `cli` vazio, `tui` lista vazia, `pending.operations` texto, três casos de `--exigir-decisao`) e três testes novos do unittest sobre os arquivos reais. Mutações: `shared` sem motivo aceito, `--exigir-decisao` ignorando aprovador pendente e `pending.operations` não-lista aceita; as três mortas (autoteste e unittest), arquivo restaurado e conferido por hash.
