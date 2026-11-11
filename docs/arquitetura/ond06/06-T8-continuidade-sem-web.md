> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (06-T1); nada implementado. Revisão do Sênior obrigatória (DEC-033: revogação, isolamento, persistência confirmada): ainda não feita.**

## Continuidade sem WEB (06-T8)

Fontes: DEC-033 ("a CLI/TUI mantém administração completa mesmo quando o backend de gestão da WEB estiver indisponível… preservando os mesmos registros e regras de autorização"), DEC-034, DEC-071, ARQUITETURA ("Aceite: WEB parada com CLI/TUI autenticando/administrando; revogação, troca de organização em conexão reutilizada, tentativa cruzada por ID/objeto/fila, conflito de revisão, replay idempotente e interrupção em cada etapa outbox/inbox/objeto. Permissões e persistência devem ser reais, sem cache irrestrito ou mutação apenas enfileirada reportada como concluída"; "formulários antigos precisam detectar conflito antes de sobrescrever alterações realizadas por CLI/TUI"), roadmap 3.6 (06-T8) e 5.4, `Tarantula-SERVER/tests/administration_without_web.rs` (594 linhas, 11/11/2026: **um** teste, `an_installation_is_administered_end_to_end_over_http_alone`, que administra a instalação **só por HTTP**; o ponto de partida), [06-T2](06-T2-contas-de-servico.md), [06-T4](06-T4-cli.md). Código: **ampliar** `Tarantula-SERVER/tests/administration_without_web.rs` (dono: T8; o teste existente não muda) e **acrescentar** `Tarantula-SERVER/crates/cli/tests/administration_without_web.rs` — o trecho que roda o **binário `tarantula`** precisa estar no pacote do binário (`env!("CARGO_BIN_EXE_tarantula")` só existe lá; a CLI não pode ser dependência do SERVER). Discrepância declarada com a linha do roadmap, que cita só o primeiro arquivo. Dono: Júnior escreve; o Pleno revisa os testes (que falhem quando a lógica quebra, que não espelhem a implementação); Sênior revisa.

### O que "WEB parada" significa na prova

- O ambiente de teste sobe **só** o SERVER e o banco descartável (`TARANTULA_TEST_REQUIRE_DB=1`, `tarantula_nowebcli_*`); **não existe processo PHP nem porta da WEB**. No E2E do [T11](06-T11-aceite.md) o roteiro confere por listagem de processos e de portas que a WEB não está rodando durante a administração.
- A autenticação é a da CLI: sessão humana obtida por `login` num **pseudo-terminal** (Linux) ou, onde não há TTY, **o mesmo `Bearer` de sessão** entregue por `--token-file` (o teste obtém a sessão por `POST /auth/login` e a escreve em arquivo `0600`: a API não distingue a origem). Comandos que **exigem TTY** (`users create`, `account totp rotate`, `changes confirm`, `service-accounts tokens issue`) rodam pelo `ops` em processo **e** pelo pty do Linux; nunca por TOTP em `argv`.
- Toda alteração é **efetiva e confirmada**: a CLI só sai com `0` depois da resposta do SERVER; a prova de persistência lê o registro **por outra sessão** (a que a WEB usaria) imediatamente depois.

### Cenário e cobertura de domínios

Para cada **domínio** da tabela (a lista segue `5.3` do roadmap restrita ao que a OpenAPI atual descreve; domínios das ondas 05 e posteriores entram com suas operações pela [paridade](06-T7-paridade.md)), o teste executa pelo **binário** a mutação, lê de volta **por uma segunda sessão (a "WEB")** e compara `data` e `ETag` com o que a CLI viu.

| Domínio | Comandos exercitados (mutação) | Leitura de volta | Prova específica |
|---|---|---|---|
| Instância | `instance set` | `GET /instance` | revisão sobe 1; `If-Match` antigo ⇒ código 7 |
| Organização e vínculo | `organizations create/update`, `members add/update` | `GET` da organização e dos vínculos | organização B invisível ao Administrador da A |
| Usuário e sessão | `users create` (pty/`ops`), `users update`, `account sessions revoke`, `users sessions revoke` | conta e sessões | sessão revogada ⇒ próximo comando código 4 |
| Grants de operador | `operator-grants create/update/revoke`, `limits set` | grants | grant **não** vale depois do vínculo revogado |
| Site e ativo | `sites create/update/delete`, `assets create/update/delete/restore/import`, `assets export` | inventário e resumo | importação tudo-ou-nada; revisão por ativo |
| Credencial | `credentials create`, `set-secret`, `delete`, `assets credentials link` | metadados (nunca o segredo) | **segredo plantado** não aparece em nenhuma tabela, resposta, auditoria, artefato **nem no `ps`** |
| AGENT | `agents update` (rótulo), `agents enrollment-grants issue/revoke` | AGENT e grants | segredo do grant exibido **uma vez** |
| Agendas e janelas | `status-schedules create/update/revoke`, `schedules create/replace/pause/resume/remove`, `change-windows create/replace/remove`, `schedule-policy set` | agendas e execuções | agenda sem grant de coleta do administrador ⇒ `403` (DEC-126 #4) |
| Retenção, Git, transporte, entrega | `retention policy set`, `git-destinations create/update/delete`, `transport-policy set`, `credential-policy set` | respectivas leituras | o que `retention what-if` mostra é o que `run` faria |
| Coleta | `collections create` (lote por filtro), `cancel` | coleta e jobs | **`202` com recibo**: o job existe, `Idempotency-Key` repetida ⇒ mesmo recibo; **não** é "concluído" (sem AGENT) |
| Políticas e conformidade | `policies create`, `draft put`, `publish`, `retire`, `exceptions create/revoke`, `simulate` | políticas, revisões, simulação | `publish` com `If-Match` antigo ⇒ 7 |
| Mudanças | `changes preview/create`, `changes confirm` (TOTP, pty/`ops`), `cancel` | mudança e passos | `confirm` sem grant ⇒ 5; com grant e TOTP certo ⇒ aceito (ainda sem AGENT: estado ≠ concluída) |
| Alertas e notificações | `alerts acknowledge/silence/resolve`, `alert-settings set`, `notification-channels/rules create/replace/delete/test`, `notification-destinations …` (global) | alertas, canais, regras | webhook de teste só para destino permitido (P-43) |
| Contas de serviço | `service-accounts create/update/adopt/revoke`, `tokens issue/revoke` | contas e tokens | token só uma vez; o token **opera** com o escopo certo e para no limite |
| Auditoria | `audit list` | trilha | cada ação acima aparece com o ator certo e **sem segredo** |

### Propriedades provadas (cada uma com controle positivo)

1. **Revogação sem cache:** depois de `users sessions revoke` (por outro administrador), de `users update` para suspender, ou de `members update` que revoga o vínculo, **o próximo comando** da CLI sai com código 4 (ou 6/5 conforme a regra), **sem** reusar autorização anterior; o controle é o mesmo comando **antes** da revogação (sai `0`). Token revogado ⇒ código 4 no pedido seguinte; token vencido (instante central) ⇒ 4 no limite.
2. **Isolamento:** credencial da organização A tentando IDs/objetos/filas de B ⇒ código 6 (`404`), nunca 5 (sem oráculo); **troca de organização em conexão reutilizada** (mesma sessão, `--organization` diferente em duas invocações em sequência) não herda o contexto da anterior; token de A em B ⇒ código 6.
3. **Concorrência e formulário antigo:** a "WEB" captura a `ETag` de um recurso; a CLI o altera; a "WEB" envia `PATCH` com a `ETag` antiga ⇒ `412` e **nada sobrescrito** (e o inverso).
4. **Replay idempotente:** mesma `Idempotency-Key` **e** corpo pela CLI e, depois, pela "WEB": um efeito; mesma chave com corpo diferente ⇒ código 7.
5. **Persistência real, não fila:** com o **banco parado** durante a mutação a CLI sai com 9, **nada** foi criado e ela **não** guardou a mutação para depois (inspeção do diretório de perfil: nenhum arquivo novo além da credencial); religado o banco, repetir com a mesma chave produz **um** efeito. Falha entre a requisição e a resposta (o SERVER persiste, a conexão cai): a CLI diz `outcome_unknown` com a chave, e a repetição devolve o mesmo resultado sem duplicar.
6. **Aceito ≠ concluído (DEC-071):** coleta/mudança/simulação `202` saem com 0 e dizem "aceito"; com `--wait` sem AGENT o tempo acaba e o código é **12**; **nunca** "concluído".
7. **Operação em equipamento exige grant** (DEC-126 #4): `collections create` e `changes create` pela CLI, por sessão humana **e** por token, sem o grant ⇒ 5; com grant vigente ⇒ aceito; grant vencido ⇒ 5.
8. **Nenhum segredo em `ps`:** durante **todas** as invocações do cenário um observador faz *poll* da linha de comando dos processos (10 ms; `/proc/<pid>/cmdline` ou `Win32_Process`) e **não** acha senha, segredo de TOTP, token, segredo de credencial nem o TOTP; **controle positivo**: um processo auxiliar com o segredo em `argv` **é** achado; o mesmo cenário confere **stdout, stderr e arquivos** criados pela CLI.
9. **Histórico:** `audit list` (pela CLI) mostra cada ação do cenário com ator, ação, resultado e, quando por token, `service_account_id` e `token_id`; nenhuma linha traz segredo (varredura com segredo plantado, que **acha** o segredo em um controle positivo).
10. **JSON estável:** toda saída (sucesso e erro) valida contra `crates/cli/schema/*.json`; em erro, stdout fica vazio e o JSON de erro vai a stderr; `ndjson` e `--all` conferem contagem e ausência de repetição.
11. **WEB retomada lê os mesmos registros:** a "segunda sessão" lê cada recurso alterado pela CLI e obtém `data` e `ETag` **iguais** aos que a CLI mostrou; no E2E do [T11](06-T11-aceite.md) isso é repetido com a **WEB real** iniciada depois.

### Provas exigidas e mutações

`TARANTULA_TEST_REQUIRE_DB=1` em banco descartável de loopback, executados × ignorados informados (LICOES 15). **Mutações provadas (até 8):** (M1) a CLI **cacheia** a autorização e reusa depois da revogação; (M2) `202` apresentado como concluído; (M3) a CLI ignora o `412` e reenvia sem `If-Match`; (M4) a CLI enfileira a mutação local quando o SERVER cai; (M5) um segredo vai a `argv`; (M6) a CLI imprime texto em stdout em caso de erro no modo JSON; (M7) a credencial de A é enviada a B; (M8) token revogado aceito por cache do cliente. Cada uma: quebrar, rodar `administration_without_web` (os dois arquivos), restaurar, conferir por hash; sobrevivente vira teste ou redundância justificada.

### Dívidas e riscos

- `users create`, `changes confirm` e `tokens issue` exigem TTY/TOTP: a prova de binário real só roda onde há **pty** (Linux/WSL); no Windows o equivalente é o `ops` em processo e a verificação manual do [T11](06-T11-aceite.md) (**impedido**, não "ok", se não rodar).
- Sem AGENT no ambiente: a prova para em "aceito"; execução e fechamento são da OND-03/04 (E3 com laboratório).
- O cenário cresce a cada onda (novos domínios): a **paridade** ([T7](06-T7-paridade.md)) obriga o domínio novo a ter comando; a linha da tabela acima é dívida do autor da onda.
