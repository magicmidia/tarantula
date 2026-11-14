> Parte do CONTRATO-OND-07. Um arquivo por tarefa. **Implementado (trilha WEBM, 14/11/2026). Revisão do Sênior: ainda não feita** (obrigatória: autenticação/TOTP, isolamento, contrato; ver "Para a revisão" ao fim). Continuação da [07-T16](07-T16-manutencao-api.md), que entregou a API; este arquivo é a tela WEB pedida em DEC-138.

## Tela WEB de manutenção, estado "retido" nas versões e rótulos de `storage_full` (07-T17)

Fontes: [07-T16-manutencao-api.md](07-T16-manutencao-api.md), `Tarantula-SERVER/protocol/admin.openapi.yaml` (`getMaintenance`, `getRestoreHold`, `releaseRestoreHold`, `ConfigVersion.protected`), [03-T5c-disco-cheio-demais-jobs.md](../ond03/03-T5c-disco-cheio-demais-jobs.md) (dívida do rótulo), DEC-013, DEC-027, DEC-034, DEC-113, DEC-138. A autoridade é do SERVER: o PHP só adapta chamadas e sessão e traduz o resultado.

### 1. Configurações > Manutenção

Rotas (`routes/web.php`, bloco próprio no fim, atrás de `RequireServerSession` e `EnforcePasswordChange`): `GET /settings/maintenance` (`settings.maintenance`, sem cache do navegador) e `POST /settings/maintenance/restore-hold/release` (`settings.maintenance.release`). Item **Manutenção** no menu de Configurações, **só para o Administrador global** (como "Destinos de webhook": o item some para os demais; a rota digitada continua recusada pelo SERVER e a tela diz "Sem permissão", sem dado).

**Leitura** (`MaintenanceController::show`): `GET /auth/me` primeiro e, depois, `GET /maintenance` e `GET /restore-hold` em paralelo. Cada painel falha sozinho: `ready`, `forbidden` (`403` do SERVER) ou `unavailable` (falha de conexão, 5xx ou corpo fora da forma: nunca "vazio" nem valor inventado). `401` encerra a sessão da WEB. Só os membros do contrato passam à tela (números, booleanos, `backup_id` com 32 hex, mapa de tarefas por estado).

**O que a tela mostra.** (a) Modo manutenção: ligado/desligado (selo com texto, não só cor), nova tentativa, piso do protocolo do AGENT, protocolo máximo deste SERVER, revisão, quem e quando. (b) Cerca de restauração: `held` (pacote, ou "tabela da cerca vazia ou restauração incompleta; pacote desconhecido" quando não há `backup_id`; instante, resumo do que uma liberação encontraria, aviso e bloqueio do botão se `changes_to_cancel > 0`, lista do que a restauração não revoga, aviso de irreversibilidade), `live` com pacote (liberada, quem/quando, o que foi revogado, quando o resumo o traz, e **`restart_required`** como aviso "Reinicie o SERVER"), e `live` sem pacote (nunca restaurado, nada a liberar). (c) Backup e restauração: **orientação**, sem botão: criar, verificar e restaurar pacotes não existem na API (exigem o papel privilegiado do banco, `pg_dump`/`pg_restore` e o diretório de artefatos do host) e ficam em `tarantula-server backup ...` no console do host do SERVER.

**Liberação** (`MaintenanceController::release`, diálogo "Liberar a cerca de restauração"): observação (uma linha, 1 a 500 caracteres, sem controle nem quebra de linha: o botão não habilita e a tela avisa), a palavra `LIBERAR` digitada e um código TOTP novo; o botão só habilita com a forma certa. A WEB valida só a **forma** antes de chamar (nada é enviado se a forma está errada) e envia `POST /api/v1/restore-hold/release` com `Idempotency-Key` e o corpo exato do contrato. A chave do navegador deriva **só da observação** (`idempotencyKey('restore-release', {note})`): repetir depois de um resultado incerto reaproveita a chave e o SERVER devolve a resposta guardada, e o código, que não entra na impressão digital do SERVER, pode ser o próximo; observação nova gera chave nova. **O código TOTP não é guardado**: não vai à sessão, a erro nem a prop de página, e o formulário o apaga ao fim de cada envio (`onFinish`).

**Sessões na liberação (revisão do Sênior).** No caso normal a restauração **já revogou** as sessões e credenciais do backup e a liberação **mantém** a sessão de quem libera (SERVER: migração 0512, `docs/operacao/backup-restauracao.md`). Só quando a tabela da cerca estava vazia a liberação revoga todas as sessões, a de quem liberou inclusive, e o resumo da resposta traz `sessions_revoked`. Nesse caso a WEB encerra a própria sessão (como `expired()`) e vai ao login com a mensagem "liberada; a tabela da cerca estava vazia, o SERVER revogou todas as sessões, inclusive a sua: entre novamente" (mais "Reinicie o SERVER" se `restart_required`); o login já mostra o `status` em flash. Sem isso o GET seguinte daria 401 e o sucesso se perderia. O texto da tela dizia o contrário (revoga a sua sessão sempre): corrigido.

**Tradução dos erros do SERVER** (todos com a frase "nada foi liberado" quando é recusa definitiva):

| Resposta do SERVER | Texto da WEB |
|---|---|
| `400` com `errors` | erro no campo nomeado (`note`, `confirmation`, `totp_code`) |
| `403 reauthentication_failed` | código incorreto ou já usado, a cerca continua retida, esperar o próximo código, erros seguidos bloqueiam o login (no campo do código) |
| `403` (outro código) | só administrador global libera, pela própria sessão |
| `409 restore_not_held` | não está retida (nunca restaurado ou já liberada); estado atualizado |
| `409 restore_changes_pending` | "Ainda há N mudanças..." (contagem do SERVER), cancelar pela API; nenhum código foi gasto |
| `409 idempotency_conflict` | chave usada com outra observação |
| `429` | login bloqueado por um tempo (`Retry-After`, limitado a 86400 s) |
| `503 maintenance` | recusa definitiva (o SERVER não gravou): desligue o modo manutenção (`tarantula maintenance set`) |
| outro `5xx` ou falha de conexão | **incerto**: "o SERVER pode ter liberado a cerca; atualize o estado antes de repetir" (nunca "recusado") |
| `401` | sessão encerrada, volta ao login |

**Lacuna: o modo manutenção só é mostrado, não alterado.** O pedido diz "estado do modo manutenção"; ligar/desligar e mudar o piso do AGENT continuam na CLI (`tarantula maintenance set --if-match N --set enabled=...`) e a tela diz isso, com o comando. Acrescentar a escrita seria uma operação nova (`If-Match`, confirmação, teste de papel); **decisão do Gerente** se for desejada. Consequência prática: com a manutenção ligada a liberação responde `503` e a tela manda desligar pela CLI.

### 2. Estado "retido" nas versões (DEC-027, 07-T16)

`ConfigVersion.protected` chega sem mudança no PHP (a lista e o detalhe passam o JSON do SERVER). O rótulo "Protegida" da aba Histórico passou a **"Retida"**, ligado ao valor do SERVER (que agora vale **antes** da lembrança local da última ação, que só cobre um SERVER sem o campo), com a nota "Retida é a versão que um administrador protegeu: a retenção automática não a remove" visível a qualquer membro; e o mesmo rótulo aparece no **detalhe** (aba Configuração, ao lado de "atual"/"versão anterior"). Os botões Proteger/Desproteger continuam só para o administrador e, como a lista agora diz o estado de cada versão, cada linha oferece só a ação que se aplica. **A retenção não muda.** Uma versão apenas referenciada (diff, restauração, exportação) não é "retida" (decisão da 07-T16).

### 3. Rótulos de falha por disco cheio (03-T5c, 03-T5b)

`storage_full` ganhou texto PT-BR em `lib/tools/runs.ts` (`FAILURE_CODES`, usada pela descoberta/varredura e pela verificação de porta), em `lib/configView.ts` (`COLLECTION_ERRORS`, motivo da coleta que falhou) e `PortCheck.vue` deixou de ter uma tradução própria por `?:` e passou a usar `failureText` (fonte única; o texto antigo do `scope_changed` com "varredura" não servia à verificação de porta e foi generalizado para "refaça a operação"; os dois testes que o fixavam foram atualizados). Procurado e **não achado** em outro lugar: nenhuma tela da WEB mostra `state_code`/`refusal_code` de mudança (`change.apply`), e o alerta `agent_disk_full` já tinha rótulo ("Disco do AGENT cheio").

### Arquivos

Novos: `app/Http/Controllers/MaintenanceController.php`, `resources/js/Pages/Settings/Maintenance.vue`, `resources/js/lib/maintenance.ts`, `tests/Feature/MaintenanceScreenTest.php`, `tests/Feature/RetainedVersionLabelTest.php`, `tests/e2e/a11y-manutencao.spec.ts`. Alterados: `routes/web.php`, `resources/js/Components/SettingsLayout.vue` (item de menu), `resources/js/Components/Assets/AssetHistoryTab.vue` e `AssetConfigTab.vue` (rótulo), `resources/js/lib/configView.ts`, `resources/js/lib/tools/runs.ts`, `resources/js/Pages/Tools/PortCheck.vue`, `tests/e2e/fake-server.mjs` e `menu-papel.spec.ts` (dados e papel de ensaio), `tests/Feature/ToolsScreenTest.php` e `tests/js/tools_runs.test.mjs` (texto generalizado; o segundo também com o teste do `storage_full`), `tests/js/w4.test.mjs`. Sem dependência nova, sem CSS novo (só classes e tokens existentes: `panel`, `notice`, `v4-stats`, `v4-rules`, `ModalDialog`, `StatusPill`), sem regra canônica em PHP.

### Provado

Verificação de 14/11/2026 (`python -X utf8 tools/verificar.py run --afetados`, só WEB, sem Rust a compilar): `web/pint` ok, `web/phpunit` 1333 passaram / 0 falharam / 0 ignorados, `web/test:unit` 323 passaram, `web/typecheck` ok, `web/build` ok; `RESUMO: VERDE | passou 1656, falhou 0, ignorado 0 | puladas 0 | impedidas 0`. E2E (Playwright com Edge, SERVER falso): `a11y-manutencao` e `menu-papel` 6 de 6; varredura geral (`a11y-axe`, `no-placeholders`, `a11y-rotulos`, que percorre a página nova por navegação): 22 de 22 passaram em 7,1 min (administrador global: 31 páginas, 49 telas com abas, moderate=0 minor=0). Não rodados: `a11y-contraste`, `a11y-teclado`, `a11y-zoom`, `a11y-automacao`, `busca-global`, `terminal` (fora do que a tela toca).

Testes PHPUnit (`MaintenanceScreenTest`, 32 casos): leitura por painel (retida, liberada com `restart_required`, nunca restaurada, `403` sem dado, fora da forma, falha de conexão, `401`, sem sessão); contrato da chamada (corpo exato, `Idempotency-Key`, `Authorization`); código nunca na sessão; a mesma chave repassada intacta em duas tentativas; dez formas inválidas que **não chegam ao SERVER**; observação de exatamente 500 caracteres passa; cada recusa do SERVER com o seu texto e sem "incerto"; 5xx e falha de conexão como incerto; `400` por campo; `401` na liberação; item de menu só do administrador global; a orientação de backup sem botão de criar/restaurar. `RetainedVersionLabelTest` (4): `protected` na lista e no detalhe, rótulo ligado ao valor do SERVER. Node: `storage_full` em `failureText` e na coleta; `PortCheck.vue` sem tradução própria. E2E (Edge, SERVER falso): axe WCAG A/AA sem serious/critical e rótulos, na página e com o diálogo aberto, tema claro e escuro; menu e rota digitada por papel.

**Mutações (4, arquivo restaurado e conferido por hash em cada uma): 4 mortas.** M1 item de menu mostrado a todos (1 falha); M2 sem `in:LIBERAR` (2 falhas); M3 `503 maintenance` tratado como incerto (1 falha); M4 sem o `Idempotency-Key` no repasse (2 falhas).

### Fidelidade visual: não comparada com o mockup

O mockup `Tarantula App.dc.html` **não tem tela equivalente** (não há "manutenção", "cerca" nem "restauração" de banco; só "Backup" de dispositivo). Reaproveitei os componentes e tokens existentes de Configurações e não inventei visual: cabeçalho de painel e botões como em Retenção, faixa `notice`, números em `v4-stats`, diálogo como o de Retenção, o botão destrutivo como "Executar retenção agora…". Houve conferência **renderizada** só do que existe (capturas do navegador de teste, desktop 1440, móvel 390 e o diálogo): sem sobreposição nem rolagem horizontal. **Não houve comparação com o mockup** (nada a comparar), nem modo compacto, nem captura com a cerca `live`/erro. A lacuna de fidelidade é do conteúdo da tela, não dos tokens.

### Não provado e dívidas

- **Contra o SERVER real**: tudo é com `Http::fake` e com o SERVER falso do E2E; nenhuma liberação foi feita contra um banco restaurado (isso é da 07-T16 e do console). O `403 reauthentication_failed` e o TOTP são do SERVER.
- **Escrita do modo manutenção** (ligar/desligar) fora da tela: decisão do Gerente (acima).
- **Resultado incerto** da liberação: a tela manda atualizar o estado; não há acompanhamento automático.
- O rótulo "Retida" e a nota do Histórico não foram comparados com o mockup (a aba Histórico do mockup não tem esse estado).
- Cinco códigos errados bloqueiam o login do administrador por 15 minutos (07-T16, dívida de produto já registrada): a mensagem do código errado avisa que erros seguidos bloqueiam o login; o diálogo não avisa antes do primeiro envio.

### Para a revisão do Sênior (obrigatória)

(1) `MaintenanceController::release` e `show`: ordem e mapeamento dos erros, `503 maintenance` como definitivo e os demais `5xx` como incerto, o código TOTP que não pode vazar (sessão, erro, props, log); (2) a chave de idempotência derivada só da observação e o `forgetIdempotencyKey` só no sucesso; (3) o item de menu como conveniência (a autorização é do SERVER) e o painel `forbidden`; (4) o que a tela diz quando a liberação some entre a leitura e o envio (`409 restore_not_held`).
