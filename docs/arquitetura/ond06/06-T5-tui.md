> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (06-T1); nada implementado. Revisão do Sênior recomendada nas telas com segredo (token, TOTP, senha): ainda não feita.**

## TUI (06-T5)

Fontes: DEC-029/033/034, roadmap 3.6 (06-T5: telas espelham o menu da WEB, formulários, tabelas paginadas; funciona em conhost, Windows Terminal e SSH; estado nunca só por cor) e 5.2 (nenhum "Em breve"), [06-T4](06-T4-cli.md) (camada `ops`, manifesto, sanitizador, segredo), [06-T3](06-T3-api-client.md), `Tarantula-WEB/resources/js/Components/AppLayout.vue` (constante `NAV`, lido em 11/11/2026) e `SettingsLayout.vue` (itens). A TUI **não** reproduz o visual da WEB (nenhuma mudança visual é decidida aqui); reproduz a **estrutura do menu**. Código novo: `Tarantula-SERVER/crates/cli/src/tui/**` (dono: T5; o resto de `crates/cli` é da T4). Dependências **novas**: `ratatui` e `crossterm` (Pergunta 3, relatório P-01 entregue pela T5); `unicode-width` entra como transitiva do `ratatui` (conferir no relatório).

### Princípios

- **Mesmos casos de uso que a CLI** (`ops`, T4): a TUI só desenha e coleta entrada; **sem regra própria**, sem cache de autorização, sem fila de mutações. "Concluído" só depois da resposta do SERVER (regras 1 e 2 do índice).
- **Teclado primeiro e só teclado.** Mouse não é requisito nem usado (conhost e SSH variam).
- **O menu é o da WEB**, filtrado pelo que o SERVER permite e pelo que o manifesto cobre: **sem** itens desabilitados nem "Em breve" (roadmap 5.2). Item sem operação na OpenAPI (hoje Topologia e Ferramentas; "Integrações" é `href: null` na WEB) **não aparece**; aparece quando a OND-05 trouxer a operação e o manifesto a mapear.
- **A WEB esconde o que o SERVER negaria; a TUI também, mas nunca decide** (regra 10 do OND-04 vale): o papel vem de `whoami`/`GET /roles`; toda ação é enviada ao SERVER, que responde `403` quando nega e a TUI mostra o `403`.
- **O terminal é hostil** (regra 9): todo texto de servidor/equipamento passa pelo sanitizador da T4 **antes** de virar célula do *buffer*.

### Estrutura de tela

```
┌ Tarantula · <organização ativa ▾> · <login> · sino [N] · <conexão: ok|offline> ┐
│ Menu           │ <título da tela>                          <página 2 · filtro: q> │
│ > Visão geral  │ <tabela / detalhe / formulário>                                  │
│   Dispositivos │                                                                  │
│   …            │                                                                  │
├────────────────┴──────────────────────────────────────────────────────────────────┤
│ <mensagem/Problem>                         Enter abrir · n/p página · ? ajuda · q │
└───────────────────────────────────────────────────────────────────────────────────┘
```

- **Menu principal (da `NAV` da WEB, 10 itens):** Visão geral, Dispositivos, Topologia, Conformidade, Credenciais, Agendamentos, Ferramentas, Alertas, Usuários (só **Administrador global**, como na WEB; o SERVER decide), Configurações. **Configurações** abre as seções de `SettingsLayout`: Geral, Retenção, Exportação Git, Notificações, Destinos de webhook (global), Segurança, Entrega de credenciais, Organizações, Agentes, Sites, Atividade, **Contas de serviço** (nova; lugar por [Pergunta 9](../CONTRATO-CLI.md#perguntas-abertas)). Alertas tem as abas Alertas, Logs do AGENT e Tipos e limiares (como `AlertsLayout`).
- **Seletor de organização** no cabeçalho (`o`): a lista vem de `GET /organizations`; a escolha vira o `--organization` implícito. Administrador global tem "todas" (sem organização) como na WEB.
- **Sino** (`b`): lista de `notifications` com contagem de não lidas no cabeçalho (`getUnreadNotificationCount`); só para quem tem vínculo (a WEB e o SERVER decidem).
- Área da tela: tabela paginada, detalhe, formulário, documento, confirmação, segredo (classes abaixo). Largura mínima **80×24**; abaixo disso a TUI mostra só "terminal pequeno: 80×24 ou mais" e não desenha dados.

### Telas e classes de ação

**46 telas** (contagem do manifesto em 11/11/2026; a lista oficial é `crates/cli/parity.json`), cada uma `tela:ação` no inventário da [T4](06-T4-cli.md). Famílias: `auth.login`; `overview`; `devices.{list,detail,collections,versions,facts,configuration,compliance,credentials,hostkeys,resttrust,transport,import}`; `compliance.{overview,policies,policy,changes,settings}`; `credentials.list`; `schedules.{list,detail,windows,status,runs}`; `alerts.{list,detail,settings,agent-logs}`; `users.{list,detail}`; `settings.{general,retention,git-export,notifications,notification-destinations,security,credential-policy,organizations,agents,sites,activity,service-accounts}`; `bell`; `about.changelog`; `reports.problem`.

| Classe | Comportamento | Quem a usa (exemplos) |
|---|---|---|
| `list` | tabela paginada por **cursor** (`n`/`p`; pilha de cursores no cliente; página padrão 50, máximo 100), filtro `/` enviado ao SERVER (`q`, `state`…), `r` recarrega; mostra "página N" e **o filtro aplicado**; **nunca** filtra no cliente uma página parcial | todas as listas |
| `view` | leitura de um recurso, `ETag` guardado; `r` recarrega | detalhes |
| `form` | campos tipados; `Tab`/`Shift+Tab`; envio com `Ctrl+S`; erros de campo do `errors` do SERVER ao lado do campo; `412` mostra "alterado por outra pessoa" com **recarregar** (`r`) e nunca sobrescreve | criar/editar |
| `doc` | documento grande (política, agenda, canal, CSV): campo de **caminho de arquivo** ou edição no `$EDITOR`/`$VISUAL` (suspende a TUI, restaura depois); o SERVER valida; erro volta com a linha/campo que o SERVER apontou | `policies create`, `schedules replace`, importar |
| `confirm` | resumo do que será feito + `[s/N]` (padrão: não); recusa nada envia | excluir, revogar, cancelar, publicar, executar |
| `secret` | campo **mascarado** (sem eco, sem *scrollback* porque a tela é a alternativa), exibição **uma vez** de segredo devolvido, com aviso; TOTP ao vivo | login, senha, TOTP, token, credencial, confirmar mudança |

`changes confirm` na TUI mostra a prévia (ativo, organização, ação, origem, versão desejada, impacto: DEC-019) e exige digitar `CONFIRMAR` e o TOTP: **igual à CLI**. Operações `202` mostram "aceito" com o recibo e um atalho "acompanhar" (consulta de estado); **nunca** "concluído" antes do estado final do SERVER. Atualização automática opcional (30 s, **PROVISÓRIO**) só para telas de estado (alertas, jobs); nunca infere conclusão.

### Terminais e acessibilidade (provas exigidas)

| Terminal | Requisito | Prova |
|---|---|---|
| **conhost** (console clássico do Windows 11 e do Windows Server 2025 Core/Desktop) | processamento de sequências VT habilitado pelo `crossterm`; 16 cores indexadas; desenho em **ASCII** quando a página de código ou a fonte não suporta caixa Unicode; redimensionamento verificado a cada ciclo (o evento pode não chegar) | **manual, com evidência** (captura de tela + roteiro) em Windows 11 Pro e Windows Server 2025 Core: E2 |
| **Windows Terminal** | Unicode, 16 cores; `Ctrl+C` restaura o terminal | manual, com evidência: E2 |
| **SSH** (Linux, `TERM=xterm-256color`/`linux`/`screen`, dentro de `tmux`) | sem *truecolor*; sem mouse; teclas de função não essenciais; `TERM` desconhecido ⇒ modo ASCII monocromático | automática em Linux (pty do Python, abaixo) + manual com evidência |

- **Estado nunca só por cor:** todo estado tem **rótulo textual** (`[OK]`, `[ALERTA]`, `[CRIT]`, `[FALHA]`, `[INCERTO]`, `[PAUSADO]`, `[REVOGADO]`) e glifo ASCII; a cor é reforço. `NO_COLOR` e `--no-color` desligam toda cor; o teste remove os estilos do *buffer* e confere que o estado continua legível.
- **Contraste:** só cores indexadas ANSI com par *fundo/frente* fixo e documentado; nada que dependa de um tema específico do terminal (a verificação é por tabela de pares, não por captura).
- **Leitor de tela:** a TUI de tela cheia é um mau meio para leitor de tela; a **CLI** é o caminho acessível (paridade garante). Declarado.
- **Restauração do terminal:** *panic hook* e `Drop` restauram o modo normal (saem da tela alternativa, reativam eco) mesmo em falha; `SIGINT`/`Ctrl+C` encerra de forma limpa com código 0 (na TUI sair não é erro) ou 11 se havia ação em curso recusada.

### Segredo e dados do equipamento

Token, senha e TOTP **nunca** são escritos em arquivo, no log nem no histórico de entrada; o `rpassword` não é usado (a TUI controla o modo cru): o campo mascarado grava em `Zeroizing`. Telas `secret` apagam o *buffer* ao sair. Não há cópia para a área de transferência (sequência OSC 52 **proibida**). O conteúdo de equipamento (hostname, log, configuração, saída de modelo) é **dado**, sanitizado (regra 9): uma configuração com `\x1b[2J` ou `\x1b]52;…` não limpa a tela nem escreve na área de transferência. Visualizador de configuração mostra a representação **sanitizada** (`artifact.read`); a bruta só aparece a Administrador, em tela com aviso (como a WEB), nunca como padrão.

### Provas exigidas

- **Snapshots de texto** de cada tela com `ratatui::backend::TestBackend` (sem cor): lista com 0, 1 e >1 página; erro de `Problem` com `errors` por campo; `412`; `403`; `[ALERTA]`/`[CRIT]` presentes **sem** cor; terminal 80×24 e 120×40; ASCII e Unicode. Um teste por **família** de tela, mais um que percorre o **manifesto**: toda tela citada nele existe no registro da TUI e vice-versa.
- **Teclas simuladas:** roteiros de `n`/`p` (pilha de cursores), `Enter`/`Esc`, `Ctrl+S`, `r` após `412`, atalho de confirmação recusado, `Ctrl+C` no meio de um formulário (nada enviado, terminal restaurado).
- **Contra o SERVER real** (banco descartável, `tarantula_tui_*`): criar e editar um ativo com conflito de revisão provocado por outra sessão; revogar uma sessão; emitir um token (segredo exibido uma vez; a 2.ª leitura da tela não o mostra); o SERVER nega por `403` e a TUI mostra o `403` sem esconder a ação como se tivesse falhado de outra forma.
- **Escape hostil:** ativo com nome contendo `\x1b[2J`, `\x1b]52;c;ZXZpbA==\x07` e retorno de carro; o *buffer* não contém ESC e a saída bruta capturada do teste não tem sequências de controle fora das que o `ratatui` emite (**controle positivo**: o mesmo texto sem o sanitizador as conteria).
- **pty em Linux** (Python `pty`, sem dependência nova): sobe, mostra o menu, navega, sai com código 0 e o `termios` volta ao estado inicial; `TERM=dumb` ⇒ recusa com código 11 e mensagem. Windows: manual (acima).
- **Mutações provadas (até 8):** (M1) remover o sanitizador; (M2) desenhar estado só com cor; (M3) filtrar no cliente uma página parcial; (M4) reutilizar a `ETag` antiga depois de `412`; (M5) `Ctrl+C` não restaura o terminal; (M6) mostrar o segredo de novo ao reabrir a tela; (M7) enviar a ação antes da confirmação; (M8) mostrar item de menu do global ao Operador **sem** o `403` na ação. Sobrevivente vira teste ou redundância justificada.

### Dívidas e riscos

- **Maior tarefa da onda (XL):** reestimar ao início; a paridade contínua (T7) evita dívida nova. Ordem sugerida: `auth`/`overview`/`devices` (valor imediato) → `settings.security`/`users` → `compliance`/`schedules` → `alerts` → resto; cada família entra com o manifesto atualizado.
- Sem leitor de tela, sem mouse e sem QR de TOTP (mostra o segredo em base32); `ratatui` com `TestBackend` prova texto, **não** a aparência real no conhost: por isso a evidência manual em E2.
- Redimensionamento no conhost pode não gerar evento: o *poll* a cada ciclo tem custo mínimo; medir antes de afirmar.
- Edição no `$EDITOR` suspende a TUI; em servidor sem editor a classe `doc` usa só o caminho de arquivo (a TUI avisa).
