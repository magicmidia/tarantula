> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Contrato (06-T1) e implementação de `tarantula tui` (06-T5, ver "Implementação" no fim). Revisão do Sênior recomendada nas telas com segredo (token, TOTP, senha): ainda não feita.**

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
- **Restauração do terminal:** *panic hook* e `Drop` restauram o modo normal (saem da tela alternativa, reativam eco) mesmo em falha; `Ctrl+C` encerra de forma limpa com código **0** (na TUI sair não é erro; uma ação em andamento nunca é enviada ao sair). O código **11** é só da porta de entrada: sem TTY ou com `TERM=dumb` a TUI nem abre e recusa (a CLI é o caminho). `SIGTERM`/`SIGHUP` não restauram o terminal (dívida registrada, abaixo).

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


## Implementação (06-T5): o que entrou, provado, não provado, dívidas

Estado: **`tarantula tui` implementado e testado em Windows (E1: teclas simuladas, SERVER falso, `TestBackend` e SERVER real em loopback com banco descartável); revisão do Sênior (telas com segredo) feita e as correções estão na subseção "Revisão do Sênior (TUI2)", no fim; conhost, Windows Terminal e SSH reais ainda sem evidência (E2 pendente).** Sem migração e sem alteração do SERVER. Mudanças fora de `src/tui/**` (todas pequenas, aditivas e cobertas pelos testes da T4): `Cargo.toml` e `Cargo.lock` (dependências abaixo), `src/lib.rs` (`pub mod tui`), `src/tree.rs` (`tui` entre os comandos locais), `src/local.rs` (despacho de `tui` e a extração de `session_target`/`save_session` de `login`, para a TUI reautenticar pelo **mesmo** caminho: perfil e origem definidos antes da senha, só o token da sessão é guardado), `src/render.rs` (`table_parts` extraída de `table`, para a TUI usar as mesmas colunas da CLI) e `src/args.rs` (`Clone` em `Args`/`Query`). `parity.json`: a coluna `tui` das **33** operações que a T4 deixou sem nome foi completada. Fontes dos números: os comandos citados, 12/11/2026.

### O que entrou (`Tarantula-SERVER/crates/cli/`)

| Arquivo | Conteúdo |
|---|---|
| `src/tui/registry.rs` | as 58 telas (`SCREENS`) e os 10 itens de menu da `NAV` da WEB (`GROUPS`); para cada tela, a operação principal e como abrir uma linha. O que cada tela **faz** vem do manifesto `parity.json` (`tui` = `tela:classe`), lido com `include_str!`: um teste liga os dois lados (toda tela do manifesto existe aqui e vice-versa; toda operação tem tela ou isenção `E-TUI-1`) |
| `src/tui/app.rs` | estado e teclado, **sem rede nem terminal**: `handle(evento) -> Option<Task>` e `finish(resultado) -> Option<Task>`. Pilha de vistas (lista paginada por cursor, documento, falha), sobreposições (formulário, confirmação, aviso, escolha, ajuda), reautenticação em `401`, `412`, `OutcomeUnknown`/`AppliedUnreadable`, segredo emitido exibido uma vez |
| `src/tui/forms.rs`, `forms_data.rs`, `input.rs` | formulários tipados (inteiro, bool, enum, lista, JSON) a partir de `forms_data.rs`, **gerado** da OpenAPI por `tools/gen_tui_forms.py` (87 operações; `--check` falha se divergir); campos mascarados em `Zeroizing` com capacidade reservada (sem realocar enquanto se digita) e `Debug` sem o valor |
| `src/tui/view.rs`, `text.rs` | desenho com `ratatui` (mínimo 80x24), tema (`NO_COLOR`, `--no-color`, `TARANTULA_ASCII`, `TARANTULA_HIGH_CONTRAST`), rótulo textual de estado, `scrub` (última barreira contra controle no *buffer*) e `ascii_fold` |
| `src/tui/source.rs` | trait `Source` e as duas implementações: `CtxSource` (cliente do perfil, reautenticação e logout reais) e `ClientSource` (testes). Chama o `dispatch::call` da CLI: **nenhum outro caminho de rede** |
| `src/tui/term.rs`, `mod.rs` | modo cru e tela alternativa atrás de um `Guard` (restaura no `Drop`, inclusive ao desenrolar um pânico) e *panic hook* que restaura **antes** da mensagem; laço (`event_loop`, desenha, espera 200 ms por uma tecla, trata) e `run` (recusa sem TTY e com `TERM=dumb`: código 11) |
| `src/tui/tests.rs`, `golden/` | 39 testes de fluxo (teclas, SERVER falso, `TestBackend`) e 5 *goldens* de texto; os de `forms`, `input`, `registry`, `term` e `text` ficam nos próprios módulos (60 testes da TUI no total) |
| `tests/tui_live.rs`, `tui_entry.rs`, `tui_pty.rs` + `.py` | contra o SERVER real; porta de entrada sem TTY; pty em Unix |
| `tools/gen_tui_forms.py` | gerador (e `--check`) da tabela de formulários |

**Como cobre as 58 telas sem 58 implementações:** a tela é dado (registro + manifesto), o motor é um só. Cada tela mostra a operação principal (lista paginada ou documento); `Enter` abre o item (tela de detalhe, ou a operação de detalhe da mesma tela); `a` lista as demais operações da tela com a classe (`[lista]`, `[ver]`, `[form]`, `[doc]`, `[confirma]`, `[segredo]`); `s` abre as seções contextuais (do dispositivo: versões, fatos, configuração, conformidade, credenciais, chaves de host, confiança REST, transporte, vizinhos); `[` e `]` trocam de seção; `/` filtra **no SERVER**. Os identificadores de caminho vêm do contexto da navegação, da linha escolhida (pelo nome do parâmetro e, numa lista, o `id` do último que falta) ou de um campo do formulário. O texto da tela e o `summary` das ações são os da OpenAPI (inglês); mensagens e rótulos da TUI em português.

### Relatório P-01 das dependências (DEC-131; pendente de revisão do Sênior antes do merge)

**Desvio declarado e ACEITO pelo Gerente (12/11/2026): `ratatui` entra pelos três *crates* que o compõem, não pelo *facade*** (mesmo release e mesmo mantenedor do `ratatui` que o responsável aprovou na DEC-131; menos transitivas; sem rede). `ratatui =0.30.2` não resolve offline: o `cargo metadata --offline` falha com `no matching package named 'ratatui-termina' found` (o índice local tem `ratatui`, `ratatui-core`, `ratatui-crossterm` e `ratatui-widgets`, mas não `ratatui-macros`, `-termina`, `-termion` nem `-termwiz`, dependências **opcionais** que o `Cargo.toml` do facade cita nas suas *features*, e o Cargo as consulta mesmo desligadas). O *facade* só reexporta esses três *crates* (mesmo repositório e mesma versão); a TUI usa direto o que ele reexportaria (`Terminal`, `Frame`, `TestBackend`, `Buffer`, os *widgets* e o `CrosstermBackend`). **Se o responsável preferir o facade**, basta acrescentar ao índice local as quatro entradas que faltam (precisa de rede) e trocar as três linhas por uma; o código muda só nos caminhos dos `use`.

| Item | `ratatui-core` | `ratatui-widgets` | `ratatui-crossterm` | `crossterm` |
|---|---|---|---|---|
| Versão fixada | `=0.1.2` | `=0.3.2` | `=0.1.2` | `=0.29.0` |
| Licença (`Cargo.toml` no registro local) | MIT | MIT | MIT | MIT |
| Mantenedor | organização `ratatui` (github.com/ratatui/ratatui); autores "Florian Dehau" e "The Ratatui Developers" | idem | idem | organização `crossterm-rs` (github.com/crossterm-rs/crossterm); autor "T. Post" |
| Código-fonte (`du -sk` do registro, 12/11/2026) | 1 148 KiB | 1 383 KiB | 94 KiB | 708 KiB |
| *Features* ligadas | `std` (`default-features = false`) | `std` (`default-features = false`): **sem** `calendar` (e sem a crate `time`) | `crossterm_0_29`, `underline-color` (`default-features = false`) | `events`, `windows`, `bracketed-paste` (`default-features = false`; `bracketed-paste` entrou na TUI2/A1d, sem crate nova, `= []` no `Cargo.toml` do `crossterm`): **sem** `serde`, `osc52`, `event-stream` |

- **Por que estas crates (e não outras):** conhost, Windows Terminal e SSH com um só código e `TestBackend` para provar o texto; o `ratatui` é a biblioteca decidida em DEC-131. Alternativa não escolhida: `crossterm` puro com desenho próprio (sem teste de renderização pronto e com toda a quebra de linha e largura de caractere por nossa conta).
- **Árvore transitiva NOVA** (`cargo tree --offline -p tarantula-cli -e normal --target all`, comparada com o `Cargo.lock` de antes: 165 pacotes na árvore, **33** novos, contando os de outro alvo): `castaway 0.2.4`, `compact_str 0.9.1`, `convert_case 0.10.0`, `crossterm 0.29.0`, `crossterm_winapi 0.9.1`, `darling 0.24.1`, `darling_core 0.24.1`, `darling_macro 0.24.1`, `derive_more 2.1.1`, `derive_more-impl 2.1.1`, `document-features 0.2.12`, `ident_case 1.0.1`, `indoc 2.0.7`, `instability 0.3.14`, `kasuari 0.4.12`, `line-clipping 0.3.8`, `litrs 1.0.1`, `lru 0.18.5`, os 3 `ratatui-*`, `signal-hook 0.3.18`, `signal-hook-mio 0.2.5`, `static_assertions 1.1.0`, `strsim 0.11.1`, `strum 0.28.0`, `strum_macros 0.28.0`, `unicode-segmentation 1.13.3`, `unicode-truncate 2.0.1`, `unicode-width 0.2.3`, `winapi 0.3.9`, `winapi-i686-pc-windows-gnu 0.4.0` e `winapi-x86_64-pc-windows-gnu 0.4.0` (estes dois e o `winapi` são do `crossterm` e só entram em Windows; as bibliotecas de importação `-gnu` não são compiladas no alvo MSVC e pesam 50 MiB cada no registro: só para o alvo GNU). Todas MIT ou MIT/Apache-2.0 (verificado em cada `Cargo.toml` do registro). **Nenhuma é dependência direta da TUI além das quatro acima**; `unicode-width` entra como transitiva (a TUI mede por contagem de caracteres e usa a largura do `ratatui`). Os pacotes que o `Cargo.lock` ganhou além destes (`palette`, `num_threads`, `libm`, `approx`, `by_address`...) vêm de *features* que o Cargo registra no arquivo mas **não compila** (`palette` não aparece em `cargo tree`).
- **`cargo deny` (0.20.2, `--offline`, `check advisories`, 12/11/2026):** `advisories FAILED` por **um** aviso, `RUSTSEC-2023-0071` (`rsa`, o já aceito); **nenhum aviso cita as crates novas** (`grep` por `ratatui`, `crossterm`, `strsim`, `derive_more`, `unicode`, `signal-hook`, `darling`, `lru`, `compact_str`, `instability`, `kasuari`, `castaway`, `winapi` = 0). `cargo audit` não está instalado. `check licenses` não é conclusivo (não há `deny.toml`).
- **Risco declarado:** o `crossterm` 0.29 usa o `winapi` 0.3 (sem manutenção ativa há anos) no Windows, além do `crossterm_winapi`; não há aviso hoje. A alternativa seria o `crossterm` 0.30+ (não existe no registro local).

### Decisões de implementação (o Gerente confirma ou corrige)

1. **Um motor, 58 telas.** A TUI tem **58** telas (as 46 do manifesto de 11/11/2026, 9 que a T4 deixou sem nome: `topology.{graph,links,nodes,settings}`, `devices.neighbors`, `tools.{scopes,runs,candidates,port-checks}`, e 3 do terminal: `tools.terminal-sessions`, `settings.terminal`, `devices.terminal`). A lista oficial continua sendo `parity.json`. O menu **Ferramentas** mostra descoberta e verificador de portas; **Topologia**, o grafo, os enlaces, os nós e os ajustes (as telas da OND-05 que a WEB já tem: DEC-103).
2. **Classe `doc` só por caminho de arquivo.** O contrato previa também edição no `$EDITOR`; **não** foi feita (a TUI mostra o campo de caminho e o SERVER valida). `doc` com poucos campos simples (`rest-trust set`, `policies import-reference`, `from-diff`) usa os campos em vez do arquivo.
3. **A chamada ao SERVER é síncrona no laço:** durante o pedido a tela mostra "carregando…" e **não lê teclas** (o `Ctrl+C` digitado vira evento e é tratado depois). Os limites de tempo do `api-client` limitam a espera; cancelar uma chamada em andamento exigiria `tokio::select!` (feature `macros` do `tokio`, que a crate não liga). Declarado como dívida.
4. **Reautenticação:** `401` (sessão vencida pela política de 15 min de inatividade ou 8 h, DEC-061, ou sem credencial) abre o formulário de login **com a origem à vista** e o usuário da sessão anterior; **nada é reenviado sozinho** (nem leitura) e, depois de entrar, a TUI recomeça (identidade, organizações, tela). O login guarda **só o token** (`save_session`, o mesmo código de `tarantula login`).
5. **`OutcomeUnknown`:** o aviso diz "[INCERTO]", mostra a chave e oferece `t` (**repetir com a mesma chave**: um só efeito); a TUI nunca gera chave nova para repetir. `AppliedUnreadable` diz que foi **aplicada** e não oferece repetição. `412` mostra "alterado por outra pessoa", recarrega ao fechar e a edição seguinte parte da **revisão lida agora**.
6. **`changes confirm`:** o formulário traz o resumo (a correção aberta), exige `CONFIRMAR` digitado e o TOTP (mascarado); ao enviar, a TUI **relê** a correção e só faz o `POST` se a revisão ainda é a que a pessoa viu (igual ao A8 da CLI). `--yes` não existe na TUI.
7. **Confirmação `[s/N]`:** só `s` confirma; Enter, `n`, Esc e qualquer outra tecla recusam e nada é enviado. Operações `confirm` com campos (por exemplo `collections resolve`) pedem o formulário e **depois** a confirmação.
8. **Atualização automática (30 s, opcional no contrato): não implementada.** `r` recarrega.
9. **Sino:** o contador (`getUnreadNotificationCount`) é lido uma vez por organização; falha (token não tem sino) é silenciosa. A lista é a tela `bell` (`b`).
10. **Seletor de organização:** as 100 primeiras (`limit=100`); a mensagem do seletor diz quando há mais. Administrador global tem "(todas as organizações)".
11. **Sanitização em três camadas, de propósito:** (a) a origem do texto (`render::clean`/`human`/`table_parts` e `text::safe`) remove ESC, C0/C1, CSI/OSC/DCS e bidi **com o *payload*** (`ESC ] 52 ; c ; ZXZpbA== BEL` some inteiro); (b) o próprio `ratatui` descarta C0/C1 ao escrever uma célula (mas deixaria o *payload* visível: por isso a camada (a)); (c) `scrub` reescreve qualquer célula que mude ao ser sanitizada (bidi e zero-largura que o `ratatui` não descarta, ou um *widget* que escreva o símbolo direto). O texto que a pessoa **edita** (valor lido do recurso para um formulário de edição) também é sanitizado: **um PUT/PATCH de campo com controle envia o texto já limpo** (a TUI nunca devolve o byte hostil ao SERVER e nunca o escreve no terminal).
12. **Tema e terminal:** ASCII (`+ - |`, `~`, `^`, `v`) quando `TARANTULA_ASCII` está definido, `TERM` é `linux`/`dumb`/`vt100`/`vt220`/`unknown`, ou é Windows sem `WT_SESSION` e sem `TERM` (conhost). Só as letras acentuadas do português saem fora do ASCII. `TERM=dumb` e a falta de TTY recusam com o código 11 e apontam a CLI.

**Pares de cor (índices ANSI; só 16 cores; a cor reforça o rótulo, nunca o substitui):**

| Uso | Frente / fundo |
|---|---|
| texto normal | padrão do terminal / padrão |
| linha selecionada (marcador `>` sempre) | preto (0) / branco comum (7, `Color::Gray` no `ratatui`; **não** `Color::White`, que é o branco brilhante, 15); sem cor: vídeo inverso |
| barra de cima | branco comum (7, `Color::Gray`) / azul (4); sem cor: vídeo inverso |
| texto secundário | cinza-escuro (8) / padrão; **omitido** em alto contraste |
| `[OK]` | verde (2) / padrão |
| `[ALERTA]`, `[INCERTO]` | amarelo (3) / padrão |
| `[FALHA]`, `[CRIT]`, `[REVOGADO]`, erro | vermelho (1) e negrito / padrão |

### Provado (executado)

12/11/2026, Windows 11, `CARGO_TARGET_DIR=C:/tarantula-target-e3b`, banco descartável em loopback pelo `tools/verificar.py`:

- `python -X utf8 tools/verificar.py run --suites cli/lib,cli/offline,cli/coverage,cli/binary,cli/schemas,cli/download,cli/live,cli/tui_live,cli/tui_entry`: `fmt ok`, `clippy(cli) ok`, `cli/lib passou 76 falhou 0 ignorado 0` (62 da TUI mais 14 da T4), `cli/compartilhado(8)` passou 46 falhou 0 ignorado 0 (a CLI ganhou as operações de terminal, ver abaixo; RESUMO: VERDE, passou 122, falhou 0, ignorado 0). O resultado dos testes ao vivo (banco descartável do script): `tui_live` **4 passaram, 0 ignorados**.
- **Contra o SERVER real** (`tests/tui_live.rs`): (1) criar um ativo pela TUI e editá-lo enquanto **outra sessão** o altera ⇒ `412`, a TUI mostra "alterado por outra pessoa", **o SERVER guarda o valor da outra sessão** (nada sobrescrito), a edição seguinte parte da revisão nova e passa; (2) revogar a **outra** sessão pela tela Segurança ⇒ o SERVER passa a responder `401` a essa sessão (controle positivo: antes valia) e a sessão da TUI segue válida; (3) emitir um token de serviço (TOTP mascarado) ⇒ o valor aparece **uma vez** (e uma só vez na tela), **é um token de verdade** (o `api-client` o usa), e depois de fechar nenhuma tela, nem a listagem de tokens, o traz; (4) um **leitor** cria um site ⇒ o SERVER nega com `403` e a TUI mostra `[FALHA] 403 ... negou` (controle positivo: o administrador cria o mesmo site).
- **Teclas simuladas e `TestBackend`** (`src/tui/tests.rs`): menu da WEB e "Usuários" só para o global (o SERVER ainda responde `403` à tela que a TUI mostrou); cabeçalho; lista com 0, 1 e >1 página e pilha de cursores (`n`/`p`: um pedido por página, os cursores enviados são `[-, C1, C2, C1, -]`); filtro enviado ao SERVER e **nunca** aplicado no cliente (o SERVER devolve 3 itens, a tela mostra os 3), reinício dos cursores com filtro novo; `401` ⇒ login com a origem, **nada reenviado**, senha e TOTP mascarados, login que falha reabre com o motivo; `403`; `412` e a revisão nova; `400` com `errors` ao lado do campo e o formulário aberto; falha de rede ⇒ `conexão: OFFLINE [FALHA]`; ação destrutiva **sem envio antes do `s`** (Enter, `n` e Esc recusam, `s` envia uma vez; o resultado só aparece depois da resposta); `changes confirm` (palavra e TOTP; minúsculas não valem; releitura da revisão; correção que mudou ⇒ nenhum `POST`); token emitido uma vez e a emissão repetida ("não pode ser exibido de novo"); troca de senha (senhas diferentes ⇒ nada enviado; nenhuma senha na tela); criar usuário (o segredo TOTP gerado é mostrado e é **o que vai no corpo**); `OutcomeUnknown` (nada reenviado sozinho, `t` repete com a **mesma** chave, `key: None` no primeiro envio); `AppliedUnreadable`; organização escolhida vai em todo pedido; seções do dispositivo com os ids que já se conhece; ação que precisa de um id que a tela não sabe o **pede**; teclado só (Esc, setas, Enter, `[`, `]`); ajuda; texto hostil (`ESC[2J`, `ESC]52;c;ZXZpbA==BEL`, `\r`, CSI de 8 bits, bidi) **inerte** na lista, no detalhe e na **saída bruta** do `CrosstermBackend` (sem BEL, sem OSC, sem `ESC[2J`, sem o *payload*; **controle positivo:** o mesmo texto cru as contém); `scrub` com célula hostil escrita direto; terminal 60x20 mostra só o aviso e nenhum dado, 80x24 e 120x40 desenham; tema ASCII (nenhum caractere de desenho fora do ASCII, estado legível); com cor o **texto é idêntico** ao sem cor e há estilo no *buffer*; `Ctrl+C` no meio de um formulário ⇒ nada enviado além de leituras, código 0, terminal entrou e saiu **uma vez**; o laço que falha também restaura; `Guard` restaura no pânico (desenrolar) e na saída normal.
- **Goldens de texto** (`src/tui/golden/`, `TARANTULA_UPDATE_GOLDEN=1` os regrava para revisão no diff): lista 80x24 e 120x40, detalhe, formulário de edição (com rolagem: o formulário de ativo tem 19 campos) e confirmação.
- **Porta de entrada** (`tests/tui_entry.rs`): sem TTY `tarantula tui` ⇒ código 11, mensagem que aponta a CLI, stdout vazio, nada perguntado. **Manifesto**: toda tela citada em `parity.json` existe no registro e vice-versa; toda operação do manifesto tem tela ou isenção; a operação principal e a de abertura de cada tela pertencem a ela. `python -X utf8 Tarantula-SERVER/crates/cli/tools/gen_tui_forms.py --check`: `ok: 87 operacoes com formulario` (a contagem anterior, 84, estava desatualizada; a fonte é a saída do gerador). `cargo fmt --all -- --check`: sem diferenças.

### Mutações (8, só predicados de segurança e regras novas): todas mortas

Cada uma aplicada sozinha, `cargo test --lib` rodado, arquivo restaurado por `git checkout` e conferido por SHA-256 (idêntico), 12/11/2026:

| # | Mutação | Morta por |
|---|---|---|
| M1 | `render::clean` devolve o texto sem sanitizar (a origem do texto) | `hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output` e `render::tests::hostile_text_is_inert_in_human_and_escaped_in_json` |
| M2 | estado sem rótulo textual (`state_label` devolve nada: só a cor restaria) | `a_list_shows_columns_state_labels...`, os 3 *goldens*, `the_ascii_theme_draws_with_ascii_only...` e `render::tests::states_carry_a_textual_label` |
| M3 | o filtro não vai ao SERVER (`read_args` o ignora) | `the_filter_goes_to_the_server_and_the_page_is_never_filtered_in_the_client` e `a_filter_resets_the_cursors...` |
| M4 | `412` não recarrega ao fechar (a edição seguinte reutilizaria a revisão antiga) | `an_edit_sends_only_what_changed_with_the_revision_read_and_a_412_never_overwrites` |
| M5 | o `Guard` não restaura o terminal no `Drop` | os 2 de `term::tests`, `ctrl_c_in_the_middle_of_a_form...` e `the_loop_returns_the_quit_code...` |
| M6 | o token emitido continua no resultado exibido (aparece duas vezes) | `an_issued_token_is_shown_once_and_never_again` |
| M7 | a ação destrutiva é enviada sem a confirmação | `a_destructive_action_sends_nothing_until_the_confirmation_and_only_s_confirms` e o *golden* da confirmação |
| M8 | o item "Usuários" aparece para quem não é administrador global | `the_menu_is_the_web_nav_and_users_is_for_the_global_administrator_only` e os *goldens* |

**Não mutado (declarado):** `text::scrub` (a camada (c) da sanitização) e `ascii_fold` têm teste direto (`scrub_removes_every_control_a_widget_might_have_let_through`, `the_view_buffer_never_carries_a_control...`) mas **não** foram quebrados um a um; o mesmo vale para a camada de origem `text::safe` (M1 quebrou `render::clean`, que é a usada por lista e detalhe). As camadas (a), (b) e (c) cobrem o mesmo risco de propósito: a quebra de uma só deixa o teste de saída bruta verde se as outras seguram, por isso há testes diretos em (c) e M1 em (a).

### Não provado, impedido, dívidas e limites declarados

- **Terminais reais (E2): não executado.** Falta a evidência (captura de tela e roteiro) em **conhost** (Windows 11 Pro e Windows Server 2025 Core), **Windows Terminal** e **SSH em Linux** (`TERM=xterm-256color`, `linux`, `screen`, dentro de `tmux`). `TestBackend` prova o texto, **não** a aparência real: caixa de desenho, largura de caractere, cores e redimensionamento no conhost. Roteiro: abrir `tarantula tui --server URL` com um perfil, navegar menu, lista, detalhe, abrir e cancelar um formulário, confirmar e recusar uma exclusão, redimensionar para menos de 80x24 e voltar, `NO_COLOR=1`, `TARANTULA_ASCII=1`, sair com `q` e com `Ctrl+C` (o *prompt* volta sem tela alternativa nem eco desligado), e `kill -TERM` (ver abaixo).
- **pty em Linux: escrito e não executado.** `tests/tui_pty.py` e `tui_pty.rs` (`#[cfg(unix)]`) existem, mas **este ambiente não tem Linux** (como a T4); a lista de verificação de [CLI-LINUX-VERIFICACAO](../../desenvolvimento/CLI-LINUX-VERIFICACAO.md) vale também para a TUI: `cargo test -p tarantula-cli --test tui_pty` no WSL ou contêiner com Rust.
- **Sinais:** `SIGTERM`/`SIGHUP` matam o processo sem restaurar o terminal (o Rust padrão não os captura; seria `libc`/`signal-hook` e um tratador assíncrono-seguro). Com `SSH` caído o terminal já não existe; com `kill -TERM` o terminal fica em modo cru: `reset` ou `stty sane`. `Ctrl+C`, `q`, erro e pânico restauram.
- **Chamada síncrona** (decisão 3) e **sem atualização automática de 30 s** (decisão 8).
- **Segredo em memória:** os campos mascarados e o TOTP gerado ficam em `Zeroizing` e somem ao fechar, mas o corpo do pedido (`serde_json::Value` com `password`/`totp_code`), a `String` do segredo emitido que a tela desenha e os *buffers* internos do `hyper` **não** são zerados (o mesmo limite do `api-client` e da CLI). Sem cópia para a área de transferência (OSC 52 nunca é emitido).
- **Colunas** da tabela são as genéricas da CLI (`table_parts`: id, nome, estado primeiro, até 6), não curadas por tela; o detalhe é o texto em árvore da CLI. Quebra de linha por contagem de caracteres (caractere de largura dupla pode desalinhar a coluna; não é falha de segurança).
- **Sem leitor de tela, sem mouse, sem QR de TOTP** (mostra o base32); a CLI é o caminho acessível.
- **Redimensionamento:** o desenho acompanha o tamanho a cada ciclo (200 ms) e a cada tecla, sem depender do evento de `Resize`; em conhost **não medido**.
- **Terminal (decisão do Gerente, 12/11/2026):** a CLI ganhou as 10 operações de terminal da OpenAPI (`terminal sessions create|list|get|close|recording`, `terminal availability`, `terminal credentials get|set`, `terminal settings get|set`; todas fechadas a token: `x-service-access: denied`, coluna `D`); `terminal credentials set` e `terminal settings set` exigem TTY e TOTP; o `ticket` de `terminal sessions create` é segredo emitido uma vez (`--secret-out`, TTY ou `--output json` explícito, como o token de serviço; a dica de revogação é `terminal sessions close ID`). `connectTerminalWebSocket` tem a isenção **E-CLI-1** (upgrade WebSocket, não é pedido e resposta; a CLI não abre terminal). Na TUI: telas `tools.terminal-sessions` (lista, leitura, encerrar com confirmação), `settings.terminal` (ajustes; TOTP) e `devices.terminal` (disponibilidade e credenciais de leitura do ativo; TOTP); `terminal sessions create` e `connectTerminalWebSocket` têm a isenção **E-TUI-2** (terminal interativo só pela WEB na v1) e `terminal sessions recording` segue **E-TUI-1** (arquivo). `putTerminalSettings` pede o TOTP sempre (o SERVER só o exige ao ligar Telnet ou gravação). O `coverage.rs` agora aceita `exempt.cli` no manifesto e confere que toda isenção citada está descrita em `exemptions` (teste novo). **Ações das telas sem formulário dedicado**: as ações de corpo livre (`policies create`, `schedules create`, canais de notificação) usam arquivo JSON, como na CLI.
- **`Esc` no login** fecha o formulário (a TUI continua sem sessão; a próxima ação pede o login de novo).
- Os textos de ajuda das ações (`summary`) são os da OpenAPI, em inglês.

## Revisão do Sênior (TUI2)

Trilha TUI2 (correções da revisão do Sênior sobre 06-T5), 12/11/2026, `CARGO_TARGET_DIR=C:/tarantula-target-e3b`. Código em `Tarantula-SERVER/crates/cli/src/tui/**`; fora dela: `Cargo.toml` (feature `bracketed-paste` do `crossterm` já aprovado, sem crate nova e sem mudança no `Cargo.lock`), `tools/gen_tui_forms.py` (+ `tools/test_gen_tui_forms.py`), `tests/tui_entry.rs` e **uma linha aditiva no sanitizador do `api-client`** (`crates/api-client/src/error.rs`, B8/B9, com teste). Sem migração, sem alteração do SERVER.

### O que mudou, por achado

| Achado | Correção | Provado por (testes em `src/tui/**` salvo indicação) |
|---|---|---|
| **A1 (ALTA)** colar/digitar adiantado vira envio e comando | (a) segredo de credencial por **caminho de arquivo** (`store::read_private`, como `--secret-file`; JSON objeto; a TUI não tem mais campo de segredo para digitar nas credenciais); (b) formulário com campo mascarado, caminho de segredo ou classe `secret`/`confirm`: **só `Ctrl+S` envia** (Enter apenas avança, no último campo não faz nada); (c) o laço descarta a entrada pendente depois de toda chamada ao SERVER e **antes de abrir uma confirmação** (um `Ctrl+C` entre as descartadas não se perde: sai com 0); (d) `bracketed-paste` ligado e `Event::Paste` tratado como texto no campo (uma linha; fim de linha final removido; quebra no meio recusa tudo, com aviso no campo; fora de formulário a colagem é ignorada) | `a_pasted_private_key_is_text_never_keys...`, `a_paste_that_arrives_as_keys_cannot_send_a_form_with_a_secret_only_ctrl_s_does`, `a_credential_secret_is_read_from_a_private_file...`, `keys_typed_ahead_before_a_confirmation_opens_are_discarded_and_ctrl_c_is_kept` (com controle positivo: sem o descarte o `s` adiantado confirma a exclusão), `input::a_paste_is_text...`, `forms::a_credential_secret_is_a_file_path...` |
| **M1** logout deixava o token no cliente em memória | `CtxSource::logout` troca o cliente por um **anônimo** qualquer que seja o resultado no SERVER (a credencial local já era apagada) | `tests/tui_entry.rs::the_tui_session_logs_in_logs_out_and_logs_in_again_without_ever_keeping_a_dead_token` (SERVER falso: login, logout confirmado, reautenticação com o token novo, logout que o SERVER recusa com 500; nada é enviado com o token antigo; senha e TOTP não vão a disco) |
| **B2** login da TUI não avisava | mostra, **antes da senha**, que o perfil apontava para outra origem e perdeu CA/organização (`moved_from`, calculado por `local::session_target` na entrada); depois do login mostra "a senha precisa ser trocada" (`must_change_password`) | `the_login_shows_that_the_profile_moved...`, `a_login_that_asks_for_a_new_password_says_so...` |
| **M2** `changes confirm` sem prévia | o formulário traz a **prévia lida do SERVER** (organização, ativo, ação, origem, estado, versão, passos) antes do TOTP e da palavra, sem os passos/eventos longos; cabe em 80x24 | `confirming_a_change_shows_the_servers_preview_before_asking_for_the_totp_at_80x24` |
| **M3** segredo emitido cortado em 80 colunas | valor em linha própria, sem prefixo, partido na largura do quadro se maior; os avisos dos formulários e das notificações **quebram linha** em vez de cortar | `an_issued_secret_is_never_cut_at_80_columns...` (71 e 77 caracteres), `a_secret_longer_than_the_frame_is_broken_into_lines_never_cut` |
| **M4** dica de organização caía na primeira | a dica que não está nas 100 primeiras é resolvida por `getOrganization` (id); se não se resolve, **sem organização e com mensagem** (nunca a primeira). O seletor ganhou `n`/`p` (cursor do SERVER) e `/` (**ir por identificador**: ver decisão pendente abaixo) | `the_profile_organization_outside_the_first_page_is_resolved_by_id...`, `the_organization_picker_pages_with_n_and_p...` |
| **M5** TOTP gerado zerado antes da resposta | o formulário (com o segredo gerado) só é descartado no sucesso; um 422 em `username` reabre o formulário e o reenvio leva o **mesmo** `totp_secret_base32` | `a_rejected_user_creation_keeps_the_generated_totp_secret_for_the_resend` |
| **M6** PUT devolvia texto limpo no lugar do original | o campo guarda o valor **bruto** (nunca desenhado); se o texto não foi editado, o PUT envia o bruto (PATCH continua enviando só o que mudou); aviso no formulário se há controle oculto ou item de lista com vírgula | `forms::a_put_returns_an_unedited_field_exactly_as_the_server_gave_it` |
| **B1** `Debug` com segredo | `Debug` manual sem o valor em `Notice`, `Form` (TOTP gerado), `Collected` e `Request` (`Task::Call`) | `debug_output_never_carries_a_password...`, `forms::a_form_never_debugs...`, `forms::collected_never_debugs_its_secrets` (todos plantam o segredo e conferem que ele existe antes) |
| **B3** | o aviso de repetição (`t`) diz que o TOTP pode ter vencido | `an_unknown_outcome_offers_only_a_retry...` |
| **B4** | `Ctrl+C` sai com 0; o doc (acima) foi alinhado: 11 só na recusa da porta de entrada | texto; teste existente `ctrl_c_in_the_middle_of_a_form...` |
| **B6** | o aviso do segredo emitido ganha a linha sobre gravação do terminal (`tmux capture-pane`, log do PuTTY, `script`) | `an_issued_secret_is_never_cut_at_80_columns...` |
| **B7** | pares de cor com `Color::Gray` (índice 7, não o branco brilhante); contagem de formulários corrigida (87) | `text::the_documented_color_pairs_are_the_indexed_ones` |
| **B8/B9** (parte barata) | o sanitizador remove os caracteres *tag* U+E0000–E007F e as marcas interlineares U+FFF9–FFFB | `api-client` `error::invisible_format_characters_are_removed_too` |
| **B10** | `gen_tui_forms.py` exclui também `writeOnly` e `format: password` (olhando através de `$ref`); a saída gerada não mudou (`--check` ok) | `tools/test_gen_tui_forms.py` (3 testes) |
| **B11** | `SECRET_FIELDS` da TUI removida (o segredo agora vai por arquivo; a constante da CLI é a única), `collected_clone` virou `derive(Clone)`, `_style_check` e o `let _ = Task::Logout;` removidos | compilação e `clippy -D warnings` |

### Mutações (8), todas mortas

Cada uma aplicada sozinha, testes da área rodados, arquivo restaurado por `git checkout` (árvore limpa conferida):

| # | Mutação | Morta por |
|---|---|---|
| 1 | `logout` sem trocar o cliente por um anônimo | `tui_entry::the_tui_session_logs_in_logs_out...` |
| 2 | `only_ctrl_s_submits` sempre falso (Enter envia) | `a_paste_that_arrives_as_keys...`, `forms::a_credential_secret_is_a_file_path...` |
| 3 | o laço não descarta a entrada pendente | `keys_typed_ahead_before_a_confirmation_opens...` |
| 4 | `Input::paste` aceita várias linhas | `input::a_paste_is_text...`, `a_pasted_private_key_is_text...` |
| 5 | sem a prévia em `changes confirm` | `confirming_a_change_shows_the_servers_preview...` |
| 6 | segredo emitido com prefixo `VALOR:` e sem quebra | os dois testes de M3 |
| 7 | dica não resolvida cai na primeira organização | `the_profile_organization_outside_the_first_page...` |
| 8 | o formulário descarta o TOTP gerado antes da resposta | `a_rejected_user_creation_keeps_the_generated_totp_secret...` |

**Não mutado:** M6 (PUT bruto), B1 e B3 têm teste com controle positivo, mas não foram quebrados um a um.

### Executado (12/11/2026, `CARGO_TARGET_DIR=C:/tarantula-target-e3b`, banco descartável do `tools/verificar.py`)

- `python -X utf8 tools/verificar.py run --suites cli/lib,cli/offline,cli/coverage,cli/binary,cli/schemas,cli/download,cli/live,cli/tui_live,cli/tui_entry`: `fmt ok`, `clippy(cli) ok`, `cli/lib passou 95 falhou 0 ignorado 0`, `cli/compartilhado(8) passou 47 falhou 0 ignorado 0` (`tui_live` 4 passaram, 0 ignorados; `tui_entry` 3), `RESUMO: VERDE | passou 142, falhou 0, ignorado 0`. (A primeira execução falhou em `tui_live::an_issued_service_token...`, que lia o valor pelo prefixo `VALOR:` que a M3 removeu; o teste passou a ler a linha própria.)
- `cargo test --offline -p tarantula-api-client --lib`: 18 passaram; `python -X utf8 Tarantula-SERVER/crates/cli/tools/gen_tui_forms.py --check`: `ok: 87 operacoes com formulario`; `python -X utf8 -m unittest discover -s Tarantula-SERVER/crates/cli/tools -p "test_*.py"`: 3 testes, OK; `cargo fmt --all -- --check`: sem diferenças.
- **Não executado:** `cli/tui_pty` (Linux), conhost, Windows Terminal e SSH reais (E2), a suíte completa (`--completo`), os testes do `api-client` que precisam de banco.

### Limites e dívidas (o que NÃO foi provado)

- **Colagem no Windows:** o leitor de eventos do `crossterm` no Windows (API do console) **não entrega `Event::Paste`**: a colagem chega como teclas, cada quebra de linha como Enter (hipótese do Sênior; **não verificada** em conhost nem em Windows Terminal: E2 continua pendente). Ali a proteção são (a), (b) e (c), não (d). Em SSH/Linux com terminal que suporta a colagem delimitada, (d) vale. O pedido de ligar a colagem delimitada falha em silêncio onde não há suporte.
- **Descarte da entrada (c):** cobre o que **já chegou** quando a confirmação abre ou a chamada termina; teclas que chegam depois de a confirmação estar na tela ainda valem (a pessoa as digitou vendo a tela).
- **Segredo por arquivo (a):** em Windows `read_private` só confere "arquivo regular" (a ACL não é examinada, como na CLI). O valor lido vira `serde_json::Value` (não zerado), como na CLI. A TUI deixou de aceitar senha digitada para credenciais: **divergência declarada da CLI** (que ainda tem prompt mascarado por campo).
- **B5:** `SIGTERM`/`SIGHUP` não restauram o terminal (aceito pelo Gerente; segue como dívida: `reset`/`stty sane`).
- **B8/B9 restantes (registrados, não corrigidos):** (i) o rótulo `[OK]`/`[FALHA]` é texto e um texto vindo do SERVER pode imitá-lo (a cor só reforça; um estado forjado numa célula de dado é indistinguível); (ii) combinações de marcas (zalgo) e outros caracteres de largura zero fora das faixas listadas continuam passando pelo sanitizador.
- **Quebra de linha** é por contagem de caracteres (largura dupla pode desalinhar), como antes.

### Decisões que precisam do Gerente

1. **`/` no seletor de organizações:** o SERVER **não tem filtro** em `listOrganizations` (só `cursor` e `limit`; a TUI nunca filtra uma página parcial no cliente). `/` foi implementado como **ir direto por identificador** (`getOrganization`). Um filtro por texto exige um parâmetro `q` na OpenAPI do SERVER (fora desta trilha).
2. **Segredo de credencial só por arquivo na TUI** (decisão do Gerente aplicada ao pé da letra, inclusive senha): se a senha simples de uma linha puder voltar como campo mascarado (agora protegida por (b), (c) e (d)), é uma linha em `app.rs`.
3. **Sanitizador do `api-client`** tocado (aditivo, B8/B9): confirmar que a T3 não tem trabalho aberto no mesmo arquivo.
