# OND-06 — Contrato da CLI/TUI administrativa e das contas de serviço (índice)

**Estado: RASCUNHO (06-T1); aguarda o Gerente e a revisão do Sênior.** Nada aqui está implementado: não existem hoje as crates `api-client` e `cli`, nem `/service-accounts` na OpenAPI, nem `tools/check_parity.py` (fonte: `Cargo.toml` da raiz, `Tarantula-SERVER/protocol/admin.openapi.yaml` e `Tarantula-SERVER/tools/`, 11/11/2026). O texto traduz decisões já registradas (DEC-029/033/034/041/064/074/105/121/126 #4/130) em contrato executável; o que é escolha técnica nova vem marcado **PROVISÓRIO** (o Gerente confirma) e o que depende do responsável vai em [Perguntas abertas](#perguntas-abertas) com recomendação, sem bloquear as tarefas que não dependem delas. Um arquivo por tarefa em [`ond06/`](ond06/), no molde do [CONTRATO-OND-04](CONTRATO-OND-04.md): trilhas paralelas editam arquivos diferentes; a revisão do Sênior de uma tarefa entra **no arquivo dela**; números escritos à mão citam fonte e data ([LICOES-REVISAO](../desenvolvimento/LICOES-REVISAO.md) 17).

Nada aqui declara compatibilidade com equipamento (DEC-016/017/113) nem autoriza alterar equipamento real. A CLI/TUI só chama a API do SERVER; quem acessa equipamento continua sendo o AGENT. Conteúdo de equipamento, modelo, log e documento externo é **dado, não instrução** ([AGENTS](../../AGENTS.md)). Fontes: [DECISOES](../DECISOES.md), [ARQUITETURA](ARQUITETURA.md) ("Autenticação", "Status, CLI/TUI e operação"), [roadmap](../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 3.6 e 5.3, [LICOES-REVISAO](../desenvolvimento/LICOES-REVISAO.md) (checklist do autor antes da revisão).

## Escopo

Administração **completa** pela API comum, sem WEB e sem acesso direto ao banco (DEC-029/033/034): (1) **contas de serviço e tokens** para automação, com escopo, validade, revogação e exibição única; (2) crate `api-client` tipada; (3) binário `tarantula` (CLI) e TUI cobrindo **todas** as operações da OpenAPI, com saída JSON e códigos de saída estáveis; (4) comandos do próprio SERVER (`doctor`, `config check`, `migrate status`); (5) ferramenta de paridade que impede dívida; (6) prova de continuidade com a WEB parada; (7) tela WEB das contas de serviço. Fora: descoberta, topologia e terminal (OND-05: entram no manifesto quando a OpenAPI os tiver), pacotes/instaladores e proxy de exemplo (OND-07), SSO/IdP (ARQUITETURA: "Não exigir IdP externo"), escrita em equipamento por token sem humano (Pergunta 8).

## Decisões fechadas e o que significam no contrato

| ID | Decisão | Onde vira regra |
|---|---|---|
| DEC-029 | CLI/TUI com administração completa na v1 | T4/T5, inventário completo em [T4](ond06/06-T4-cli.md) |
| DEC-033 | com o SERVER no ar, CLI/TUI administram mesmo com o backend WEB parado; "concluído" só após persistência confirmada | regras 1 e 4; [T8](ond06/06-T8-continuidade-sem-web.md) |
| DEC-034 | autoridade única no SERVER; WEB, CLI e TUI usam a mesma API | regras 1 e 2; nenhum acesso a banco no cliente |
| DEC-041/ARQUITETURA | sessões revogáveis com segundo fator; "automação tem identidade de serviço com escopo, validade e revogação próprios"; segredos não vão a argumentos nem a saída JSON | [T2](ond06/06-T2-contas-de-servico.md), [T4](ond06/06-T4-cli.md) |
| DEC-064 | cursor, `ETag`/`If-Match`, `Idempotency-Key`, RFC 9457, versão principal explícita | [T3](ond06/06-T3-api-client.md) |
| DEC-074/126 #4 | operações em equipamento exigem grant com escopo e validade para **todos** os papéis; ninguém concede a si mesmo | regra 6; token **nunca** tem mais poder que seu dono ([T2](ond06/06-T2-contas-de-servico.md)) |
| DEC-105/121 | leitura sem vínculo é auditada; `details` da auditoria por lista fechada de chaves | [T2](ond06/06-T2-contas-de-servico.md) (auditoria) |
| DEC-130 #2 | autorização de automação é ato do Administrador da organização | não muda: conta de serviço é outro conceito (T2, "Relação com a automação de correção") |

**P-61 confirmado em DEC-131 (11/11/2026):** contas de serviço na v1, modelo delegado ao dono, papéis `reader` e `operator`. **P-60 (armazenamento da credencial da CLI) segue sem resposta:** o contrato adota a recomendação como PROVISÓRIA (Pergunta 1) e segue.

## Tarefas, dependências e faixas

Faixa de migração do SERVER **0500–0519** (contas de serviço), em blocos de 10: `0500`–`0509` T2 (`+0` implementação, `+1` correções da revisão do Sênior, `+2…+9` extras: a migração integrada é imutável, [LICOES](../desenvolvimento/LICOES-REVISAO.md) 12); `0510`–`0519` **reserva** para o que a resposta às Perguntas 6, 7 e 12 venha a exigir (conta com papel de administrador, escopo por site/tag, purga de tokens), com a mesma regra `+0`/`+1`. O roadmap (§0.3 T-01) havia reservado `0180`–`0189` à OND-06; essa faixa já está ocupada por `schedules` (`0180`–`0182`), por isso vale a faixa do Gerente. Nenhuma outra tarefa usa migração (AGENT: nenhuma). Cada migração entra também em `tests/fixtures/migrations.sha256`.

| Tarefa | Arquivo | Depende de | Revisão do Sênior | Dono sugerido | Migrações |
|---|---|---|---|---|---|
| 06-T1 | este índice e [ond06/](ond06/) | decisões acima | — | Gerente, Sênior | — |
| 06-T2 Contas de serviço e tokens | [06-T2](ond06/06-T2-contas-de-servico.md) | 01R-T5 (grants), 04-T5 (`consume_totp_step`, `reauth_throttles`) | **obrigatória** (autenticação, RLS, isolamento, segredo) | Pleno | 0500 |
| 06-T3 `api-client` | [06-T3](ond06/06-T3-api-client.md) | OpenAPI atual; T2 só para as operações de conta de serviço | **sim** (credencial, TLS, parser de resposta) | Pleno | — |
| 06-T4 CLI | [06-T4](ond06/06-T4-cli.md) | T3 | **sim** (armazenamento da credencial, segredo em `argv`) | Pleno | — |
| 06-T5 TUI | [06-T5](ond06/06-T5-tui.md) | T3, `ops` da T4 | recomendada nas telas com segredo (token, TOTP) | Pleno | — |
| 06-T6 Comandos do SERVER | [06-T6](ond06/06-T6-comandos-do-servidor.md) | — | **sim** (sanitização, sem segredo) | Pleno | — |
| 06-T7 Paridade | [06-T7](ond06/06-T7-paridade.md) | manifesto da T4 | não | Júnior | — |
| 06-T8 Continuidade sem WEB | [06-T8](ond06/06-T8-continuidade-sem-web.md) | T2, T4 | **sim** (DEC-033: revogação, isolamento) | Júnior; Pleno revisa | — |
| 06-T9 Revisão do Sênior | só aqui | tudo | — | Sênior | — |
| 06-T10 WEB Contas de serviço | [06-T10](ond06/06-T10-web-contas-de-servico.md) | T2 (API) | não | Pleno WEB | — |
| 06-T11 Aceite | [06-T11](ond06/06-T11-aceite.md) | tudo | — | Júnior | — |

**T9 (revisão do Sênior):** relatório sobre o conjunto, com arquivo:linha e evidência separada de hipótese; entra no arquivo de cada tarefa revisada e um resumo aqui. Não altera contrato.

**Trilhas paralelas sugeridas** (até 3 de código, worktrees próprios, arquivos disjuntos; Integrador único nos compartilhados): **A** = T2 (revisão obrigatória a cada passo) → T10. **B** = T3 → T4; a T5 começa quando a T4 congelar a camada `ops` (arquivos de pastas diferentes: T4 em `crates/cli/src/**` exceto `tui/`; T5 só em `crates/cli/src/tui/**`). **C** = T6 (independente de todas). T7 começa no primeiro manifesto da T4 (modo informativo); T8 após T2 e o primeiro bloco da T4; T11 por último. A T3 pode começar já pelas ~214 operações atuais: não espera a T2.

## Inventário de operações (resumo; a tabela completa está em [T4](ond06/06-T4-cli.md))

Fonte: `protocol/admin.openapi.yaml`, lido em 11/11/2026 por script que conta pares (rota, método) sob `paths` (PyYAML, só para este rascunho; o dado oficial passa a ser `check_parity.py --tabela`, [T7](ond06/06-T7-paridade.md)). **214 operações** em 151 rotas: 97 GET, 63 POST, 20 DELETE, 17 PATCH, 17 PUT. Todas têm comando CLI. A TUI cobre **211**; **3 isenções provisórias** (E-TUI-1: `exportOrganizationAssets`, `downloadAgentLogs`, `downloadProblemReport`, as que entregam arquivo: [Pergunta 4](#perguntas-abertas)). A T2 acrescenta **10** operações (contas de serviço, tokens e `getOwnServiceToken`), todas com comando e tela: **224** no total depois da T2. Das 214 de hoje, **46** ficam **fechadas a token** (34 fora de `/organizations/{organizationId}` e 12 de uso humano) e **168** seguem o papel e o escopo da conta ([T2](ond06/06-T2-contas-de-servico.md)). Linhas do CRUD do roadmap 5.3 que **ainda não têm operação na OpenAPI** (backend S3, escopo de descoberta e execuções, enlace manual, sessão de terminal): nenhuma é inventada aqui; entram no manifesto quando existirem.

## Regras transversais

1. **A CLI/TUI é cliente da API comum**: sem acesso a banco, sem regra canônica própria, sem fila local de mudanças (DEC-033/034). Validação do cliente é só de forma e de conveniência; autorização, estado, validade e TOTP são do SERVER.
2. **"Concluído" só depois da resposta do SERVER** (persistência confirmada); `202` é *aceito*, não concluído, e a CLI/TUI nunca o apresenta como feito (DEC-071; ARQUITETURA, "Com WEB parada…"). `--wait` só consulta estado; nunca infere.
3. **Sem segredo em `argv`, ambiente, URL, log, erro ou saída**: senha, TOTP, segredo de credencial e token só entram por prompt mascarado no TTY, `--*-stdin` (uma linha) ou `--*-file` (em Unix `0600`, dono o usuário ou root para segredo montado, nunca link simbólico; **em Windows melhor esforço, sem exame de ACL**); nenhum flag aceita o valor (DEC-046/047/048/050; [LICOES](../desenvolvimento/LICOES-REVISAO.md) 9). Tipo opaco `Secret` com `Zeroizing`, `Debug` redigido.
4. **TTY × não-TTY**: sem TTY a CLI **nunca pergunta**; falta de credencial, confirmação ou TOTP vira código de saída 11 ou 4, não espera. Automação autentica com **token** (T2) por arquivo/stdin; operações que exigem TOTP humano (login, confirmar correção, emitir token, ligar escrita offline) **exigem TTY**.
5. **Idempotência e concorrência automáticas**: toda mutação leva `Idempotency-Key` (gerada uma vez por operação lógica e reutilizada nas repetições); atualização leva `If-Match` com a revisão lida; `412`/`428` é mostrado, nunca resolvido às cegas (DEC-064; [T3](ond06/06-T3-api-client.md)).
6. **Operação em equipamento continua exigindo grant** (coleta, aplicar mudança; terminal e descoberta quando existirem): a CLI/TUI não o contorna; **um token nunca tem mais poder que seu dono** (T2). Confirmar correção que escreve exige TOTP humano (P-42): token **não** confirma.
7. **Falha fechada**: versão principal da API desconhecida recusa; campo desconhecido na resposta é tolerado, enum desconhecido é preservado como texto; resposta fora do contrato = código 10; limite local excedido falha **visível** (código 13), nunca descarta em silêncio ([LICOES](../desenvolvimento/LICOES-REVISAO.md) 6).
8. **Saída estável e versionada**: JSON com envelope `schema`; códigos de saída fixos ([T4](ond06/06-T4-cli.md)); mudança incompatível = nova versão de `schema`. Exceção deliberada: o uso inválido (código 2) sai como texto do `clap` no `stderr`, mesmo com `--output json`, e não como `error/v1` (o `clap` falha antes de haver comando e formato; T4, item 13). A CLI **não renomeia** campos da API: `data` é o corpo do SERVER.
9. **Texto vindo do SERVER/equipamento é dado hostil para o terminal**: antes de imprimir em modo texto ou na TUI, remove-se ESC, C0/C1 e sequências OSC/CSI (hostname, log, nome de ativo, saída de modelo podem conter `\x1b]52;…` ou `\x1b[2J`); em JSON o escape é o do próprio JSON. Prova com texto plantado ([LICOES](../desenvolvimento/LICOES-REVISAO.md) 13).
10. **Estado nunca só por cor** (TUI e tabela): rótulo textual e glifo ASCII sempre; `NO_COLOR` respeitado.
11. **Paridade contínua**: operação nova na OpenAPI sem comando, tela e (opcional, documentada) isenção quebra o CI; modo informativo até o aceite da onda ([T7](ond06/06-T7-paridade.md)).
12. **Rotas novas** (as 10 da T2) entram em `tests/authorization_matrix.rs` (4 papéis × própria, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada **e** token de serviço), seguem as convenções do [CONTRATO-OND-03](CONTRATO-OND-03.md)/[CONTRATO-OND-04](CONTRATO-OND-04.md) (401 → 404 → 403 → 400; RFC 9457; cursor opaco, padrão 50, máximo 100; `ETag`/`If-Match`; lint do OpenAPI com 0 violações) e a tela WEB acompanha a capacidade ([LICOES](../desenvolvimento/LICOES-REVISAO.md) 20).
13. **Leituras de auditoria de token**: toda ação feita por token grava o ator humano **dono** e os identificadores da conta e do token em `details` (chaves novas na lista fechada de `audit_read.rs`); o valor do token nunca.

## Matriz de permissões (T-04) — consolidada

`A` permitido; `A*` permitido, e para o Administrador global sem vínculo a leitura é auditada (DEC-105); `G` exige grant explícito com escopo e validade (DEC-126 #4); `—` negado (`403`); `D` negado a token por regra (`403 service_token_not_allowed`), independentemente do papel. Capacidades marcadas **novas** entram em `catalog!` de `Tarantula-SERVER/src/authorization.rs` (uma linha cada; a ordem de declaração é a de `GET /roles`); `Capability::ALL` é a fonte de contagem, não escreva o total à mão.

| Capacidade | Admin. global | Admin. org. | Operador | Leitor | Token de serviço | Notas |
|---|---|---|---|---|---|---|
| `service_account.read` (**nova**) | A* | A | — | — | D | listar/ler contas e metadados de tokens (nunca o valor) |
| `service_account.manage` (**nova**) | A* (criar, adotar e emitir exigem **vínculo** próprio; listar e revogar não) | A | — | — | D | criar, reduzir escopo, adotar, revogar; emitir/revogar token; emitir e adotar exigem TOTP |
| `getOwnServiceToken` (sem capacidade) | — | — | — | — | A (só token) | o token consulta a si mesmo; sessão humana recebe `403 service_token_required` |
| demais capacidades | como já definido | como já definido | como já definido | como já definido | **escopo ⊆ papel da conta ⊆ papel do dono** | só as `service_eligible` (T2); `G` continua `G`, com o grant **do dono** |

O que uma conta pode ter (provisório, conferido contra `role_rule`/`catalog!` em 11/11/2026): papel `reader` ou `operator` (Administrador não, Pergunta 6); escopos de leitura e de operador listados em [T2](ond06/06-T2-contas-de-servico.md). Papel não permite: Operador/Leitor não administram contas; token não administra token nem a si mesmo; criação/suspensão de organização segue do global (DEC-073).

## Arquivos compartilhados e quem os integra (um escritor por arquivo; T-02)

As trilhas entregam **fragmentos** (patch de rota, trecho OpenAPI, linha de `catalog!`) e o **Integrador** (Gerente ou Pleno designado) aplica em janela, na ordem das trilhas.

| Arquivo | Quem toca | Integrador |
|---|---|---|
| `Cargo.toml` da raiz (`members`: `Tarantula-SERVER/crates/api-client`, `Tarantula-SERVER/crates/cli`), `Cargo.lock`, `Cargo.toml` das crates | T3 e T4 trazem o fragmento; **dependências novas só com aprovação** (Pergunta 3) | Integrador |
| `Tarantula-SERVER/protocol/admin.openapi.yaml` | T2 (rotas `/service-accounts`, `/auth/service-token`, esquema do token, `x-service-access`) | Integrador |
| `Tarantula-SERVER/tools/openapi_lint.py` | T2 (regra "toda operação declara `x-service-access`") | Integrador |
| `Tarantula-SERVER/src/http.rs`, `src/lib.rs`, `src/main.rs` | T2 (camada que fecha rotas a token; estado do limitador), T6 (despacho de `doctor`/`config check`/`migrate status`) | Integrador |
| `Tarantula-SERVER/src/authorization.rs`, `src/auth.rs` | T2 (`catalog!`, `role_rule`, `Subject`, ponto único em `authenticate`) | Integrador |
| `Tarantula-SERVER/src/audit_read.rs` | T2 (chaves de `details`, uma por linha, em ordem alfabética) | Integrador |
| `Tarantula-SERVER/tests/authorization_matrix.rs`, `tests/contract.rs`, `tests/fixtures/migrations.sha256`, `tests/roles.rs` | T2 | Integrador |
| `tools/verificar.py` (tabela de crates e de módulo → suíte) | T3/T4/T6 | Integrador |
| `Tarantula-WEB/routes/web.php`, `app/Services/ServerApi.php`, `resources/js/Components/SettingsLayout.vue` | T10 | Integrador |
| `docs/STATUS-IMPLEMENTACAO.md`, `docs/DECISOES.md`, `docs/arquitetura/CONTRATO-CLI.md` (este) | só o Gerente | Gerente |

Donos exclusivos (sem conflito): T2 `Tarantula-SERVER/src/service_accounts.rs`, `migrations/0500_*.sql`, `tests/service_accounts.rs`, `tests/service_access_contract.rs`; T3 `Tarantula-SERVER/crates/api-client/**`; T4 `Tarantula-SERVER/crates/cli/**` exceto `src/tui/`; T5 `Tarantula-SERVER/crates/cli/src/tui/**`; T6 `Tarantula-SERVER/src/doctor.rs`, `src/server_config.rs`, `tests/doctor.rs`; T7 `Tarantula-SERVER/tools/check_parity.py` e seus testes; T8 `Tarantula-SERVER/tests/administration_without_web.rs` (ampliar); T10 `Tarantula-WEB/resources/js/Pages/ServiceAccounts/**`, `app/Http/Controllers/ServiceAccountController.php`, `tests/Feature/ServiceAccountTest.php`; T11 `docs/desenvolvimento/ond06-verificacao.md`, `Tarantula-SERVER/tools/accept_ond06.py`.

## Dependências novas

Ver [Pergunta 3](#perguntas-abertas): **`clap`**, **`ratatui`** e **`crossterm`** são crates **novas** (ausentes de `Cargo.lock`, conferido em 11/11/2026), sujeitas ao relatório P-01 (nome, versão exata, licença, mantenedor, tamanho, transitivas novas, `cargo audit`/`cargo deny`) e à aprovação do responsável (DEC-106): **nenhuma entra no lockfile antes disso**; até lá a T4/T5 podem escrever o código contra um *stub* de interface e o Integrador só funde o manifesto depois. Todo o resto já está no lockfile e nas versões fixadas do SERVER/AGENT: `hyper`+`hyper-util`+`http-body-util`, `rustls`+`tokio-rustls`+`webpki-roots` (cliente HTTPS, como o `enroll` do AGENT), `ring`, `serde`/`serde_json`, `tokio`, `zeroize`, `rpassword =7.5.4` (prompt mascarado, hoje direto no SERVER), `totp-rs =6.0.0` (segredo TOTP de `users create`), `windows-sys =0.61.2` (DPAPI, já usada pelo AGENT) e `libc =0.2.190` (Unix, já usada pelo AGENT). Nenhum cliente HTTP novo (`reqwest` não é adotado), nenhuma crate de keyring, nenhuma de validação de JSON Schema (T4 usa um validador mínimo de teste).

## Provas exigidas em toda tarefa

Teste de banco com `TARANTULA_TEST_REQUIRE_DB=1` em banco descartável de loopback, informando executados × ignorados (T2, T8); **mutação provada** (até 8 por tarefa, só predicados de segurança e regras novas: quebrar, ver falhar, restaurar, conferir por hash) com **controle positivo** em cada recusa e **segredo plantado** que o teste precisa achar ([LICOES](../desenvolvimento/LICOES-REVISAO.md) 9/14/16); linha de cada rota nova na matriz T-04; lint do OpenAPI com 0 violações; `cargo fmt/clippy/test` conforme `CLAUDE.md`, ou `python -X utf8 tools/verificar.py run --afetados`; distinguir **executado**, **não executado** e **impedido**. Nada acima de E2 sem laboratório (E3); a CLI não toca equipamento, mas as provas em conhost, Windows Terminal e SSH reais só valem como E2 com evidência ([T11](ond06/06-T11-aceite.md)).

## O que NÃO está decidido (técnico, não bloqueia)

- **Trânsito CLI → SERVER em produção:** o SERVER só escuta loopback em HTTP e exige proxy TLS (`src/main.rs`: "SERVER currently accepts loopback only"; DEC/ARQUITETURA: "o endpoint da CLI/TUI deve permanecer acessível sem atravessar o processo WEB"). O exemplo de proxy que expõe `/api/v1` direto ao SERVER é da OND-07; sem ele a CLI remota só funciona por túnel. O contrato assume que existe um endpoint HTTPS para a API.
- **Renovação da sessão da CLI:** a política de sessão (15 min de inatividade, 8 h absolutas, DEC-061) vale também para a CLI; "token, persistência e renovação seguem pendentes" (AGENTS, OND-01). Sem decisão nova, uma sessão humana ociosa por 15 min exige novo `login` (código 4). Automação usa token.
- **Confiança TLS interna:** raízes `webpki-roots` mais `--ca-file`; sem a loja de certificados do sistema (exigiria `rustls-native-certs`, crate nova): limitação declarada.
- **Proxy de saída (`HTTPS_PROXY`) e redirecionamentos:** não suportados na v1; redirecionamento nunca é seguido (o bearer não pode seguir para outro host).
- **Escopo por site/tag/ativo no token** (além do grant do dono): fora da v1 (Pergunta 7).
- **Terminal, descoberta e topologia pela CLI:** a OND-05 decide (WebSocket × polling); até lá ficam como `pending` no manifesto, nunca como "Em breve" na TUI.
- **Sincronia com `tarantula-server collections resolve`** (cliente HTTP só de loopback, `src/collections_cli.rs`): permanece até o `tarantula collections resolve` ser aceito; retirada é decisão do Gerente.

## Perguntas abertas

Cada uma tem recomendação e **o contrato já a adota como PROVISÓRIA**; a tarefa dependente só precisa da resposta antes do aceite. Nenhuma está respondida.

1. **P-60 — armazenamento da credencial da CLI (sem keyring em servidor Linux).** Recomendação (adotada): Windows DPAPI (`CurrentUser`, via `windows-sys` já no lockfile); Linux arquivo `0600` em diretório `0700`, criado com `O_EXCL`, **recusando ler** se as permissões forem mais largas; `systemd-creds` opcional por perfil (falha fechada se escolhido e ausente); macOS (futuro) como Linux. Sem variável de ambiente nem argumento. Alternativas: keyring do SO (crate nova, indisponível em servidor sem sessão gráfica); só `--token-file`.
2. **P-61 — contas de serviço na v1.** Recomendação (adotada): sim (DEC-041/ARQUITETURA já as exigem). **Modelo delegado ao dono** (o token atua *como* o administrador que o criou, restrito): resolve "nunca mais poder que o criador" por construção e mantém um só caminho de autorização. Alternativa não escolhida: conta como linha de `users` com vínculo e grants próprios (invasivo: login, listas, grants que passariam a depender do concedente).
3. **P-01 — dependências `clap`, `ratatui`, `crossterm`.** Recomendação: aprovar as três, versões fixas, `default-features = false` com o mínimo de *features*, relatório P-01 por crate (a T4 entrega o de `clap`, a T5 o de `ratatui`+`crossterm`). Se negadas: CLI com analisador manual (o `collections_cli.rs` mostra o padrão; ~214 comandos sem ajuda automática, custo alto de paridade) e TUI sem biblioteca (inviável com qualidade em conhost): **recomendamos aprovar**.
4. **Isenções da TUI (E-TUI-1).** Recomendação (adotada): isentar só as 3 operações que entregam arquivo (`exportOrganizationAssets`, `downloadAgentLogs`, `downloadProblemReport`): a TUI mostra a mesma informação por operação de leitura paginada e delega o arquivo à CLI. Alternativa: TUI também baixa arquivo (prompt de caminho): custo pequeno; o responsável decide se quer 0 isenções.
5. **Emissão de token e adoção exigem TOTP de sessão humana.** Recomendação (adotada): sim, com a trava `reauth_throttles` da 04-T5; token nunca emite nem revoga token. Alternativa: sem TOTP (mais cômodo, menos seguro: sessão roubada mintaria credencial de longa duração).
6. **Papel de Administrador para conta de serviço.** Recomendação (adotada): **não na v1** (fail closed): automação administrativa usa sessão humana com TOTP; contas são `reader` ou `operator`. Se o responsável quiser, é a faixa `0510`+ e ampliar a lista `N` de operações humanas.
7. **Quem cria/administra contas e escopo por recurso.** Recomendação (adotada): só Administrador da organização (e o global **com vínculo**); Operador não cria token próprio (DEC-074: "operador não configura"); escopo do token é por capacidade, e o alcance sobre ativos vem dos grants do dono (sem restringir por site/tag no token na v1).
8. **O que um token pode fazer em equipamento.** Recomendação (adotada): `collection.run` (por grant do dono), e em `change.apply` **só prévia e solicitação** (criar a mudança); **confirmar/resolver nunca** (TOTP humano, P-42), terminal nunca (interativo); descoberta é decisão da OND-05.
9. **Lugar da tela "Contas de serviço" na WEB** (mudança visual): o roadmap diz "em Usuários", mas "Usuários" só aparece ao Administrador global (`AppLayout.vue`) e contas são **por organização**, geridas pelo Administrador da organização. Recomendação (adotada): nova seção **Configurações > Contas de serviço**, reutilizando `SettingsLayout` e os diálogos existentes, sem linguagem visual nova; o responsável aprova o lugar.
10. **Limites provisórios** (marcados em T2): validade padrão 30 d e máxima 90 d (alinhada ao teto de grants, DEC-118); 2 tokens ativos por conta; 50 contas ativas por organização; 300 requisições/min por token (rajada 60); 10 emissões/h por organização.
11. **Binário único `tarantula`** (CLI e `tarantula tui`) em vez de dois executáveis. Recomendação (adotada): um só; nomes de comando e de *flag* em inglês (como a API e o `tarantula-server`), mensagens e ajuda em português.
12. **Purga de tokens expirados/revogados.** Recomendação (adotada): sem purga na v1 (volume limitado pelos tetos acima; a linha é âncora de auditoria); retenção entra numa decisão de retenção do responsável.

## Checklist do autor (LICOES-REVISAO) — o que mais pesa nesta onda

Itens 1, 3, 5, 6, 7, 9, 11, 12, 13, 14, 15, 16 e 17 da [LICOES-REVISAO](../desenvolvimento/LICOES-REVISAO.md) aplicam-se; os de maior risco aqui: **9** (segredo em `ps`, em log, no banco, no histórico do navegador da WEB), **13** (escape de terminal vindo do equipamento), **3/7** (corrida de emissão de token e expiração pelo instante central), **11** (RLS e funções `SECURITY DEFINER` da T2), **14** (controle positivo em cada recusa; camada redundante mascarando) e **17** (inventário gerado, não escrito à mão).
