> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (06-T1); nada implementado. A tarefa não altera contrato; revisão do Sênior sobre o conjunto é a 06-T9 (índice).**

## Aceite da OND-06 (06-T11)

Fontes: roadmap 5.1 (onda 06: "CLI e TUI cobrindo 100% das operações"; teste `check_parity.py`, continuidade sem WEB; evidência `ond06-verificacao.md`), 5.3 e 5.4 (critérios 1, 3, 10, 12), [QUALIDADE](../../desenvolvimento/QUALIDADE.md), `tools/verificar.py` (sobe PostgreSQL/NATS descartáveis; escreve `.local/verificar/ultimo.md`), [OND-04 T15](../CONTRATO-OND-04.md) (molde do aceite). Entregas (dono: Júnior): `Tarantula-SERVER/tools/accept_ond06.py` (orquestra o roteiro; Python só em ferramenta, DEC-012) e `docs/desenvolvimento/ond06-verificacao.md` (resultado **executado × não executado × impedido**, com a saída literal e a data). A verificação é o **script**, não o Júnior: o Júnior mantém o roteiro e registra o resultado; o Pleno revisa os testes que ele criar. Sem rede real, descoberta, SSH ou equipamento (a OND-06 só chama a API); sem segredo nos relatórios.

### Pré-requisitos

T2 (com a revisão do Sênior aplicada), T3, T4, T5, T6, T7, T8 e T10 integradas; `check_parity.py --estrito` sai `0` (o aceite **liga** o modo estrito no `tools/verificar.py --completo`); relatórios P-01 de `clap`, `ratatui` e `crossterm` aprovados pelo responsável (sem isso as crates não entram no lockfile e o aceite fica **impedido**, não "ok"). Gates G1–G4 (`ond02-verificacao.md`) não bloqueiam esta onda.

### Roteiro (cada item: comando, resultado esperado, nível de evidência)

1. **Paridade estrita:** `python -X utf8 Tarantula-SERVER/tools/check_parity.py --estrito --verificar-doc` ⇒ `0`; o número de operações **vem da saída**; zero isenção sem decisão; lista as `pending` (OND-05) como pendentes, **não** cobertas. (E1)
2. **Cobertura de teste por operação (critério 3 de 5.4):** para cada operação da OpenAPI, o roteiro confere que existem teste de servidor, linha na matriz T-04 e evento de auditoria (varredura por `operationId` nos testes e na lista de ações auditadas) e **lista as que faltam**; falta é achado, não ajuste de texto. (E2)
3. **Continuidade sem WEB** ([T8](06-T8-continuidade-sem-web.md)): suítes `administration_without_web` (SERVER e CLI) com `TARANTULA_TEST_REQUIRE_DB=1`, executados × ignorados informados; depois o **E2E com a WEB real**: sobe SERVER+banco, **sem WEB**, administra pelo binário, confere por listagem de processos e portas que a WEB não roda, **só então** inicia `php artisan serve` e lê as mesmas telas/registros (a WEB real vê o que a CLI fez; formulário antigo recebe `412`). (E2; **impedido** se não houver PHP/Node no ambiente: registrar o motivo)
4. **Contas de serviço e tokens de ponta a ponta:** criar conta, emitir token (TOTP no pty), usar `--token-file` sem TTY, listar, coletar (`202`) com e sem grant do dono, reduzir escopo, revogar, expirar (relógio do banco), adotar; o roteiro varre **todas as saídas, arquivos e linhas de banco** com o token plantado e o **acha só** na resposta de emissão. (E2)
5. **Códigos de saída:** o roteiro provoca cada código de 0 a 13 contra o SERVER real (tabela de [T4](06-T4-cli.md)), um por linha, e confere o JSON de erro. (E2)
6. **Esquemas JSON:** valida a saída **real** de cada família de comando contra `crates/cli/schema/*.json`; stdout vazio em erro; `ndjson` íntegro. (E2)
7. **Sem segredo em `ps`, log, saída e arquivo:** varredura com o observador de processos (Linux e Windows) e com segredos plantados; **controle positivo** obrigatório. (E2)
8. **Sanitização de terminal:** ativo com `ESC`/OSC plantados em CLI `human` e TUI. (E2)
9. **TUI:** snapshots (`TestBackend`) de cada família; roteiro de teclas; pty em Linux/WSL (sobe, navega, sai 0, termios restaurado). (E2) **Manual com evidência:** conhost (Windows 11 Pro e Windows Server 2025 **Core**), Windows Terminal e SSH (Ubuntu 24.04 e 26.04 via cliente OpenSSH do Windows e de Linux, dentro e fora de `tmux`): navegar o menu, abrir uma lista paginada, editar com conflito, emitir um token, ver estado `[ALERTA]/[CRIT]` **sem cor** (`NO_COLOR=1`), redimensionar, `Ctrl+C`; captura de tela e roteiro assinado por quem executou. **Nada disso é "validado" sem a máquina da matriz** (DEC-018/039/040): o resultado vale E2 até haver homologação (E4); máquina ausente ⇒ **impedido**.
10. **Armazenamento da credencial:** Windows (DPAPI) e Linux (`0600`/`0700`, recusa de modo largo), `systemd-creds` opcional (impedido se a versão do `systemd` não tiver `--user`); credencial de uma origem não enviada a outra. (E2; Windows em máquina real da matriz: E4 se executado lá)
11. **Comandos do SERVER** ([T6](06-T6-comandos-do-servidor.md)): `doctor`, `config check`, `migrate status` com **canários** e armadilha de rede; códigos de saída; `migrate <desconhecido>` não aplica. (E2)
12. **Documentação executável (critério 12 de 5.4):** todo comando citado nos documentos desta onda e no README é executado por um script (extração dos blocos de código) contra o ambiente de teste; o que não roda é achado. (E2)
13. **Carga medida, não afirmada:** `tarantula assets list --all` e `ndjson` contra uma base de **10 000 ativos gerada para o teste** (a geração faz parte do roteiro, em banco descartável); registra **tempo, memória e número de páginas** com hardware, versões e distribuição (ARQUITETURA, seção de escala); **sem** limiar de aprovação (P-71 ainda não existe) e **sem** afirmar capacidade (DEC-015). O limite local `--max-items` e o teto de 16 MiB por resposta são exercitados com valores acima e no limite, falha visível (código 13 / `ResponseTooLarge`).
14. **Cadeia de suprimentos:** relatório P-01 de cada crate nova (nome, versão **exata**, licença, mantenedor, tamanho, transitivas novas, `cargo audit`/`cargo deny` **se instalados**; senão **impedido** e registrado) e diff do `Cargo.lock` conferido: só as três crates e suas transitivas; **nenhuma** crate de rede/criptografia fora da lista (DEC-106/P-01; `reqwest`, `keyring`, `rustls-native-certs`, `serde_yaml` ausentes). (E1)
15. **Matriz de autorização (T-04):** `cargo test … authorization_matrix` com as 10 rotas novas e a coluna "token de serviço"; `service_access_contract` (a lista Rust das rotas fechadas = a OpenAPI); lint do OpenAPI `0` violações, inclusive "toda operação declara `x-service-access`". (E2)
16. **Migração:** `migrations_checksums` e `migrate` duas vezes sobre `0500`–`0501`; upgrade de um banco no estado anterior; a faixa `0502`–`0519` sem uso indevido. (E2)

### O que o relatório de aceite precisa dizer

Para cada item acima: comando, **saída literal** (curta), data, **executado**, **não executado** ou **impedido** (com motivo e quem o desbloqueia); contagens de testes **executados × ignorados**; contagem de operações **da saída do script**; os achados do item 2; a lista das **mutações** da onda (sobreviventes justificados); e as **limitações** que continuam valendo: sem E4/E5 fora do que foi realmente executado na máquina da matriz, sem afirmar compatibilidade com equipamento, sem capacidade medida, limitadores em memória do processo, sem escopo por site/tag no token, sem HA. "Compilado" não é "validado" (LICOES 18).

### Gates de saída da onda (o aceite falha se…)

- Há operação da OpenAPI sem comando e sem TUI e sem isenção **aprovada** (item 1).
- Qualquer segredo plantado aparece onde não deve (itens 4, 7 e 11 e a prova do token exibido uma vez da [T10](06-T10-web-contas-de-servico.md)) ou o controle positivo **não** o acha (o teste não prova nada).
- Um token alcança rota `denied`, outra organização ou mais poder que o dono (item 4 e T2).
- Um comando sem TTY pergunta algo, ou um comando que exige TTY/TOTP roda sem ele.
- Um código de saída diverge da tabela ou uma saída JSON não valida.
- O doc de inventário diverge do manifesto (`--verificar-doc`).
- Falta evidência manual **declarada como impedida** sem registro do motivo.

### Dívidas e riscos

- **Evidência manual em conhost/Windows Terminal/SSH** depende de máquinas da matriz (P-70 da OND-07) e de uma pessoa; é o item de maior chance de ficar **impedido**; a onda segue com ele marcado, nunca como "ok".
- O E2E com a WEB real depende de PHP/Node disponíveis no ambiente de verificação (Laragon/WSL auxiliam, DEC-042, sem substituir a matriz).
- O aceite não cobre as operações da OND-05 (`pending`); a paridade as pegará quando existirem (a trilha que as cria é dona da linha do manifesto).
- O caminho `Tarantula-SERVER/tools/accept_ond06.py` difere do `tools/lab-sim/scenarios/…` citado pelo CONTRATO-OND-04 (não existe esse diretório: o laboratório está em `docs/desenvolvimento/lab-sim`); a OND-06 não usa o laboratório de equipamentos. O Gerente uniformiza a convenção.
