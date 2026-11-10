# Transporte SSH do coletor e chaves de host (OND-03, 03-T5)

Código AGENT: `Tarantula-AGENT/src/collector/{ssh,host_keys}.rs`, migração `Tarantula-AGENT/migrations/0008_ssh_host_keys.sql`, acessores mínimos em `src/spool.rs` (`pool`, `seal`, `verify_seal`). Código SERVER: `Tarantula-SERVER/src/host_keys.rs`, migração `0100_asset_host_keys.sql`, capacidades `HostKeyRead`/`HostKeyManage` em `src/authorization.rs`, rotas em `protocol/admin.openapi.yaml`. Testes: `Tarantula-AGENT/tests/collector_ssh_{lab,store,net}.rs` (apoio em `tests/ssh_support/`), `Tarantula-SERVER/tests/host_keys.rs`, linhas novas em `authorization_matrix.rs`, `authorization.rs`, `roles.rs`. Contrato resumido: [CONTRATO-OND-03](../arquitetura/CONTRATO-OND-03.md) "SSH e chaves de host (03-T5)" ([ond03/03-T5-ssh-chaves-host.md](../arquitetura/ond03/03-T5-ssh-chaves-host.md)).

**ATENCAO: o SSH AINDA NAO e utilizavel de ponta a ponta.** O item (a), a entrega da chave aprovada ao AGENT por pacote assinado, com `revision` no selo e piso, esta **FECHADO** (02-T13, incluida a revisao do Senior; ver CONTRATO-OND-03, "Pacote de operacao", em `docs/arquitetura/ond03/02-T13-pacote-operacao.md`). Falta o item (b): um caminho gRPC proprio para o AGENT registrar candidatas e alertas no SERVER (**03-T13**). Ate la `host_keys::install` e so a porta local de laboratorio e o `POST` do SERVER recebe candidata colada por um administrador.

**Estado em uma linha:** o transporte SSH implementa `Transport` sobre `russh` 0.63.3 (backend `ring`), confere a chave de host ANTES de qualquer credencial e foi exercitado contra as **personas SSH do laboratório** (Cisco IOS moderno e legado, FortiOS, Junos por chave) e contra servidores TCP que falham de propósito. **Nada foi homologado contra equipamento real**; "validado em simulador" é o rótulo permitido (DEC-113). Nenhuma compatibilidade de fabricante é declarada (DEC-016/017).

## 1. Decidido nesta tarefa

- **Crate e backend (DEC-127):** `russh` `=0.63.3` com `default-features = false, features = ["ring", "rsa"]`. O backend padrão (`aws-lc-rs`) traria C/cmake e não está no lockfile; `ring` 0.17.14 já está. Sem compressão (`flate2` fora), sem `3des-cbc` (feature `des` fora).
- **Sem PTY:** canal `shell` sem `pty-req`. As personas têm `PermitTTY no` e o `ForceCommand` do `sshd` roda o motor de persona com stdin/stdout em pipe; um `exec` cairia no mesmo `ForceCommand`. Fim de linha enviado: `\n`. Equipamentos que exigem PTY, `\r` ou terminal interativo ficam para a 05-T8 (terminal remoto); não foi medido nenhum equipamento que precise disso.
- **Autenticação:** (revisão do Sênior M3/M4/B3) `max_failures == 0` bloqueia SEMPRE (`AuthBlocked`, antes de abrir a chave privada e a rede). **Chave RSA de CLIENTE é opt-in:** `SshConfig::allow_rsa_client_key` (padrão `false`) e, sem ele, `RsaClientKeyNotAllowed` com mensagem clara (veja RUSTSEC-2023-0071 em §5); prefira Ed25519/ECDSA nos perfis `ssh_key`. Assinatura RSA com SHA-1 (`ssh-rsa`) só no perfil `Legacy`: no `Modern` o hash é escolhido antes de contar a tentativa e `RsaSha1Refused` encerra a conexão. UM método por conexão (senha **ou** chave), sem fallback entre métodos e sem `keyboard-interactive`. Motivo: cada tentativa falha contra um equipamento pode contar para bloqueio de conta. O `enable` é do modelo (`session_init`), não do transporte (`SshAuth::password_from(&Credentials)` só usa usuário e senha).
- **Limite local de tentativas (`AuthAttempts`):** contador no SQLite da organização por (ativo, `credential_ref`). A tentativa é contada **antes** de a credencial ser enviada e zerada no sucesso (uma queda no meio não apaga a falha). No limite (`max_failures`) o AGENT para de tentar até o fim do resfriamento (`cooldown_secs` desde a última tentativa) e responde `AuthBlocked` **antes de abrir a conexão**. `credential_ref` deve ser o id do perfil + a `secret_revision` (trocar a credencial zera a contagem). O tempo vem de quem chama (`now_unix`): o relógio confiável é decisão do chamador (DEC-036); relógio que volta mantém o bloqueio. Chave privada ilegível não é falha de login (nem rede, nem contador).
- **Chave de host:** `check_server_key` consulta `HostKeyCheck` durante a negociação; só `Ok(())` vira `true`. Impressão digital = SHA-256 da chave pública no formato do OpenSSH. Certificados de host são recusados (`UnsupportedKey`; `host_key_certificates` fica vazio).
  - Confiança: só chave **aprovada** com a MESMA impressão digital. Candidata, revogada, de outro algoritmo ou desconhecida: recusada antes da autenticação.
  - Com chave aprovada no ativo, qualquer outra (inclusive de outro algoritmo) é **mudança**: falha `Changed`, vira candidata e gera alerta.
  - Sem chave aprovada, política por ativo: `deny` (padrão) recusa e registra a chave vista como candidata; `accept_first_report` registra a primeira como candidata **fixada** e uma chave diferente enquanto a candidata não é decidida é mudança. **As duas recusam e nunca autenticam** até um administrador aprovar. **Interpretação a confirmar com o Gerente:** o texto da tarefa diz que `accept_first_report` "aceita só como candidata"; aceitar a conexão para autenticar com chave não aprovada enviaria a credencial a um equipamento não verificado, então "aceitar" foi implementado como "fixar a candidata e reportar", sem coletar.
  - Candidatas por ativo: no máximo 8 (AGENT, API e gatilho do banco).
  - **Tipos de chave (M2):** lista canônica nos DOIS lados, no CHECK da 0008 e da 0100 e no código (`CANONICAL_ALGORITHMS`, `check_algorithm`): `ssh-ed25519`, `ecdsa-sha2-nistp256|384|521`, `ssh-rsa`. Nomes de assinatura (`rsa-sha2-512`) são recusados: sozinhos abririam uma segunda chave aprovada para a mesma chave `ssh-rsa`. `install` recusa (`InvalidInput`) tipo fora da lista e a mesma impressão digital com outro tipo (como o SERVER, `errors.algorithm = mismatch`); `check` trata chave vista fora da lista como `UnsupportedKey` (não vira candidata). `install(Candidate)` NÃO rebaixa uma aprovada (`CannotDowngrade`, alinhado ao SERVER) e uma revogada continua final.
  - **Ordem de negociação (M5):** `SshConfig::known_host_key_algorithms` (preenchido com `HostKeyBinding::approved_algorithms()`) põe primeiro os tipos de chave de host JÁ aprovados do ativo, como o OpenSSH com `known_hosts`; o resto mantém a ordem e a lista do perfil não cresce (o SHA-1 não entra no `Modern` por estar aprovado). Só reordena: se o equipamento passar a apresentar outro tipo, vira `Changed` com alerta, não `NoCommonAlgorithm`.
  - **Selo (M1, texto corrigido):** o selo IMPEDE FORJAR (editar, promover, copiar entre organizações ou ativos); NÃO IMPEDE REVERTER (devolver uma linha antiga com selo válido, como uma aprovada depois revogada, restaurar uma cópia antiga do arquivo, apagar linhas). A defesa contra reversão é do SERVER na entrega (`docs/arquitetura/ond03/02-T13-pacote-operacao.md`): `revision` no que o selo autentica e piso de `revision` por ativo.
  - Linhas do SQLite do AGENT têm selo AES-256-GCM (chave da organização; AAD = organização, ativo, algoritmo, impressão digital e estado): linha editada fora do AGENT ou copiada de outra organização deixa de abrir e é ignorada, o que só pode **tirar** confiança. Erro de armazenamento = recusa (`Unavailable`).
- **Algoritmos.** Padrão (`AlgorithmProfile::Modern`): kex `curve25519-sha256[@libssh.org]`, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group16/18-sha512`, `group14-sha256` (+ `ext-info-c` e `kex-strict-c-v00@openssh.com`); cifras `chacha20-poly1305@openssh.com`, `aes256/128-gcm@openssh.com`, `aes256/192/128-ctr`; MAC `hmac-sha2-512/256` (etm e não etm); chave de host `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512/256`. Perfil `Legacy` (opt-in por ativo/modelo): a lista moderna **mais**, na menor preferência, `diffie-hellman-group14-sha1`, `group1-sha1`, `aes128/192/256-cbc`, `hmac-sha1[-etm]` e `ssh-rsa` (SHA-1). `LegacyOnly` (B4) só existe em testes e com a feature `diagnostics` (desligada; ligada só pela auto-dependência de desenvolvimento dos testes): é diagnóstico (só o conjunto antigo): prova que o cliente realmente negocia o legado, porque a persona legada do laboratório é **aditiva** e com `Legacy` negociaria o moderno.
- **Lado SERVER:** tabela `asset_host_keys` (RLS FORCE por administrador da organização, `SELECT`+`INSERT` e `UPDATE` por coluna, sem `DELETE`; gatilho de guarda: revogada é final, aprovação gravada uma vez e com o ator da sessão, contador só cresce; um aprovado por ativo e algoritmo por índice único; teto de candidatas por gatilho). Rotas `GET/POST .../assets/{a}/host-keys` e `PATCH .../host-keys/{k}`; 401 antes de validar, Problem Details, `Idempotency-Key`, `If-Match`, portão `password_change_required` (`authenticate`). Registrar uma chave já conhecida só conta nova vista (a revisão, o ETag da decisão, não anda). Aprovar revoga, na mesma transação, a aprovada do mesmo algoritmo (`asset_host_key.replaced`). Sem função `SECURITY DEFINER` nova: nenhuma rotina precisou de privilégio além do papel de runtime sob RLS; as funções de gatilho têm `search_path` fixo e `REVOKE ... FROM PUBLIC`.

### Lacunas declaradas (não são desta tarefa)

- A **entrega da chave aprovada ao AGENT** está **fechada** pelo pacote assinado (02-T13: a chave chega com a `revision` do SERVER e o piso do pacote dentro do selo; uma chave só vale se `package_revision` for a do pacote corrente; um erro na seção de chaves do pacote descarta a seção e nenhuma chave de host vale, falha fechada). Segue em aberto o **envio de candidatas e alertas ao SERVER** pela sessão gRPC (03-T13). Hoje: `host_keys::install` grava no SQLite do AGENT o estado decidido (quem chama deve ter verificado a origem) e `pending_reports`/`mark_reported` expõem o que falta entregar. O `POST` do SERVER registra candidata colada por um administrador (a partir do relatório do AGENT ou de `ssh-keygen -lf`); o caminho AGENT-mTLS para registrar candidata ainda não existe.
- O **alerta** de mudança é auditoria no SERVER (`asset_host_key.changed`) e linha em `host_key_alerts` no AGENT; notificação/alerta de produto (OND-04) não existe.

## 2. Como usar (AGENT)

```text
let store: Arc<OrganizationStore>;                       // SQLite da organização (migração 0008 já aplicada)
let check = Box::new(HostKeyBinding::new(store.clone(), asset_id, HostKeyPolicy::Deny, now)?);
let attempts = AuthAttempts { store: &store, asset_id, credential_ref, max_failures: 3, cooldown_secs: 900, now_unix: now };
let transport = SshTransport::connect(&SshConfig::new(addr), &SshAuth::password_from(&credentials)?, check, &attempts).await?;
let mut collector = Collector::new(&published, transport, credentials, EngineConfig::default())?;
```

`SshConfig`: endereço já resolvido (o transporte não faz DNS), `connect_timeout` (TCP + negociação + chave de host), `auth_timeout` (autenticação + canal), `idle_timeout`, `keepalive`, `profile`. Erros: `SshError::code()` com códigos estáticos (`host_key_changed`, `auth_rejected`, `auth_blocked`, `no_common_algorithm`, `connect_timeout`, `handshake_timeout`...); nada do que o servidor envia entra em erro.

## 3. Testado (executado)

Lab no ar (Podman, 127.0.0.1) e `TARANTULA_LAB_SIM_RUNTIME` apontando para o `.local/lab-sim` do worktree que subiu o laboratório (os testes pulam sem ele; `TARANTULA_TEST_REQUIRE_LAB=1` os faz falhar). Os testes de laboratório rodam um de cada vez (`serial()`): uma primeira rodada com 9 testes simultâneos contra a mesma persona teve 3 falhas de conexão que não se repetiram em 7 execuções seguintes (4 isoladas, 3 junto de outras suítes). **Hipótese, não verificada:** o limite `MaxStartups` do `sshd` com a carga de outras suítes sobre as mesmas personas.

| Suíte | Resultado (literal da última execução) |
|---|---|
| AGENT lib (`cargo test -p tarantula-agent --lib`) | `127 passed; 0 failed` (inclui 8 unitários de `host_keys` e 7 de `ssh`, entre eles o contador de tentativas com SQLite temporário, sem rede) |
| `collector_ssh_lab` (9, laboratório) | `9 passed; 0 failed` |
| `collector_ssh_store` (10, SQLite) | `10 passed; 0 failed` |
| `collector_ssh_net` (7, TCP que falha) | `7 passed; 0 failed` |
| regressão AGENT: `collector_engine`, `spool_recovery`, `storage_guard` | `27`, `6`, `15 passed` |
| SERVER `host_keys` (14, PostgreSQL descartável) | `14 passed; 0 failed` |
| SERVER `authorization` / `roles` / `contract` / `migrations_checksums` / `authorization_matrix` | `11` / `4` / `6` / `8` / `3 passed` (a matriz T-04 ganhou `ListHostKeys`, `RegisterHostKey`, `DecideHostKey`: 3 endpoints x 7 papéis x 6 condições) |
| fmt / clippy | `cargo fmt --all -- --check` sem diferenças; `cargo clippy --workspace --all-targets --offline -- -D warnings` limpo |

O que os testes de laboratório provam: chave desconhecida recusada **antes** de qualquer credencial e reportada como candidata (contador de login em 0); após aprovação, `show running-config` pelo motor `Collector` (sessão `enable` + `terminal length 0`) devolve exatamente a fixture `cisco-ios/running-config.txt` normalizada, com algoritmos modernos negociados e nenhuma senha em `Debug` ou capturas; senha errada contada (1, 2), terceira tentativa com a senha CERTA bloqueada sem tocar a rede (também com a porta fechada) e liberada depois do resfriamento, zerando a contagem; chave de host de outra persona no lugar da aprovada = `Changed` com alerta único, sem login e a chave original continua valendo; `accept_first_report` fixa a candidata, não coleta e a chave diferente alerta; revogada recusada com alerta; cliente só com algoritmos antigos recusado pela persona moderna (`NoCommonAlgorithm`); perfil padrão contra a persona legada negocia o moderno; `LegacyOnly` negocia com a persona legada `diffie-hellman-group14-sha1` + `aes128-cbc` + `hmac-sha1-etm@openssh.com` + `ssh-rsa`; chave pública Ed25519 na persona só-chave e senha recusada nela; leituras de 5 e 7 bytes, `Timeout` com a sessão viva, leitura cancelada repetidamente por um prazo externo de 1 ms sem perder byte (saída igual à fixture `show-version.txt`), `exit` vira `Closed` e continua `Closed`, linha com quebra embutida recusada. Rede: porta fechada, silêncio (estoura o prazo), queda depois do banner e lixo no lugar do protocolo, sempre com código estático e sem eco do conteúdo.

### Mutação provada

Cada proteção foi quebrada no código (ou no banco), as suítes acima rodadas e a alteração revertida; "morta" = ao menos um teste falhou.

| Proteção quebrada | Resultado | Testes que falharam (amostra) |
|---|---|---|
| chave de host sempre aceita (`check_server_key`) | morta (7 de 9 do laboratório) | `an_unknown_host_key_*`, `a_changed_host_key_*`, `accept_first_report_*`, `a_revoked_key_*` |
| perfil padrão inclui o legado | morta | `the_default_profile_offers_nothing_legacy`, `a_changed_host_key_*` |
| `Debug` da senha mostra o valor | morta | `debug_and_errors_never_show_secrets` |
| limite de tentativas ignorado | morta | `wrong_passwords_are_counted_and_stop_at_the_limit_*` |
| tentativa não contada antes do envio | morta | `wrong_passwords_are_counted_*`, `public_key_authentication_*` |
| leitura perde bytes ao ser cancelada | morta | `reads_are_cancel_safe_bounded_and_end_with_closed` |
| candidata tratada como confiável | morta | `only_an_approved_key_*`, `an_unknown_host_key_*`, `candidates_and_alerts_*` |
| selo do SQLite sempre válido | morta | `a_row_edited_outside_the_agent_never_gains_trust`, `a_row_copied_from_another_organization_*` |
| mudança de chave sem alerta | morta | `a_different_key_than_the_approved_one_*`, `a_changed_host_key_*` |
| quebra de linha embutida aceita no envio | morta | `reads_are_cancel_safe_bounded_and_end_with_closed` |
| `accept_first_report` sem fixar a candidata | morta | `accept_first_report_pins_*` |
| SERVER: `If-Match` ignorado | morta | `approval_records_who_decided_and_respects_if_match` |
| SERVER: sem detecção de mudança | morta | `a_different_key_after_approval_is_reported_as_a_change_*` |
| SERVER: aprovar não revoga a anterior | morta | `approving_a_new_key_revokes_the_previous_one_*` |
| SERVER: mudança sem auditoria | morta | idem |
| SERVER: operador ganha `HostKeyManage` | morta (4) | matriz T-04, `roles`, `authorization` |
| SERVER: impressão digital sem validação | morta | `fingerprints_have_the_openssh_shape`, `malformed_input_*` |
| SERVER: `approved_by` errado | morta (4) | `approval_records_who_decided_*`, `the_database_refuses_*` |
| banco: `FORCE ROW LEVEL SECURITY` desligado | morta | `the_table_is_row_level_secured_for_the_owner_too` |
| banco: gatilho de guarda desligado | morta | `the_database_refuses_what_the_application_would_never_do` |
| banco: índice de um aprovado por algoritmo removido | morta | idem |
| banco: política de INSERT aceita aprovada | morta | idem |
| banco: leitura aberta a qualquer membro | morta | idem |
| banco E aplicação: sem teto de candidatas | morta | `candidates_are_bounded_per_asset` |
| (revisão do Sênior) `install` aceita qualquer tipo / troca o tipo da mesma impressão digital / rebaixa aprovada | morta | `only_the_canonical_key_types_*`, `the_same_fingerprint_cannot_change_algorithm_on_install`, `installing_a_candidate_never_demotes_*` |
| (revisão) chave vista fora da lista não é recusada | morta | `only_the_canonical_key_types_*` |
| (revisão) limite de falhas zero não bloqueia | morta | `a_zero_limit_blocks_with_or_without_a_row`, `a_zero_failure_limit_blocks_everything_*` |
| (revisão) chave RSA de cliente aceita por padrão | morta | `an_rsa_client_key_is_refused_by_default_*` |
| (revisão) tipos aprovados não vão na frente da negociação | morta | `approved_key_types_are_offered_first_*` |
| (revisão) SHA-1 em assinatura RSA permitido no `Modern` | morta | `rsa_signatures_with_sha1_exist_only_in_the_legacy_profile` |
| (revisão) CHECK de tipos removido da 0008 / da 0100 | morta | `only_the_canonical_key_types_*` (AGENT), `the_database_repeats_the_canonical_key_type_list` (SERVER) |
| (revisão) SERVER aceita `rsa-sha2-512` | morta | `only_the_canonical_key_types_are_accepted`, `malformed_input_is_a_400_problem_with_the_field` |
| SERVER: teto de candidatas só no banco (aplicação sem o teto) | **sobreviveu, por desenho**: o gatilho do banco responde igual (`409 too_many_host_keys`); a combinação acima é a prova de que as duas camadas contam |
| SERVER: revogada reaprovável no aplicativo | **sobreviveu, por desenho**: o gatilho do banco recusa (`409`); coberto pela mutação do gatilho |

Método: scripts fora do repositório (no diretório temporário da sessão) substituem um trecho exato, rodam `cargo test` e restauram o arquivo; os do banco usam `ALTER TABLE ... DISABLE TRIGGER`/`DROP POLICY` no banco descartável e recriam.

## 4. Não homologado / limitações conhecidas

- **Equipamento real:** nenhum. Personas sintéticas (fixtures de documentação pública). Não foi verificado se equipamentos reais aceitam `shell` sem PTY, só `\n`, nem se exigem `keyboard-interactive` em vez de `password` (nesse caso `AuthRejected` aparece sem nova tentativa; adicionar o método é decisão de produto pelo risco de bloqueio).
- **Legado:** `diffie-hellman-group14-sha1`, `aes128-cbc`, `hmac-sha1-etm` e `ssh-rsa` foram **negociados** com a persona OpenSSH 9.2p1; `diffie-hellman-group1-sha1`, `aes192/256-cbc` e `hmac-sha1` (não etm) estão na lista mas **não foram exercitados** (o servidor escolhe o primeiro item da lista do cliente que ele também suporta). `3des-cbc` **não é suportado** (feature `des` desligada para não ampliar a superfície): equipamentos antigos que só falam `3des-cbc` não conectam. Compatibilidade de fabricante legado **não é declarada**.
- **Memória de segredos:** `SshAuth` e o buffer da linha enviada usam `Zeroizing`, mas `russh` recebe a senha como `String` (`authenticate_password`) e copia os bytes enviados para sua fila interna: essas cópias **não são zeradas** (melhor esforço; mesmo limite do corpo no `axum` em 03-T9). A chave privada passa por `decode_secret_key` e fica num `Arc<PrivateKey>` (zeroiza ao ser descartada, segundo a `ssh-key`; **não verificado** neste código).
- **Cripto RSA:** ver RUSTSEC-2023-0071 em §5. Chave RSA de cliente é recusada por padrão; verificar a chave de host RSA continua possível (operação pública).
- **Tarefas órfãs no handshake:** se o prazo de `connect_timeout` estoura, a tarefa de sessão da `russh` fica viva até o `idle_timeout` (padrão 300 s) por não haver como cancelá-la a partir do futuro descartado; o `Handle` não existe ainda. Limitação medida só por leitura do código.
- **Relógio:** `now_unix` é injetado; esta tarefa não liga `AuthAttempts`/`HostKeyBinding` ao relógio confiável do AGENT.
- **Windows:** a `russh` puxa `pageant` (IPC do agente PuTTY) e `windows` 0.62 no alvo Windows; não são usados (sem agente SSH), mas compilam no binário.
- **Lockfile:** adicionar a `russh` fez o resolvedor (offline) mover `wasm-bindgen`/`js-sys` de 0.2.129/0.3.106 para 0.2.127/0.3.104 (pacotes só de alvo `wasm32`, fora do binário); conferir antes de atualizar o lockfile com rede.
- **Portabilidade dos testes:** a porta fechada do Windows leva até ~2 s para recusar (`collector_ssh_net` usa prazo de 8 s ali). Os testes de laboratório não rodaram em Linux.
- **Não rodado:** matriz completa do workspace (`cargo test --workspace`), suítes com `TARANTULA_TEST_SUPERUSER_DATABASE_URL`/recovery, WEB (nada de WEB mudou), PHP/Pint, e2e de navegador.

## 5. Relatório de dependências (P-01, DEC-127)

Dependência direta nova: `russh = "=0.63.3"` (Apache-2.0), `default-features = false`, `features = ["ring", "rsa"]`, só em `Tarantula-AGENT/Cargo.toml`. O SERVER **não** depende da `russh`. Pacotes novos no `Cargo.lock` (85, versão exata, licença do `Cargo.toml` do pacote, quem os traz). Todas as licenças são permissivas (Apache-2.0, MIT, BSD-3-Clause, BSD-1-Clause em alternativa); nenhuma copyleft.

**RUSTSEC-2023-0071 (M4).** A `rsa` 0.10.0-rc.18 está **afetada** pelo aviso (Marvin Attack: recuperação de chave privada RSA por canal lateral de temporização na descriptografia/assinatura PKCS#1 v1.5) e o aviso **não tem versão corrigida**. Uso aqui: (1) **verificar a chave de host RSA** do equipamento é operação **pública** (exponente e módulo públicos): o aviso não se aplica; (2) **assinar com a chave RSA de um perfil `ssh_key`** é operação **privada** e é a exposição real. Mitigação: Ed25519/ECDSA são a recomendação para perfis `ssh_key`; chave RSA de cliente é recusada por padrão (`allow_rsa_client_key = false`, `RsaClientKeyNotAllowed`) e o opt-in é explícito por credencial/ativo; o hash SHA-1 só no `Legacy`. O repositório ainda não tem `cargo audit`/`cargo deny`; quando a auditoria entrar no fluxo, registrar `ignore = ["RUSTSEC-2023-0071"]` com esta justificativa (rever quando a `rsa` publicar correção ou a `russh` trocar a dependência).

Cripto/rede **fora de ring/rustls/RustCrypto já presentes** (reportar antes de seguir, política P-01): a `russh` implementa o protocolo com a família RustCrypto de versões **novas** (`aes` 0.9, `cbc`, `ctr`, `des`, `sha3`, `p256/p384/p521`, `ecdsa`, `elliptic-curve`, `ml-kem`, `pbkdf2`, `scrypt`, `bcrypt-pbkdf`...), as crates **dalek** (`curve25519-dalek` 5.0.0 e `ed25519-dalek` 3.0.0, BSD-3-Clause), `rsa` 0.10.0-rc.18 e `ssh-key` 0.7.0-rc.11 (ambas **pré-lançamento**), `crypto-bigint` e `crypto-primes`. Eram inevitáveis ao adotar a `russh` (DEC-127 a aprova); o backend `ring` já presente cobre AES-GCM/ChaCha20 do canal. O trabalho seguiu porque a crate está aprovada; **a decisão sobre as crates de cripto transitivas, em especial `rsa` RC, volta ao responsável pela revisão do Sênior**. `ml-kem` está compilado mas fora das listas de algoritmos do AGENT (o kex híbrido pós-quântico não é oferecido). Rede nova: nenhuma (só `tokio` e a pilha já presente).

| Pacote | Versão | Licença | Trazido por |
|---|---|---|---|
| aead | 0.6.1 | MIT OR Apache-2.0 | aes-gcm, ssh-cipher |
| aes | 0.9.3 | MIT OR Apache-2.0 | aes-gcm, pkcs5, russh, ssh-cipher |
| aes-gcm | 0.11.1 | Apache-2.0 OR MIT | pkcs5, ssh-cipher |
| base16ct | 1.0.0 | Apache-2.0 OR MIT | elliptic-curve, p521, pageant, sec1... |
| bcrypt-pbkdf | 0.11.0 | MIT OR Apache-2.0 | ssh-key |
| block-padding | 0.4.2 | MIT OR Apache-2.0 | inout, russh |
| blowfish | 0.10.0 | MIT OR Apache-2.0 | bcrypt-pbkdf |
| cbc | 0.2.1 | MIT OR Apache-2.0 | pkcs5, russh |
| cfg_aliases | 0.2.2 | MIT | nix |
| cipher | 0.5.2 | MIT OR Apache-2.0 | aes, aes-gcm, blowfish, cbc... |
| const-oid | 0.10.2 | Apache-2.0 OR MIT | der, digest, rsa |
| cpubits | 0.1.1 | MIT OR Apache-2.0 | aes, crypto-bigint, polyval |
| crypto-bigint | 0.7.5 | Apache-2.0 OR MIT | crypto-primes, elliptic-curve, primefield, rfc6979... |
| crypto-primes | 0.7.2 | Apache-2.0 OR MIT | rsa |
| ctr | 0.10.1 | MIT OR Apache-2.0 | aes-gcm, russh |
| curve25519-dalek | 5.0.0 | BSD-3-Clause | ed25519-dalek, russh |
| curve25519-dalek-derive | 0.1.1 | MIT/Apache-2.0 | curve25519-dalek |
| delegate | 0.13.5 | MIT OR Apache-2.0 | pageant, russh |
| der | 0.8.2 | Apache-2.0 OR MIT | ecdsa, pkcs1, pkcs5, pkcs8... |
| des | 0.9.0 | MIT OR Apache-2.0 | ssh-cipher |
| ecdsa | 0.17.0 | Apache-2.0 OR MIT | p256, p384, p521, russh |
| ed25519 | 3.0.0 | Apache-2.0 OR MIT | ed25519-dalek |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | russh, ssh-key |
| elliptic-curve | 0.14.1 | Apache-2.0 OR MIT | ecdsa, p256, p384, p521... |
| enum_dispatch | 0.3.13 | MIT OR Apache-2.0 | russh |
| ff | 0.14.0 | MIT/Apache-2.0 | elliptic-curve, group, primefield, wnaf |
| fiat-crypto | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause | curve25519-dalek, p384 |
| futures | 0.3.34 | MIT OR Apache-2.0 | pageant, russh |
| generic-array | 1.4.5 | MIT | russh |
| ghash | 0.6.0 | Apache-2.0 OR MIT | aes-gcm, russh |
| group | 0.14.0 | MIT/Apache-2.0 | elliptic-curve, wnaf |
| hex-literal | 1.1.0 | MIT OR Apache-2.0 | russh |
| inout | 0.2.2 | MIT OR Apache-2.0 | aead, cipher, russh |
| js-sys | 0.3.104 | MIT OR Apache-2.0 | chrono, getrandom, iana-time-zone, wasm-bindgen-futures |
| keccak | 0.2.2 | Apache-2.0 OR MIT | russh, sha3 |
| kem | 0.3.0 | Apache-2.0 OR MIT | ml-kem |
| md5 | 0.8.1 | Apache-2.0 OR MIT | russh |
| ml-kem | 0.3.2 | Apache-2.0 OR MIT | russh |
| module-lattice | 0.2.3 | Apache-2.0 OR MIT | ml-kem, russh |
| nix | 0.31.3 | MIT | russh-cryptovec |
| num-bigint | 0.5.1 | MIT OR Apache-2.0 | russh |
| p256 | 0.14.0 | Apache-2.0 OR MIT | russh, ssh-key |
| p384 | 0.14.0 | Apache-2.0 OR MIT | russh, ssh-key |
| p521 | 0.14.0 | Apache-2.0 OR MIT | russh, ssh-key |
| pageant | 0.2.3 | Apache-2.0 | russh |
| pbkdf2 | 0.13.0 | MIT OR Apache-2.0 | bcrypt-pbkdf, pkcs5, russh, scrypt |
| pem-rfc7468 | 1.0.0 | Apache-2.0 OR MIT | der, elliptic-curve, ssh-encoding |
| pkcs1 | 0.8.0-rc.4 | Apache-2.0 OR MIT | rsa, russh |
| pkcs5 | 0.8.1 | Apache-2.0 OR MIT | pkcs8, russh |
| pkcs8 | 0.11.0 | Apache-2.0 OR MIT | ed25519, elliptic-curve, ml-kem, rsa... |
| poly1305 | 0.9.1 | Apache-2.0 OR MIT | ssh-cipher |
| polyval | 0.7.3 | Apache-2.0 OR MIT | ghash, russh |
| primefield | 0.14.0 | Apache-2.0 OR MIT | p256, p384, p521, primeorder... |
| primeorder | 0.14.0 | Apache-2.0 OR MIT | p256, p384, p521 |
| rfc6979 | 0.6.0 | Apache-2.0 OR MIT | ecdsa |
| rsa | 0.10.0-rc.18 | MIT OR Apache-2.0 | russh, ssh-key |
| russh | 0.63.3 | Apache-2.0 | tarantula-agent |
| russh-cryptovec | 0.62.0 | Apache-2.0 | russh |
| russh-util | 0.52.0 | Apache-2.0 | russh |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | curve25519-dalek |
| salsa20 | 0.11.0 | MIT OR Apache-2.0 | russh, scrypt |
| scrypt | 0.12.0 | MIT OR Apache-2.0 | pkcs5, russh |
| sec1 | 0.8.1 | Apache-2.0 OR MIT | elliptic-curve, russh, ssh-key |
| semver | 1.0.28 | MIT OR Apache-2.0 | rustc_version |
| serdect | 0.4.3 | Apache-2.0 OR MIT | crypto-bigint, primeorder |
| sha3 | 0.11.0 | MIT OR Apache-2.0 | ml-kem |
| sha3 | 0.12.0 | MIT OR Apache-2.0 | russh |
| signature | 3.0.0 | Apache-2.0 OR MIT | ecdsa, ed25519, ed25519-dalek, rsa... |
| spki | 0.8.0 | Apache-2.0 OR MIT | ecdsa, pkcs1, pkcs5, pkcs8... |
| sponge-cursor | 0.1.0 | MIT OR Apache-2.0 | sha3 |
| ssh-cipher | 0.3.0 | Apache-2.0 OR MIT | ssh-key |
| ssh-encoding | 0.3.0 | Apache-2.0 OR MIT | russh, russh-cryptovec, ssh-cipher, ssh-key |
| ssh-key | 0.7.0-rc.11 | Apache-2.0 OR MIT | russh |
| universal-hash | 0.6.1 | MIT OR Apache-2.0 | poly1305, polyval, russh |
| wasm-bindgen | 0.2.127 | MIT OR Apache-2.0 | chrono, getrandom, iana-time-zone, js-sys... |
| wasm-bindgen-futures | 0.4.77 | MIT OR Apache-2.0 | russh-util |
| wasm-bindgen-macro | 0.2.127 | MIT OR Apache-2.0 | wasm-bindgen |
| wasm-bindgen-macro-support | 0.2.127 | MIT OR Apache-2.0 | wasm-bindgen-macro |
| wasm-bindgen-shared | 0.2.127 | MIT OR Apache-2.0 | wasm-bindgen, wasm-bindgen-macro-support |
| windows | 0.62.2 | MIT OR Apache-2.0 | pageant |
| windows-collections | 0.3.2 | MIT OR Apache-2.0 | windows |
| windows-future | 0.3.2 | MIT OR Apache-2.0 | windows |
| windows-numerics | 0.3.1 | MIT OR Apache-2.0 | windows |
| windows-threading | 0.2.1 | MIT OR Apache-2.0 | windows-future |
| wnaf | 0.14.1 | Apache-2.0 OR MIT | primeorder |
