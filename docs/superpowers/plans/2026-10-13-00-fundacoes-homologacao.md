# Tarântula — OND-00 Fundações e homologação Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Demonstrar compatibilidade das fronteiras técnicas aprovadas em laboratório isolado, produzindo escolhas verificadas e um ambiente reproduzível para planejar a implementação funcional.

**Architecture:** Provas pequenas, sem domínios de produto, reutilizam Laragon no Windows e a distribuição Ubuntu WSL2 quando operacional. Fontes têm uma única cópia no repositório Windows; ferramentas, dependências, saídas e evidências distinguem Windows/Linux. Contratos de prova são identificados como tal e só podem ser promovidos ao produto por plano posterior aprovado.

**Tech Stack:** PHP/Composer/Node do Laragon; Rust nativo Windows e Linux; Python auxiliar padrão; PostgreSQL/NATS e SQLite isolados; armazenamento de artefatos em volume local persistente do SERVER; S3 compatível opcional conforme DEC-044; contratos REST/OpenAPI e gRPC/Protobuf; prova temporal NTS e PKI de laboratório. Bibliotecas, versões exatas e runtime OCI resultam das provas, não são presumidos.

**Spec:** [ARQUITETURA.md](../../arquitetura/ARQUITETURA.md), aprovada na pergunta 31; [DECISOES.md](../../DECISOES.md), [REQUISITOS.md](../../analise/REQUISITOS.md), [QUALIDADE.md](../../desenvolvimento/QUALIDADE.md), [inventário canônico](../../desenvolvimento/AMBIENTE-HOMOLOGACAO.md) e [plano mestre](2026-10-13-plano-mestre.md).

## Global Constraints

- Este plano foi aprovado em DEC-043 e executado parcialmente. O status atual está em `docs/desenvolvimento/homologacao/06-conclusao.md`; aprovação não equivale a homologação integral nem a autorização de produto.
- Desenho aprovado na pergunta 31 (DEC-041); Laragon/WSL solicitados pelo usuário (DEC-042). Isso não certifica ambiente nem aprova produto implementado.
- Preservar três aplicações, monorepo, stack WEB e Rust para serviços/coletas; Python somente auxiliar.
- Não conectar redes/ativos reais; usar loopback, redes privadas do projeto e fixtures sintéticas sem segredos reais.
- Shell com prefixo `rtk`; usar `rtk proxy` para protocolo/saída sem filtro e Python Windows `-X utf8`.
- Windows/Linux mantêm `target`, `vendor`, `node_modules`, caches e runtime separados; a fonte editável é uma só em `C:\Repositórios\Tarantula`.
- Não alterar `.wslconfig`, Laragon, serviços globais ou outras distribuições; não executar `wsl --shutdown`, `--unregister` nem restart global como reparo automático.
- Não trocar tecnologia, modelo de IA, biblioteca de significado arquitetural ou condição de segurança por conveniência de compatibilidade sem aprovação correspondente.
- TERRA `gpt-5.6-terra`/high não está exposto no spawn observado; codificação geral das provas/produto depende de disponibilidade ou substituição humana explícita. LUNA testa e faz ajustes pequenos; SOL analisa/revisa; Astra planeja/decide propostas.
- Prova de transporte/armazenamento não é backup funcional; WSL não é homologação Ubuntu Server, Windows desktop não é Windows Server, relógio virtual não comprova 30 dias reais.

## Review Focus

1. WSL falha, versão desconhecida ou distro diferente: tarefa 1 registra BLOCKED e tarefa 2 testa recusa de declaração Linux sem evidência.
2. Dependência/build de Windows reutilizado por Linux ou mudança fora do projeto: tarefa 2 testa fronteiras de caminho e saída; tarefa 8 confere o diff e inventário final.
3. Servidor mTLS aceita identidade inválida ou sessão de outra organização: tarefa 4 exige recusas observadas, sem confundir certificado com vínculo organizacional.
4. Crash/ACK perdido produz perda ou falso sucesso: tarefa 5 exige recuperação e exatamente um efeito lógico na prova, com processo interrompido em fronteiras definidas.
5. Reinício/relógio regressivo aceita autorização expirada ou ignora certificado NTS: tarefa 7 exige estados distintos e resposta temporal nova, sem alegação de proteção universal entre boots.

---

## Aprovação, ownership e conclusão

Estado em 13/10/2026: **aprovado para execução por DEC-043**. DEC-032 autoriza execução delegada por tarefas e revisão independente. Para codificação geral, DEC-043 autoriza usar LUNA/high se Terra estiver indisponível, com revisão SOL/high. A substituição não vale para outros papéis/modelos. Task 1 concluída e revisada por LUNA/high; usar o inventário atual de `docs/desenvolvimento/homologacao/00-ambiente.md`.

Cada tarefa possui um único escritor, nomeado no despacho conforme os papéis do plano mestre. Coordenador integra mudanças em DECISOES/ARQUITETURA/REQUISITOS/QUALIDADE/IA e índices; autores de provas entregam recomendações e evidências. Arquivos de tarefa anterior só podem ser alterados por seu proprietário ou após transferência explícita de propriedade. Nenhuma tarefa reverte edição alheia.

Usar `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN` em relatórios. PASS significa apenas o critério listado com comando/ambiente/evidência. Uma dependência bloqueada impede as etapas dependentes, mas não impede leitura oficial ou provas Windows independentes. OND-00 não fecha integralmente com prova obrigatória BLOCKED.

Fechamento de cada tarefa: conferir `rtk git diff --check`, revisar apenas arquivos próprios, stage explícito e commit atômico após revisão; não stage de diretório amplo com edições alheias. Se o sandbox impedir commit, preservar arquivos e reportar, sem tratar o commit como realizado. Não versionar `.local`, dependências, certificados privados ou saída bruta de execução.

## Mapa de arquivos futuros

Todos os caminhos desta seção são **saídas a criar na execução aprovada**, não arquivos já existentes. Caminhos relativos partem de `C:\Repositórios\Tarantula`.

| Caminho | Responsabilidade/ownership |
|---|---|
| `docs/desenvolvimento/homologacao/00-ambiente.md` | T1: inventário sanitizado e bloqueios reais |
| `docs/desenvolvimento/homologacao/01-dependencias.md` e `dependencias.json` | T3: fontes oficiais, versões resolvidas, licenças, candidatos e decisões |
| `docs/desenvolvimento/homologacao/02-transporte.md` | T4: contratos/compilação/erros mTLS/stream |
| `docs/desenvolvimento/homologacao/03-persistencia.md` | T5: PostgreSQL/NATS, artefatos locais persistentes/SQLite e pontos de falha; S3 é opcional |
| `docs/desenvolvimento/homologacao/04-web.md` | T6: prova Laravel/Inertia/FlyonUI no Laragon |
| `docs/desenvolvimento/homologacao/05-confianca.md` | T7: PKI/chaves/NTS e limites de reinício |
| `docs/desenvolvimento/homologacao/06-conclusao.md` | T8: matriz de resultados e recomendações ao plano de produto |
| `docs/desenvolvimento/homologacao/validar_prova.py` e `tests/test_validar_prova.py` | T2: fronteiras de execução e formato mínimo de evidências, biblioteca padrão Python |
| `docs/desenvolvimento/homologacao/infra/compose.prova.yaml` e `.env.example` | T5: serviços exclusivamente sintéticos; runtime/provider aprovados após T3 |
| `Tarantula-SERVER/provas/compatibilidade/Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `proto/prova.proto`, `tests/transporte.rs`, `tests/persistencia.rs`, `tests/confianca.rs` | T4 cria crate/protocolo mínimo; coordenador registra transferência sequencial de `src/lib.rs`, `Cargo.toml` e `Cargo.lock` de T4 para T5 e de T5 para T7, encerrando o escritor anterior antes de iniciar o próximo. Cada tarefa cria seus testes. Não é servidor de produto |
| `Tarantula-SERVER/provas/compatibilidade/fixtures/` | T4/5/7: mensagens, SQL, artefatos e dados públicos sintéticos; nunca chaves privadas |
| `Tarantula-WEB/provas/compatibilidade-windows/` | T6: microaplicação de prova e seus manifests/locks/fontes/testes; execução somente Windows |
| `.local/homologacao/windows/`, `.local/homologacao/linux/` | Runtime Windows e recibos de execução Linux ignorados. Targets/caches/SQLite/volumes Linux ficam em diretório privado no filesystem Linux, resolvido em T1 e registrado como `runtime_linux_root`; não no mount Windows |
| `.gitignore` | T2, mudança pontual para runtime/dependências de prova; coordenador aprova integração, sem apagar regras existentes |

Não criar workspace Cargo de produto em OND-00. A crate de prova declara workspace próprio para não incorporar aplicações inexistentes; OND-01/02 planejam sua promoção ou substituição pelo workspace de produto aprovado. Contratos experimentais ficam explicitamente sob `provas`, sem cópia em `protocol` até revisão.

## Ferramentas e caminhos observados — conferir novamente em T1

| Ferramenta Windows | Caminho observado |
|---|---|
| PHP | `C:\laragon\bin\php\php-8.4-Win32-vs17-x64\php.exe` |
| Composer | `C:\laragon\bin\composer\composer.bat` |
| Node | `C:\laragon\bin\nodejs\node-v24.15.0-win-x64\node.exe` |
| npm | `C:\laragon\bin\nodejs\node-v24.15.0-win-x64\npm.cmd` — verificar existência, sem usar implicitamente PowerShell bloqueado |
| Cargo | `C:\Users\strik\.cargo\bin\cargo.exe` |
| Python auxiliar | `C:\laragon\bin\python\python-3.13\python.exe` |
| WSL | `C:\Windows\System32\wsl.exe` |

Os caminhos acima são pontos de invocação deste plano; versões e evidências históricas pertencem ao [inventário canônico](../../desenvolvimento/AMBIENTE-HOMOLOGACAO.md). Caminhos não comprovam dependências instaladas. O lançamento de Ubuntu falhou com `Wsl/Service/CreateInstance/CreateVm/HCS/0x800705aa`. Versão/distribuição interna, toolchain Rust Linux e runtimes OCI não foram confirmados. Não inferir Ubuntu Server 24.04/26.04 a partir do nome `Ubuntu`, nem homologação Windows por um `ProductName` legado do registro.

### Task 1: Inventário e diagnóstico seguro do WSL

**Files:** criar `docs/desenvolvimento/homologacao/00-ambiente.md`. Nenhuma alteração global.

**Owner:** SOL/high para diagnóstico; LUNA/high pode coletar leituras delimitadas. **Depends:** aprovação do plano.

**Interfaces:** produz tabela `ferramenta | caminho | versão | SO | comando | resultado | limitação`, estado `linux_gate: PASS|BLOCKED` e motivo. Não produz um reparo automático.

- [x] Registrar `rtk git status --short` e confirmar raiz do repositório antes de qualquer execução futura.
- [x] Conferir ferramentas sem instalação: `rtk proxy powershell -NoProfile -Command "Get-Command php,composer,node,npm,cargo,python,wsl -ErrorAction SilentlyContinue | Select-Object Name,Source"`; executar `--version` nos caminhos confirmados e registrar saída sanitizada, incluindo OS/edição/build do Windows.
- [x] Conferir `rtk proxy C:\Windows\System32\wsl.exe --status` e `rtk proxy C:\Windows\System32\wsl.exe --list --verbose`. Leituras escalonadas de somente leitura foram necessárias após E_ACCESSDENIED no sandbox.
- [x] Fazer uma tentativa delimitada após nova leitura de recursos: confirmar Ubuntu 26.04 LTS, arquitetura, montagem da fonte, ferramentas Linux e runtime privado; registrar caminho absoluto `runtime_linux_root` e teste temporário de escrita/leitura.
- [x] Em falha, consultar somente leituras sanitizadas de recursos/estado; não matar processos/VMs nem alterar limites. A tentativa atual funcionou, então não há reparo proposto.
- [x] Validar evidência: leitura WSL não implica serviço pronto; `linux_gate=PASS` limita-se ao runtime básico e não implica Ubuntu Server ou produto homologado. Dependências de Rust/OCI continuam pendentes.
- [x] Revisar o relatório sanitizado. **Aceite:** ferramentas reais identificadas e disponibilidade Linux básica demonstrada sem modificar outro ambiente.

### Task 2: Fronteiras do laboratório e evidência verificável

**Files:** criar `validar_prova.py`, `tests/test_validar_prova.py` sob `docs/desenvolvimento/homologacao/`; alterar `.gitignore` pontualmente; complementar somente a seção de limites do relatório T1 com seu proprietário.

**Owner:** LUNA/high para auxiliar pequeno e testes; SOL/high revisa fronteiras. **Depends:** T1; funciona Windows com Linux BLOCKED.

**Interfaces:** Python padrão: `validate_report(report: dict[str, object]) -> list[str]`; `validate_paths(repo_root: Path, runtime_root: Path, outputs: list[Path]) -> list[str]`; `main(argv: list[str] | None = None) -> int`. CLI: `--report PATH --repo-root PATH --runtime-root PATH`; retorna 0 válido, 2 inválido. Valida relatório/caminhos, não executa comandos nem certifica evidência por si só.

Relatório JSON de cada prova: `id`, `status`, `environment` (`os`, `architecture`, `kind`, `distro_version` quando Linux), `commands` (argumentos sanitizados e exit codes), `assertions` (nome/resultado), `artifacts` (caminho/hash), `limitations`. `kind` distingue `windows-native`, `wsl2-linux`, `container-linux`, `vm-target`. PASS exige comandos e asserções com resultado; a alegação `product_platform_validated=true` é inválida nesta onda.

- [x] Escrever testes `test_pass_without_commands_is_rejected`, `test_wsl_is_not_product_platform_validation`, `test_output_in_other_platform_runtime_is_rejected`, `test_output_outside_runtime_is_rejected`, `test_blocked_has_reason` e executá-los antes do auxiliar. No teste entre plataformas, criar duas raízes temporárias distintas `windows_root` e `linux_root` no filesystem do teste; `validate_paths(repo_root, windows_root, [linux_root / "target"])` e a chamada inversa devem retornar erros. O contrato verifica cada saída contra a raiz de runtime recebida; não compara namespaces Windows/WSL nem certifica separação real apenas pelos nomes das pastas. Esperado: falha pela ausência da implementação.
- [x] Implementar as assinaturas com `argparse`, `json`, `pathlib`, sem dependências; resolver caminhos absolutos e rejeitar saídas que escapem da raiz de runtime aprovada. Não executar nem interpolar comandos obtidos do JSON.
- [x] Rodar `rtk proxy C:\laragon\bin\python\python-3.13\python.exe -X utf8 -m unittest discover -s docs/desenvolvimento/homologacao/tests -p test_validar_prova.py`; os oito testes passam e `main(argv)` comprova retorno 2 para relatório inválido.
- [x] Acrescentar ignores exatos para `.local/homologacao/`, dependências/cache/saídas das provas WEB/Rust; preservar manifests/locks e fixtures públicas. `rtk git check-ignore` confirmou runtime/segredo sintético ignorados e fontes não.
- [x] Reservar `CARGO_TARGET_DIR` apenas no processo filho Windows em `.local/homologacao/windows/target`; Linux usa diretório privado Linux confirmado em T1, registrado no relatório. Compartilhar fontes pelo mount; não compartilhar target/cache, não executar ferramentas Windows dentro de WSL inadvertidamente.
- [x] Fixar prova WEB como Windows-only: `vendor` e `node_modules` da microaplicação não são usados por Linux. Se surgir necessidade de WEB Linux, produzir proposta de staging gerado e dependências separadas; não copiar checkout nem manter segunda fonte editável.
- [x] Rever arquivos/ignores. **Aceite:** testes negativos demonstram fronteiras e nenhuma evidência afirma plataforma de produto validada. Commit não realizado: checkout sem baseline; revisão direta independente documentada.

### Task 3: Matriz de compatibilidade e seleção reproduzível

**Files:** criar `docs/desenvolvimento/homologacao/01-dependencias.md` e `dependencias.json`.

**Owner:** SOL/high; Gerente decide o que é material; sem código de produto. **Depends:** T1/2 para execução; pesquisa pode avançar com WSL BLOCKED.

**Interfaces:** `dependencias.json` contém `schema_version: 1`, `entries[]` com `capability`, `candidate`, `version`, `official_source`, `checked_at`, `license`, `platforms`, `decision` (`candidate|selected|rejected|blocked`), `reason`, `proof_task`. Versão não consultada não recebe valor inventado; permanece entrada bloqueada com motivo, impedindo uso como selecionada.

- [x] Conferir documentação oficial/Context7 da stack WEB e toolchains existentes; registrar requisitos de PHP/extensões/Node, integração Inertia/FlyonUI e compatibilidade Windows. A discrepância Context7/Inertia 2 foi verificada contra a página oficial Laravel 13, preservando Inertia 3 sem downgrade. Não foi adotado starter visual concorrente nem instalado bloco de extras FlyonUI.
- [x] Comparar opções para HTTP/OpenAPI, gRPC/Protobuf/mTLS, PostgreSQL/migrations, SQLite, NATS, S3, hash/MFA, cifra, NTS e geração de `.deb`/`.msi`/OCI, registrando versões/fonte/licença/plataformas quando confirmadas e bloqueios quando não.
- [x] Resolver candidatos T4 em manifest temporário sob `.local/homologacao/windows`, com `CARGO_HOME` privado: a execução final gerou lock descartável com 108 dependências do registry e um pacote local de prova. Nenhum pacote foi selecionado para o produto; licenças transitivas, API/build e targets permanecem para os respectivos gates.
- [x] Comparar runtime OCI e candidatos de armazenamento com os contratos. Podman 6.1.0 agora foi iniciado e respondeu no runtime WSL rootless após autorização do usuário; nenhum serviço subiu. Docker CLI ausente. S3/compatível é opcional por DEC-044; MinIO/Garage/SeaweedFS não foram selecionados nem fixados para o produto. PostgreSQL/NATS permanecem aprovados.
- [x] Avaliar NTS: `ntpd-rs` é apenas candidato; faltam API reutilizável, persistência segura do material e fonte local independente. NTS permanece bloqueado para T7; NTP sem autenticação e protocolo/criptografia próprios foram rejeitados como equivalentes.
- [x] Fazer dry-run de resolução, examinar comandos e registrar histórico: tentativa sandbox DNS falhou; uma invocação escalonada teve erro de quoting e atualizou o índice Cargo do usuário ao gerar lock local; correção final resolveu em CARGO_HOME privado. Não houve atualização de ferramentas ou PATH persistente.
- [x] Revisar rastreabilidade das 29 entradas para T4/5/6/7/8; 12 links Docs.rs agora fixam versões declaradas. **Aceite:** candidatos/bloqueios, fontes, licenças e limitações estão explícitos. Revisão independente LUNA/high aprovou. Commit não realizado: checkout sem baseline.

### Task 4: Prova Rust de contratos e transporte autenticado

**Files:** criar crate e protocolo mínimos em `Tarantula-SERVER/provas/compatibilidade/`, `tests/transporte.rs`, fixtures públicas e relatório `02-transporte.md`. Não criar domínio/API administrativa de produto.

**Owner:** TERRA/high para código geral; LUNA/high testes; SOL/high revisão, conforme DEC-043. Para esta execução, com autorização explícita do usuário após indisponibilidade de LUNA, SOL/high codificou temporariamente; ASTRA/medium fez a revisão independente final. **Depends:** T2/3; Linux depende de T1 PASS.

**Interfaces de prova:** `ProbeEnvelope { organization_id: String, request_id: String, payload: Vec<u8> }`; `ProbeAck { request_id: String, payload_hash: String }`; RPC bidirecional `Probe.Exchange(stream ProbeEnvelope) returns (stream ProbeAck)`; HTTP `POST /probe/echo` com a mesma semântica. `async fn start_probe(config: ProbeConfig) -> Result<ProbeHandle, ProbeError>`; `ProbeConfig` contém `http_addr: SocketAddr`, `grpc_addr: SocketAddr`, `ca_path: PathBuf`, `cert_path: PathBuf`, `key_path: PathBuf`, `allowed_organization: String`, `max_payload_bytes: usize`. `async fn ProbeHandle::shutdown(self) -> Result<(), ProbeError>` encerra somente seus processos/recursos. `ProbeError` distingue configuração, transporte e persistência, sem segredos na apresentação. Representações HTTP/Protobuf convergem no mesmo envelope de prova.

- [x] Escrever e executar testes de transporte incluindo mTLS válido/inválido, certificado expirado, organização divergente, reconexão, payload excessivo, digest SHA-256 e liberação de portas; todos os asserts passaram em Windows e Ubuntu WSL.
- [x] Gerar CA/certificados exclusivamente de laboratório sob runtime privado ignorado; endurecer gerador com validação de caminho resolvido e testes para destino indevido, colisão de prefixo e symlink; nenhuma CA instalada no sistema/browser.
- [x] Implementar o menor servidor/cliente Rust da prova com limites explícitos; endpoints loopback e sem shell/ativos reais.
- [x] Executar testes Rust do manifest em Windows e Ubuntu WSL: 9/9 em cada ambiente; formatter e Clippy com warnings negados passaram.
- [x] Executar a mesma crate em Ubuntu WSL com target Linux próprio; os testes passaram nativamente nesse ambiente.
- [x] Encerrar recursos da prova e validar relatório via T2 nos dois ambientes; registrar comandos, hashes, assertions, limitações e logs em `02-transporte.md`.
- [x] Revisão independente ASTRA/medium **Approved**, sem bloqueios materiais. Ressalva: o RED focal do gerador não possui log persistido; não afirmar comprovação independente desse RED. Sem commit porque o checkout não possui baseline. **Aceite restrito:** prova mínima exercitada nos dois SOs auxiliares; não implica produto, servidor-alvo, enrollment ou tenancy homologados.

### Task 5: Prova de persistência, eventos e artefatos

**Files:** criar `infra/compose.prova.yaml` para PostgreSQL/NATS, `infra/.env.example`, `tests/persistencia.rs`, fixtures SQL/artefatos sob a crate de prova e `03-persistencia.md`. O diretório de artefatos persistentes usa volume local isolado do SERVER; S3 não é requisito da prova padrão (DEC-044). Modificar `Tarantula-SERVER/provas/compatibilidade/src/lib.rs` para os adaptadores e `Tarantula-SERVER/provas/compatibilidade/Cargo.toml` e `Cargo.lock` somente conforme dependências selecionadas para a prova.

**Owner:** SOL/high para código e testes desta Task 5, por autorização expressa do usuário em 14/10/2026 após indisponibilidade de TERRA e limite de LUNA; ASTRA/medium fará a revisão independente depois da implementação. Esta substituição vale para T5 e não altera a regra padrão de papéis. Coordenador registra a transferência dos três arquivos compartilhados de T4 para T5 antes da edição, com o escritor de T4 encerrado. **Depends:** T2/3/4 e Linux operacional para infraestrutura selecionada.

**Interfaces:** prova `PersistedRecord { organization_id: String, event_id: String, object_hash: String }`; `StorageConfig` contém `database_url: String`, `nats_url: String`, `artifact_root: PathBuf`, `sqlite_path: PathBuf`, recebidos do runtime privado e nunca impressos com segredos. Funções assíncronas `persist_with_outbox(config: &StorageConfig, record: &PersistedRecord) -> Result<(), ProbeError>`, `consume_once(config: &StorageConfig, record: &PersistedRecord) -> Result<u64, ProbeError>` (retorna contagem de efeitos desse evento) e `finalize_object(config: &StorageConfig, record: &PersistedRecord, path: &Path) -> Result<bool, ProbeError>` (true somente após arquivo completo e referência confirmada). São adaptadores de laboratório, não repositories de produto. Recursos possuem prefixo `tarantula-ond00` e endpoints sanitizados são registrados no relatório. A prova não conecta Git: ele é apenas exportação opcional e não substitui a cópia canônica local (DEC-037/044).

- [x] Configurar PostgreSQL 18.6 e NATS Server 2.15.1 JetStream isolados no Podman autorizado, com imagens linux/amd64 e manifest digests registrados, volumes/credenciais sintéticos exclusivos e portas `127.0.0.1:15432`/`:14222`; volume separado para artefatos locais. Readiness/versão PostgreSQL e CONNECT/PING/PONG NATS confirmados; logs mostram JetStream ativo. Não reutilizar banco Laragon/global. Não subir imagem de S3: integração S3 é opcional e não bloqueia o padrão local.
- [x] Fixar limites globais explícitos no JetStream de laboratório (64 MiB memória / 2 GiB armazenamento) após constatar que a configuração dinâmica refletia capacidade do host WSL; logs após reinício confirmam os tetos.
- [x] Configurar limites de mensagens/bytes e a política de retenção do stream usado nos testes; validar que backpressure/limites não descartem resultados silenciosamente. Os tetos globais do laboratório não são benchmark nem política aprovada de produção.
- [x] Escrever testes `rls_missing_context_denies`, `rls_reused_connection_does_not_leak`, `cross_org_fk_is_rejected`, `outbox_survives_publish_failure`, `lost_ack_has_one_logical_effect`, `partial_object_is_not_confirmed`, `sqlite_committed_record_survives_process_kill` e `disk_full_preserves_pending_record`, além dos negativos de redirecionamento organizacional.
- [x] Executar testes com controle negativo; onze mutantes isolados confirmaram que cada asserção T5 detecta seu defeito-alvo. Adaptadores mínimos, schema de prova e organizações fictícias permanecem delimitados à crate descartável. A rodada aceita de 19/10 sucedeu uma tentativa inválida por mtime preservado, arquivada como diagnóstico sem valor de aceite.
- [x] Arquivar recibos individuais GREEN/RED para os onze cenários. A rodada aceita compilou cada snapshot/mutante, guardou fontes e executável com SHA-256 e passou auditoria local de 23/23 recibos T2 e 115/115 artefatos; a suíte correta posterior passou 14/14. Índice privado: `.local/homologacao/t5/negative_controls/index.json` (SHA-256 `df4a80b9c6fa093714085fa4719f371ab029be69ca74b4e6e4a22361f2669ebe`). Limite: controles negativos repetidos apenas em Windows 11 Pro; T5 ainda não tem commit separado.
- [x] Rodar a suíte da prova em Windows e Linux: T5 14/14, T4 9/9 e unitário 1/1 nos dois ambientes; Windows fmt e Clippy passaram. Clippy não está instalado no toolchain WSL privado.
- [x] Revalidar em Windows em 16/10 após retomar explicitamente os dois serviços T5 e gerar certificados T4 sintéticos atuais: unitário 1/1, confiança 11/11, persistência 14/14, TOTP 6/6, transporte 9/9; `cargo test --offline -- --test-threads=1` exit 0. A primeira repetição usou certificados expirados e não é contada como falha funcional.
- [x] Injetar falhas apenas em processos/volumes do laboratório. Disco cheio usa limite SQLite na prova, sem encher o disco do usuário; resultados não sincronizados permanecem preservados.
- [x] Conferir escrita/leitura, integridade, finalização atômica, processo gravador encerrado e recuperação por novo processo; registrar limites do filesystem de laboratório sem inferir durabilidade de produção, replicação ou HA.
- [x] Encerrar somente os serviços do laboratório criados para T5, preservando evidência. Após a rechecagem de 16/10, `podman ps` confirmou nenhum contêiner em execução; a máquina `podman-machine-default` voltou ao estado parado. Volumes `tarantula-ond00-pgdata`, `tarantula-ond00-natsdata` e `tarantula-ond00-artifacts` foram preservados. Nenhum volume foi removido nem container de outro projeto foi alterado.
- [x] Revisão independente ASTRA/medium aprovou fontes, testes, infraestrutura e relatório sem achados remanescentes. **Aceite da prova:** invariantes mínimos observados; não declarar outbox/spool/backup do produto implementados.
- [ ] Criar commit separado da T5 depois de estabelecido um baseline rastreável; a árvore atual não tem commit-base e não deve ser incluída em um commit abrangente.

### Task 6: Prova WEB com Laragon, Inertia e FlyonUI

**Files:** criar microaplicação em `Tarantula-WEB/provas/compatibilidade-windows/`: `composer.json`, lock, `package.json`, lock, `routes/web.php`, `resources/js/app.ts`, `resources/js/Pages/Probe.vue`, `tests/Feature/ProbeTest.php`, `tests/e2e/probe.spec.ts`; relatório `04-web.md`.

**Owner:** TERRA/high para integração; se indisponível, LUNA/high conforme DEC-043; LUNA/high testes; SOL/high revisão; fidelidade conforme Impeccable/Taste sem trocar design. **Depends:** T2/3; pode avançar sem WSL.

**Interfaces:** rota local `GET /probe` produz view model tipado `{ organizationLabel: string, state: 'ready'|'unavailable' }`; página exercita navegação Inertia, um componente interativo FlyonUI, tema e fonte locais. Não realiza login, cadastro, descoberta ou chamada a equipamento.

- [x] Resolver uma microaplicação Laravel 13/Inertia 3/Vue 3/FlyonUI/TS/Tailwind 4 no diretório de prova, com versões T3. Usar PHP/Composer/Node confirmados do Laragon, sem substituir instalações nem criar site global Laragon.
- [x] Antes da página, escrever `ProbeTest` para view model e teste E2E que navega ida/volta repetidamente, exige uma única resposta por clique, fechamento do componente, foco recuperado e estado de erro legível. O RED funcional do 404 e do estado/elemento ausente foi registrado.
- [x] Implementar somente a rota/página/lifecycle mínimo; reutilizar tokens e marca local. As fontes Manrope/JetBrains Mono não existem nos assets locais, então a microprova usa fallback e a fidelidade tipográfica continua aberta. Não copiar mockup inteiro nem runtime da demonstração. Revisão encontrou uma limitação residual do FlyonUI 2.4.1: `destroy()` não desregistra todos os observadores globais de acessibilidade; cleanup completo permanece sem comprovação.
- [x] Executar no diretório de prova os testes PHP (`artisan test`: 4 testes/27 assertions, exit 0 com leitura escalada de `vendor/autoload.php`), `npm run typecheck` e `npm run build` (exit 0). O bundle compilou 569 módulos.
- [x] Executar a suíte E2E completa no Edge headless. O timeout original ocorreu pela política de loopback do sandbox; fora dele, os testes chegaram à aplicação. O alerta invisível era ocultado por `.error-message { display: none }` no CSS gerado pelo FlyonUI; a classe da prova foi renomeada para `.probe-error-message` e a assertion preservada. Um teste inicial encontrou fechamento intermitente via `data-overlay`; chamada à API pública `HSOverlay.close(true)` corrigiu o comportamento. Três testes passaram em duas execuções consecutivas.
- [x] Servir temporariamente em loopback com porta exclusiva e processo filho controlado. O processo PHP antigo da própria T6 (PID 57940) foi identificado e encerrado; a suíte iniciou/encerrou seu servidor temporário. Nenhuma ACL/firewall mudou e a porta 4175 ficou sem listener ao final.
- [x] Comparar componente renderizado em claro/escuro e viewport desktop/móvel com a região correspondente da referência; registrar cinco capturas e limitações em `04-web.md`. Marca, paleta, tipografia local Manrope/JetBrains Mono e região da microprova foram inspecionadas; a comparação não declara fidelidade do dashboard completo nem decide hospedagem de fontes no produto.
- [x] Encerrar só os processos PHP criados e revisar fontes/manifests/locks/relatório; `test-results/` e `playwright-report/` foram adicionados ao `.gitignore`. SOL/high revisou T6; permanece sem prova a remoção/retenção do `HSAccessibilityObserver` após remontagens. Nenhum commit: o checkout continua sem baseline rastreável. **Aceite permanece parcial:** E2E e capturas foram demonstrados; fidelidade tipográfica, lifecycle/acessibilidade completa e produto WEB não.

### Task 7: Prova de confiança temporal, chaves e recuperação

**Files:** criar `tests/confianca.rs`, fixtures públicas e `05-confianca.md`. Modificar `Tarantula-SERVER/provas/compatibilidade/src/lib.rs` para suporte mínimo de confiança e `Tarantula-SERVER/provas/compatibilidade/Cargo.toml` e `Cargo.lock` somente conforme dependências selecionadas em T3. Não editar serviços de hora/certificados do host.

**Owner:** TERRA/high para código; se indisponível, LUNA/high conforme DEC-043; SOL/high revisão de segurança; LUNA/high execução. Coordenador registra a transferência dos três arquivos compartilhados de T5 para T7 antes da edição, com o escritor de T5 encerrado. **Depends:** T3/4/5, Linux operacional e fonte temporal de laboratório disponível/autorizada.

**Interfaces de prova:** `TimeEvidence { earliest_utc_ms: i64, latest_utc_ms: i64, boot_id: String }`; `Validity { not_before_utc_ms: i64, expires_at_utc_ms: i64 }`; enum `ValidityDecision { Valid, Expired, NotYetValid, TimeUntrusted }`; `evaluate_validity(evidence: Option<&TimeEvidence>, validity: &Validity) -> ValidityDecision`. Intervalo válido exige `earliest >= not_before` e `latest < expires_at`; `earliest >= expires_at` prova Expired, `latest < not_before` prova NotYetValid. Intervalo sobrepondo limite, invertido, sem evidência ou autorização com intervalo inválido retorna TimeUntrusted. O adaptador descarta âncora de outro boot antes de chamar a função; evidência real vem de resposta autenticada nova, não de simples leitura do relógio do SO.

- [x] Escrever testes `missing_evidence_is_untrusted`, `interval_crossing_expiry_is_untrusted`, `proven_expiry_is_expired`, `new_boot_cannot_reuse_old_anchor`, `regressed_clock_does_not_extend_validity`, `external_vault_failure_does_not_create_local_copy`. Usar valores sintéticos apenas como vetores, sem TTL padrão de produto. A suíte focal contém ainda negativos para boot vazio, intervalos inválidos e regressão após expiração.
- [x] Implementar avaliação mínima e executar testes antes/depois; esperado: nenhum cenário concede validade por falta de prova. Usar relógio injetado da prova, sem alterar hora Windows/WSL. Revalidação Windows em 16/10: 11/11 testes `confianca`, 6/6 `totp_compatibilidade` e `cargo fmt --check` passaram. Clippy não completou: `protoc-bin-vendored` falhou ao iniciar `protoc.exe` com erro Windows 623; isso não é falha atribuída ao avaliador.
- [x] Provar separadamente a guarda anti-replay TOTP com SQLite descartável: passo atual aceito uma vez por organização/identidade, repetido/antigo recusado, passo seguinte aceito e chamadas concorrentes serializadas. GREEN 9/9; controle negativo sem guarda compilou e falhou nas três assertions esperadas. ASTRA/medium conferiu os 20 hashes e aprovou o lote. Limite: reabrir conexão no mesmo processo não demonstra restart/reboot nem persistência central; isso não fecha DEC-036.
- [ ] Estabelecer NTS com fonte isolada independente do processo SERVER de prova, persistir material protegido, encerrar/reabrir cliente e exigir resposta autenticada nova. Rotacionar cookies/chaves da **fonte de prova**, testar material não aceito e necessidade de negociação com certificado cuja validade não pode ser comprovada; esperado: bloqueio, nunca desligar verificação.
- [x] Revalidar rotação básica da PKI da fonte NTS sintética em 20/10: renovar CA/servidor no container, verificar cadeia com OpenSSL, obter amostra Chrony 4.3 via `-x -Q` com CA correta e recusar CA independente (`issuer is unknown`); manter relógio intacto e parar containers/máquina ao final. Evidência e limites em `05-confianca.md`. Isso não cumpre o item acima nem valida `rkik-nts`/Windows.
- [ ] Executar a biblioteca cliente selecionada em T3 em Windows e Linux. Se não houver candidato que satisfaça bootstrap/persistência, registrar FAIL/BLOCKED e proposta ao responsável; não criar criptografia própria, aceitar NTP simples ou reduzir DEC-036.
- [ ] Provar abertura de segredo sintético sob a identidade da prova após reinício do processo, com chaves organizacionais distintas; cópia de backup sem chave não abre conteúdo. Não incluir chave privada ou segredo no relatório/fixture versionado.
- [ ] Registrar explicitamente que reinício de processo e clock injetado não certificam reboot completo, restauração de máquina, resistência a administrador do host ou 30 dias. Ensaios completos ficam OND-04/07 com ambiente dedicado autorizado, sem reiniciar globalmente WSL.
- [ ] Revisar/commitar somente código/fixtures públicos/relatório. **Aceite:** mecanismo temporal candidato demonstrado ou bloqueio explícito; nenhuma continuação com validade desconhecida é aceita como resultado satisfatório.

### Task 8: Empacotamento de prova, revisão e decisão de passagem

**Files:** criar `docs/desenvolvimento/homologacao/06-conclusao.md`; protótipos de metadata de pacotes em `Tarantula-SERVER/provas/compatibilidade/packaging/`; atualizações de fontes/decisões/IA são propostas ao coordenador.

**Owner:** SOL/high revisa/consolida, LUNA/high confere artefatos; Gerente apresenta escolhas materiais. Código geral adicional exige papel autorizado. **Depends:** T1–7; consolidar parcial é permitido, concluir OND-00 integral não.

**Interfaces:** matriz final `capacidade | plataforma auxiliar | versão/artefato/hash | status | prova | limitação | próxima onda`; lista de escolhas materiais e bloqueios com responsável/condição de liberação. Não inventar prazo para ambiente indisponível.

- [x] Gerar e inspecionar prova mínima `.deb` com `cargo-deb` 3.8.0/MIT e OCI local com Podman 6.1.0; extrair/executar o binário da prova sem instalar no host; executar OCI como usuário não-root com rede, escrita e capabilities desativadas. Evidência e recibo T2 estão em `.local/homologacao/t8/`; hashes foram recalculados. Isso não seleciona ferramentas ou base para o produto.
- [x] Gerar MSI sintético com WiX CLI 7.0.0 oficial, usando `-acceptEula wix7` apenas no comando e `-arch x64`; foi extraído sem instalar WiX no host. OSMF foi aceito para esta prova descartável; não seleciona ferramenta para o produto. ICE validation foi tentada, mas WIX0217 confirmou serviço Windows Installer inacessível; não houve instalação; assinatura do binário WiX não verificada.
- [x] Inspecionar metadados da prova sintética: arquitetura amd64/linux, caminho separado do executável e documentação, modo `0755`, usuário OCI `65532:65532`, ausência de segredo e execução restrita. Identidade de serviço, instalação, upgrade, remoção e preservação de dados do produto continuam sem prova; execução/upgrade em SOs-alvo fica em laboratório dedicado da OND-06/07.
- [x] Validar relatórios T1–7 via auxiliar T2 e revisão humana: conferir evidências, hashes e assertions funcionais dentro do escopo. T4 Windows/Linux, T5 Windows/Linux e T7 passaram T2; hashes dos artefatos Linux T4/T5 conferem. T6 executou `artisan test` 5 testes/35 assertions, typecheck/build e E2E 4/4; seu recibo PASS passou T2 e os 17 hashes foram recalculados, com aprovação independente SOL/high cobrindo os dois sentidos Inertia com overlay aberto. T1/T3 preservam recibos históricos BLOCKED; as execuções renovadas de 19/10 têm recibos próprios PASS para inventário Windows, gate Ubuntu WSL/ext4 e resolução T3 offline (108 dependências registry + pacote local, cinco pins e 15 módulos PHP). As tentativas sandbox/aprovada passaram T2 6/6, hashes 148/148 e conferência de exit-code files 44/44. Fontes externas/licenças não foram reconsultadas e nenhum candidato foi promovido. T7 recebeu revisão ASTRA/medium da prova de replay TOTP: 20/20 hashes conferidos, GREEN 9/9 e RED complementar confirmado; a suíte completa continua BLOCKED por seis erros PostgreSQL/10013, uma conexão NATS sem causa exposta e duas criações de junction negadas. T8 recebeu revalidação T2, 20/20 hashes e verificação WiX. T5 possui 11 pares GREEN/RED individuais, 23 recibos T2, 115 hashes e suíte focal 14/14; ASTRA/medium aprovou a revisão, restrita ao Windows 11 Pro. OND-00 continua parcial por T7/DEC-036 e limites de matriz/licenciamento registrados; essa revisão não valida produto.
- [x] Executar as verificações de integridade disponíveis, conferir ignores e procurar material privado nos arquivos abrangidos. `rtk git diff --check` retornou exit 0, embora não cubra os arquivos untracked; scanner separado não encontrou whitespace final nem marcadores PEM nos 33 arquivos examinados. `git check-ignore` confirmou runtime privado para recibos e chaves sintéticas. O checkout permanece sem baseline rastreável; portanto, revisão e commit só podem abranger arquivos identificados manualmente e não são declarados realizados. A conferência não equivale a auditoria geral de credenciais.
- [x] Consolidar evidência e estado dos candidatos/rejeitados em `dependencias.json`: 34 entradas (22 candidate, 11 blocked, 1 rejected), com T5 Windows/WSL, T6 TypeScript/typecheck e T8 atualizados sem converter provas em seleção de produto. Decisões materiais e aprovação de biblioteca para produto continuam com o responsável.
- [x] Preparar OND-01 e OND-02 com contratos conhecidos e gaps reais. Os planos estão registrados em `docs/superpowers/plans/2026-10-15-01-identidade-web-cadastro.md` e `docs/superpowers/plans/2026-10-15-02-sessao-persistencia-agent.md`; o usuário os aprovou em 15/10 para execução condicionada, liberando tarefas independentes dos gates. Isso não fecha OND-00 nem libera tarefas dependentes.
- [x] Consolidar e revisar entregáveis próprios e entregar o relatório parcial ao coordenador. **Aceite:** gate T8 reproduzível e limites explícitos, sem código funcional de produto, publicação, alteração em ativos ou alegação de homologação final. Não foi criado commit porque o checkout não tem baseline rastreável.

## Autorrevisão e cobertura

| Verificação | Resultado do planejamento |
|---|---|
| Cobertura da etapa | T1/2 ambiente e fronteiras; T3 versões; T4 contratos/transporte; T5 persistência; T6 WEB; T7 tempo/cofres; T8 pacotes/gate. Capacidades de produto ficam nas ondas do plano mestre |
| Etapas verificáveis | Cada tarefa identifica arquivos, proprietário, interface, comando/asserção e critério; dependências desconhecidas são saída explícita de T3 antes do uso, não versões inventadas |
| Tipos/contratos | Estados de relatório e contrato Python são definidos em T2; T4 define envelope; T5 persistência; T7 validade. Nenhum tipo de produto é imposto por prova |
| Review Focus | Os cinco riscos possuem testes/asserções nas tarefas atribuídas, incluindo recusa de plataforma validada nesta etapa |
| Fronteiras de SO | Fonte única, targets/caches separados, WEB Windows-only, WSL Linux rotulado; ausência de WSL não produz evidência substituta |
| Aprovações/modelos | Gate do plano preservado; TERRA indisponível não é substituído; correções globais de WSL e escolhas materiais exigem decisão específica |
| Proporção | Oito tarefas de laboratório, sem implementar domínio ou copiar arquitetura; ensaio real de 30 dias e homologação integral ficam nas ondas pertinentes |

Próximo ato autorizado agora é a revisão humana deste documento. Após aprovação, conferir modelos/ambiente e iniciar T1 conforme a delegação já autorizada por DEC-032. Aprovação de OND-00 não aprova automaticamente planos de produto posteriores.
