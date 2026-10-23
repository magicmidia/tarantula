# Prova de persistência e isolamento — T5 / OND-00

**Estado:** a execução histórica de 14/10 passou em Windows 11 Pro x86_64 e Ubuntu 26.04 LTS x86_64 no WSL2, com revisão independente ASTRA/medium. A rechecagem de 16/10 teve duas tentativas iniciais incompletas: com os serviços parados, `persistencia` passou 5/14 e nove testes falharam por indisponibilidade do PostgreSQL/NATS; após iniciar os serviços, `persistencia` passou 14/14, mas sete testes de transporte falharam antes das assertions porque os certificados sintéticos estavam expirados. Depois de confirmar readiness e gerar certificados novos no runtime privado ignorado, a suíte completa passou: unitário 1/1, confiança 11/11, persistência 14/14, TOTP 6/6, transporte 9/9 e doctests 0. Os dois contêineres foram parados, a máquina Podman voltou ao estado parado e os volumes de evidência permanecem preservados. A rechecagem Windows não substitui os recibos históricos nem homologa Windows Server ou Ubuntu Server; a crate descartável não implementa persistência do produto.

## Ambiente e desenho exercitado

PostgreSQL 18.6 e NATS Server 2.15.1 JetStream foram aprovados somente para este laboratório. Na rechecagem, os contêineres Podman `tarantula-ond00-postgres` e `tarantula-ond00-nats` publicaram apenas em 127.0.0.1:15432 e 127.0.0.1:14222; PostgreSQL respondeu `accepting connections`, e ambos foram parados após os testes. JetStream tinha limites globais de 64 MiB de memória e 2 GiB de arquivo. Os manifest digests linux/amd64 constam na [matriz de dependências](dependencias.json). Credenciais sintéticas e configuração estão no arquivo privado .local/homologacao/t5/services.json, ignorado pelo Git; seus valores não aparecem neste relatório, fontes ou recibos. Certificados mTLS da repetição foram gerados em `.local/homologacao/windows/t4-certs-ond00-recheck`, também ignorado; não foram instalados no sistema.

O armazenamento canônico padrão ensaiado é um diretório persistente local do SERVER (DEC-044). Cada teste de artefato usa uma raiz exclusiva sob `.local/homologacao/t5/test-runs` no Windows ou `/home/netadmin/.local/share/tarantula-homologacao/t5/test-runs` em ext4 no WSL. S3 não foi conectado e Git não participa. A receita infra/compose.prova.yaml e os exemplos .env.example/nats.conf.example não foram usados para iniciar os contêineres atuais.

A crate de T4 ganhou adaptadores de laboratório com sqlx 0.9.0, async-nats 0.50.0 e rusqlite 0.40.2 com SQLite bundled. Cargo.lock fixa apenas a prova. infra/schema.prova.sql cria tabelas sob tarantula_ond00, papel sem BYPASSRLS, RLS forçada e FK composta (organization_id,event_id). Cada operação de dados usa transação com SET LOCAL ROLE e contexto organizacional local; a conexão reutilizada retorna sem contexto. O usuário de conexão do laboratório ainda tem privilégio administrativo para instalar o schema. Portanto, esta prova não demonstra o runtime de produção com uma credencial de login própria sem bypass.

O stream principal usa retenção Limits, armazenamento File, DiscardNew, máximo de 1.000 mensagens, 1 MiB e 2.048 bytes por mensagem, sem expiração `max_age`. O adaptador confere a configuração obtida do servidor antes de publicar; um teste unitário rejeita uma configuração existente com `max_age` de um segundo. Um stream separado e exclusivo da prova de limite aceita uma mensagem, recusa a segunda e preserva a primeira. Esses números são parâmetros de laboratório, não padrões aprovados do produto. Os testes de redelivery e de limite criam streams sintéticos próprios; nenhum stream ou volume foi excluído.

## Resultados

| Cenário | Asserção real | Windows | WSL2 |
|---|---|---|---|
| rls_missing_context_denies | Registro existente como controle; papel sujeito a RLS sem contexto vê zero linhas | PASS | PASS |
| rls_reused_connection_does_not_leak | Pool de uma conexão vê A na transação inicial, zero após reuso sem contexto e zero com contexto B | PASS | PASS |
| cross_org_fk_is_rejected | Filho B para evento existente apenas em A recebe SQLSTATE 23503 | PASS | PASS |
| outbox_survives_publish_failure | NATS indisponível após commit mantém registro e outbox com published=false; retry confirma a mesma linha | PASS | PASS |
| lost_ack_has_one_logical_effect | JetStream entrega novamente após ACK omitido; duas chamadas deixam um efeito durável | PASS | PASS |
| partial_object_is_not_confirmed | Raiz exclusiva sem objeto inicial; hash parcial não cria objeto ou referência; processo escritor sincroniza, renomeia, referencia e verifica o ramo de objeto já existente, termina; novo processo relê o hash | PASS | PASS |
| organization_symlink_to_another_org_is_rejected | Diretório de A redirecionado para B é recusado, sem objeto em B nem referência de A | PASS (junction) | PASS (symlink) |
| organization_symlink_outside_root_is_rejected | Diretório de A redirecionado para fora da raiz de artefatos é recusado, sem objeto ou referência | PASS (junction) | PASS (symlink) |
| sqlite_committed_record_survives_process_kill | Filho confirma transação com synchronous=FULL, sinaliza commit, é terminado; novo processo encontra a pendência | PASS | PASS |
| disk_full_preserves_pending_record | max_page_count na conexão de laboratório provoca SQLITE_FULL; pendência anterior permanece | PASS | PASS |
| jetstream_limit_refuses_new_without_dropping_pending | DiscardNew recusa a segunda publicação e mantém a primeira | PASS | PASS |

Três testes auxiliares entram na contagem da suíte: artifact_child_finalizes_then_exits, artifact_child_reads_after_writer e sqlite_child_commits_then_waits. Na execução normal sem variáveis de subprocesso, eles terminam imediatamente; os testes principais os iniciam como processos filhos com dados sintéticos e verificam seu resultado. O processo escritor do artefato termina antes do leitor começar. A prova demonstra recuperação por outro processo, não reboot integral da máquina ou volume. No Windows, a tentativa de criar symlink sem privilégio retornou Win32 1314; os dois negativos de redirecionamento usaram junction local. No WSL, ambos usaram symlink real. A verificação de metadados e identidade canônica reduz redirecionamento, mas não é uma prova contra troca concorrente do diretório entre a verificação e a gravação.

Os testes foram escritos antes dos adaptadores. A primeira compilação parou por DNS do sandbox ao buscar crates; a resolução delimitada no cache Cargo privado permitiu compilar. Com stubs que retornavam “not implemented”, uma execução RED fora do sandbox confirmou a falha funcional de rls_missing_context_denies após conectar ao PostgreSQL. A primeira execução RED da suíte inteira registrou 8 falhas e 1 auxiliar PASS, mas seis falhas PostgreSQL ocorreram antes das asserções por bloqueio de socket Windows 10013 no sandbox. Não são alegadas como RED funcional individual. Na correção pós-revisão, o negativo cross-org produziu RED funcional no Windows após criar junction; antes disso, criação de symlink falhou com Win32 1314 e uma primeira tentativa de junction falhou por sintaxe, ambas antes da asserção. As asserções finais contêm controles positivos, falhas injetadas e retry; o RED individual dos demais casos não foi arquivado como recibo T2.

Em 19/10, uma rodada separada preencheu essa lacuna histórica: os onze cenários T5 receberam um baseline GREEN e um mutante RED funcional, cada um com recibo individual T2. A rodada usou cópia congelada da crate em `.local/homologacao/t5/negative_controls/`, target próprio e schemas/papéis sintéticos exclusivos por mutante. As três fontes originais (`src/lib.rs`, `tests/persistencia.rs`, `infra/schema.prova.sql`) mantiveram seus SHA-256. As tentativas anteriores ao ajuste do restaurador, que preservava mtime antigo e podia permitir reuso indevido do binário pelo Cargo, foram movidas para `diagnostics/pre_cache_fix/` e **não entram no aceite**. Na repetição aceita, cada log registra a compilação da crate; fontes e executável correspondentes foram arquivados imutavelmente com SHA-256.

| Asserção | Defeito deliberado detectado pelo RED |
|---|---|
| `rls_missing_context_denies` | Política de leitura de `records` aceita contexto ausente. |
| `rls_reused_connection_does_not_leak` | Primeiro contexto de organização é definido para a sessão e vaza no reuso. |
| `cross_org_fk_is_rejected` | FK de `child_refs` verifica apenas `event_id`. |
| `outbox_survives_publish_failure` | Publicação ocorre antes do commit de registro/outbox. |
| `lost_ack_has_one_logical_effect` | `effects` permite duas linhas para o mesmo evento. |
| `jetstream_limit_refuses_new_without_dropping_pending` | Stream usa `DiscardOld` e descarta pendência anterior. |
| `partial_object_is_not_confirmed` | Finalização ignora o SHA-256 dos bytes em staging. |
| `organization_symlink_to_another_org_is_rejected` | Verificações de redirecionamento do diretório organizacional são omitidas. |
| `organization_symlink_outside_root_is_rejected` | Mesmo defeito, com destino fora da raiz de artefatos. |
| `sqlite_committed_record_survives_process_kill` | Escrita retorna sucesso após rollback. |
| `disk_full_preserves_pending_record` | Limite de páginas SQLite é ignorado e nova escrita é aceita. |

O [índice privado](../../../.local/homologacao/t5/negative_controls/index.json) tem SHA-256 `df4a80b9c6fa093714085fa4719f371ab029be69ca74b4e6e4a22361f2669ebe` e aponta para os 22 recibos de pares GREEN/RED e o recibo da suíte correta. O último registrou Cargo exit 0 e `persistencia` 14/14 após todos os mutantes. A auditoria local passou: 23/23 recibos aceitos pelo validador T2, 115/115 artefatos e hashes conferidos, fontes arquivadas iguais ao snapshot/mutação esperados e nenhum valor das duas senhas sintéticas encontrado nos logs/JSON dos recibos. O T2 verifica formato e contenção de caminho; o script privado `audit.py` recalcula hashes e compara as fontes. Nos recibos RED, `status=PASS` significa que o *controle* detectou o defeito: o Cargo retornou 101 e esse código está registrado em `control.observed_cargo_exit_code`; o invocador só retorna 0 após conferir o nome do teste e a mensagem da asserção alvo. Não se contou falha de compilação, conexão ou setup como RED.

Esses controles negativos foram executados apenas em Windows 11 Pro, sobre serviços T5 nas portas locais já aprovadas. Não ampliam a validação para Ubuntu/Windows Server nem demonstram robustez contra todos os defeitos possíveis; os mutantes de RLS por reuso e política JetStream alteram a configuração exercitada pelo teste, enquanto os demais alteram biblioteca/schema da prova. Após a auditoria, apenas `tarantula-ond00-postgres` e `tarantula-ond00-nats` foram parados; `podman ps` ficou vazio e `podman-machine-default` voltou a `Running=false`, com volumes preservados. Nenhum controle desta lista ficou bloqueado.

| Ambiente auxiliar | Execução final |
|---|---|
| Windows 11 Pro x86_64; Rust/Cargo 1.97.1; cache/target privados | Rechecagem completa 16/10: exit 0; unitários 1/1, confiança 11/11, persistência 14/14, TOTP 6/6, transporte 9/9 e doctests 0, com `--test-threads=1` e certificados sintéticos renovados. `cargo fmt --check`: exit 0 histórico. `cargo clippy --all-targets --all-features -- -D warnings`: exit 0 na execução histórica delimitada fora do sandbox. |
| Ubuntu 26.04 LTS x86_64 no WSL2; Rust/Cargo 1.97.1; cache/target/SQLite em ext4 privado | Mesmo manifest e parâmetros: exit 0; persistência 14/14 (inclui dois symlinks, sem skips), transporte T4 9/9, unitários 1/1 e doctests 0. Clippy não está instalado no toolchain Linux privado; não foi executado nesse ambiente. |

Clippy Windows dentro do sandbox falhou antes da análise porque protoc.exe vendorizado recebeu erro Windows 623, já observado em T4. A execução delimitada fora dele passou com -D warnings. O WSL emitiu aviso de sessão systemd ao iniciar, mas testes e recibo terminaram com exit 0.

### Comandos reproduzíveis

Com serviços T5 ativos e arquivos privados existentes, executar na raiz do repositório, PowerShell:

    rtk proxy C:\laragon\bin\python\python-3.13\python.exe -X utf8 Tarantula-SERVER\provas\compatibilidade\tools\generate_test_certs.py --openssl C:\laragon\bin\git\mingw64\bin\openssl.exe --output C:\Repositórios\Tarantula\.local\homologacao\windows\t4-certs-ond00-recheck
    rtk proxy powershell -NoProfile -Command '$env:CARGO_TARGET_DIR="C:\Repositórios\Tarantula\.local\homologacao\windows\target"; $env:TARANTULA_T4_CERT_DIR="C:\Repositórios\Tarantula\.local\homologacao\windows\t4-certs-ond00-recheck"; $env:TARANTULA_T5_RUNTIME_ROOT="C:\Repositórios\Tarantula\.local\homologacao\t5"; $env:TARANTULA_T5_SERVICES_JSON="C:\Repositórios\Tarantula\.local\homologacao\t5\services.json"; & "C:\Users\strik\.cargo\bin\cargo.exe" test --offline --manifest-path "Tarantula-SERVER\provas\compatibilidade\Cargo.toml" -- --test-threads=1'
    rtk proxy powershell -NoProfile -Command '$env:CARGO_HOME="C:\Repositórios\Tarantula\.local\homologacao\windows\cargo-home"; & "C:\Users\strik\.cargo\bin\cargo.exe" fmt --manifest-path "Tarantula-SERVER\provas\compatibilidade\Cargo.toml" -- --check'
    rtk proxy powershell -NoProfile -Command '$env:CARGO_HOME="C:\Repositórios\Tarantula\.local\homologacao\windows\cargo-home"; $env:CARGO_TARGET_DIR="C:\Repositórios\Tarantula\.local\homologacao\windows\target"; & "C:\Users\strik\.cargo\bin\cargo.exe" clippy --manifest-path "Tarantula-SERVER\provas\compatibilidade\Cargo.toml" --all-targets --all-features -- -D warnings'

Ubuntu WSL, com target e dados locais em ext4:

    rtk proxy C:\Windows\System32\wsl.exe -d Ubuntu --exec bash -lc 'env CARGO_HOME=/home/netadmin/.local/share/tarantula-homologacao/cargo-home RUSTUP_HOME=/home/netadmin/.local/share/tarantula-homologacao/rustup-home CARGO_TARGET_DIR=/home/netadmin/.local/share/tarantula-homologacao/target TARANTULA_T4_CERT_DIR=/home/netadmin/.local/share/tarantula-homologacao/t4-certs-validated TARANTULA_T5_RUNTIME_ROOT=/home/netadmin/.local/share/tarantula-homologacao/t5 TARANTULA_T5_SERVICES_JSON=/mnt/c/Repositórios/Tarantula/.local/homologacao/t5/services.json /home/netadmin/.local/share/tarantula-homologacao/cargo-home/bin/cargo test --manifest-path /mnt/c/Repositórios/Tarantula/Tarantula-SERVER/provas/compatibilidade/Cargo.toml -- --test-threads=1'

## Recibos privados e limites

| Log | SHA-256 | Evidência |
|---|---|---|
| .local/homologacao/t5/windows-final.log | c72654c9df2db61e570d6af50d548d5074133c0efd2b3477ac54b27bdaef0090 | Windows T5 14/14 + T4 9/9 + unitário 1/1 |
| /home/netadmin/.local/share/tarantula-homologacao/t5-linux-final.log | ee6b54addcda19aaed448f2cc76a5a8c6362b5474dd778ab1193851f9f811841 | Ubuntu WSL2 T5 14/14 + T4 9/9 + unitário 1/1 |

infra/make_t5_receipt.py gerou t5-windows-report.json no runtime privado Windows e t5-linux-report.json no runtime privado WSL. Ambos registraram PASS, 14/14 asserções (onze cenários T5, total T5, regressão T4 e unitário). O campo `commands[0].exit_code` veio de `windows-exit-code.txt` e `t5-linux-exit-code.txt`, respectivamente, gravados pelos invocadores após Cargo terminar, e foi 0 nos dois; não é inferido a partir do texto do log. O validador T2 docs/desenvolvimento/homologacao/validar_prova.py terminou com exit 0 nos dois ambientes. Ele confere esquema e contenção de caminho; não autentica o comando nem recalcula o hash. Uma conferência separada dos valores sintéticos de usuário/senha do arquivo privado encontrou zero ocorrências em seis arquivos selecionados de fonte, relatório, log e recibo Windows e em log/recibo WSL; isso não é auditoria completa de segredos.

Não houve ensaio de perda de energia, reboot integral de Windows/WSL/Podman, reinstalação, HA, réplica, carga com milhares de ativos, 30 dias offline, login de runtime de produção sem bypass, expurgo de órfãos após falha entre rename e commit, retenção prolongada ou backup/restauração. Falha após rename e antes do commit pode deixar arquivo órfão sem referência; a referência só é confirmada após commit. As garantias de durabilidade por plataforma e a política de limpeza pertencem às ondas de produto. Nenhum equipamento ou repositório Git real foi acessado, nenhum backend S3 foi iniciado e nenhum projeto Laragon/WSL alheio foi alterado.
