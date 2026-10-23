# Prova de contratos e transporte — T4

**Estado da prova:** PASS nos dois ambientes auxiliares da OND-00; revisão independente ASTRA/medium aprovada em 14/10/2026. A crate em `Tarantula-SERVER/provas/compatibilidade/` é descartável e não implementa o SERVER de produto. Não há evidência de homologação Ubuntu Server ou Windows Server.

## Contrato exercitado

- `ProbeEnvelope { organization_id, request_id, payload }` e `ProbeAck { request_id, payload_hash }` aparecem em `proto/prova.proto` para `Probe.Exchange(stream ProbeEnvelope) returns (stream ProbeAck)` e no HTTP `POST /probe/echo`.
- Ambos os caminhos respondem com o `request_id` recebido e SHA-256 minúsculo do payload. O vetor `hello` retorna `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824`. `ring` 0.17.14, já dependência transitiva do provider `tls-ring`, é dependência direta da prova para o digest. Isso não seleciona provider ou crate do produto.
- O gRPC exige mTLS com CA/certificados de laboratório. Cliente não confiável recebe alerta `UnknownCA`; certificado cliente expirado recebe `CertificateExpired`; CA errada no cliente causa `UnknownIssuer`. Organização distinta recebe `PermissionDenied`; payload de 1025 bytes, com limite configurado de 1024, recebe `ResourceExhausted`. HTTP retorna 403 e 413 nos mesmos dois casos de política de prova.
- Uma conexão gRPC nova com o mesmo `request_id` preserva o identificador e produz hash diferente para payload diferente. `shutdown()` termina os servidores de prova e os dois endereços podem ser novamente vinculados. Configuração de listener fora de loopback é recusada antes de abrir portas.
- `ProbeError` distingue configuração, transporte e persistência na interface; a prova T4 não possui escrita persistente, então a variante de persistência não foi disparada. As mensagens de erro do servidor não incluem chaves ou conteúdo de payload.

O HTTP da prova usa texto claro **somente em loopback**, imposto por `start_probe()` e por teste para as duas portas. Isso não é evidência de segurança da API administrativa: não há autenticação HTTP, sessão, segundo fator, autorização real, RLS nem vínculo organizacional persistido. A regra da organização é uma string de fixture, não controle de acesso do produto. A geração de certificado é local, sem enrollment, revogação, rotação ou CA de produção.

## TDD e execução

Primeiro os testes de transporte foram reforçados para conferir motivos exatos de recusa, vetor SHA-256, corpo JSON, reconexão e liberação de portas. A primeira tentativa Windows no sandbox falhou **antes de rodar testes**: `protoc-bin-vendored-win32` terminou com erro Windows 623 (`Realocação Inválida da DLL do Sistema`) e `aws-lc-sys` não concluiu a compilação MSVC. Esse erro de infraestrutura não foi contado como RED. `protoc.exe --version` no runtime privado também falhou no sandbox e retornou `libprotoc 31.1` numa execução delimitada fora dele. A prova passou a usar a feature experimental `tonic/tls-ring` em vez de `tls-aws-lc` para evitar o build C de `aws-lc-sys`; a escolha não altera a arquitetura aprovada nem seleciona provider de produto.

Com o build funcional, o teste `valid_mtls_roundtrip` falhou pelo comportamento esperado: hash atual `875d2e6a522e4e9c` em vez de SHA-256 de `hello` (exit 1, log `t4-red.log`). Após trocar `DefaultHasher` por `ring::digest::SHA256`, o mesmo teste passou (exit 0, log `t4-green.log`). A primeira suíte completa encontrou dois asserts demasiado estritos: tonic reporta falhas de certificados cliente como `Status::Unknown` com causa de transporte e alerta TLS, não como erro da chamada `connect()`. Os testes passaram a exigir `UnknownCA` ou `CertificateExpired` na causa; CA errada no cliente exige `UnknownIssuer` no erro de conexão. A suíte passou sem suprimir verificação de certificados.

A revisão ASTRA/medium encontrou uma falha no gerador de certificados: ele aceitava um caminho que contivesse as palavras `.local` e `homologacao`, mesmo fora dos runtimes aprovados. O RED focal `test_cli_rejects_unsafe_output_before_any_write` interceptou `Path.mkdir`: a versão anterior tentou criar `Tarantula-SERVER/provas/compatibilidade/.local/homologacao-backup` (exit 1), sem que o teste gravasse diretório ou chave. Os demais testes RED falharam pela ausência da nova função de validação. A correção resolve o caminho e verifica se uma das raízes aprovadas é ancestral real do destino; rejeita colisões de prefixo e symlinks que resolvam para fora. A validação ocorre antes de `mkdir` ou OpenSSL. Depois, 4 testes Python passaram no Windows (2 específicos de WSL ignorados) e 6 no WSL, inclusive escape por symlink; certificados sintéticos novos foram gerados nas raízes permitidas e as suítes Rust foram repetidas.

Revisão final independente ASTRA/medium: **Approved**, sem bloqueios materiais. O revisor confirmou contenção antes de qualquer escrita, rejeição do destino indevido e do escape por symlink, logs/hashes, testes Rust 9/9 em Windows e WSL, Python 4 aprovados + 2 skips no Windows e 6/6 no WSL, `fmt --check`, Clippy e validadores T2. Ressalva de rastreabilidade: o RED focal do gerador está descrito, mas seu log não foi arquivado e não é alegado como execução independentemente confirmada; o RED do digest tem log persistido. Aprovação cobre apenas esta prova auxiliar.

| Ambiente auxiliar | Ferramentas e isolamento | Resultado final |
|---|---|---|
| Windows 11 Pro do host, x86_64 | Rust/Cargo 1.97.1; OpenSSL 3.2.3; cache/target em `C:\Repositórios\Tarantula\.local\homologacao\windows`; certificados em `t4-certs-validated` nessa raiz ignorada | Exit 0: Rust 9/9 testes de integração, 0 unitários, 0 doctests; Python 4/4 + 2 skips WSL; `cargo fmt --check`; Clippy `-D warnings`. |
| Ubuntu 26.04 LTS x86_64 em WSL2 | Rust/Cargo 1.97.1; OpenSSL 3.5.5; fonte em `/mnt/c/Repositórios/Tarantula`; cache, toolchain, target e certificados em `/home/netadmin/.local/share/tarantula-homologacao` no ext4 privado | Exit 0: Rust 9/9 testes de integração, 0 unitários, 0 doctests; Python 6/6. |

Os blocos abaixo são reproduzíveis **a partir da raiz do repositório**, depois da preparação do toolchain Linux descrita em T1/abaixo. O teste Rust exige `TARANTULA_T4_CERT_DIR`; sem ela, os testes falham antes de exercitar o transporte. O validador T2 não verifica se um comando omitido no relatório realmente funcionou.

Windows PowerShell, com runtime privado e sem alterar variáveis globais:

```powershell
rtk proxy C:\laragon\bin\python\python-3.13\python.exe -X utf8 Tarantula-SERVER\provas\compatibilidade\tools\generate_test_certs.py --openssl C:\laragon\bin\git\mingw64\bin\openssl.exe --output C:\Repositórios\Tarantula\.local\homologacao\windows\t4-certs-validated
rtk proxy C:\laragon\bin\python\python-3.13\python.exe -X utf8 -m unittest discover -s Tarantula-SERVER\provas\compatibilidade\tools\tests -p test_generate_test_certs.py -v
rtk proxy powershell -NoProfile -Command '$env:CARGO_HOME="C:\Repositórios\Tarantula\.local\homologacao\windows\cargo-home"; $env:CARGO_TARGET_DIR="C:\Repositórios\Tarantula\.local\homologacao\windows\target"; $env:TARANTULA_T4_CERT_DIR="C:\Repositórios\Tarantula\.local\homologacao\windows\t4-certs-validated"; & "C:\Users\strik\.cargo\bin\cargo.exe" test --manifest-path "Tarantula-SERVER\provas\compatibilidade\Cargo.toml"'
rtk proxy powershell -NoProfile -Command '$env:CARGO_HOME="C:\Repositórios\Tarantula\.local\homologacao\windows\cargo-home"; & "C:\Users\strik\.cargo\bin\cargo.exe" fmt --manifest-path "Tarantula-SERVER\provas\compatibilidade\Cargo.toml" -- --check'
rtk proxy powershell -NoProfile -Command '$env:CARGO_HOME="C:\Repositórios\Tarantula\.local\homologacao\windows\cargo-home"; $env:CARGO_TARGET_DIR="C:\Repositórios\Tarantula\.local\homologacao\windows\target"; & "C:\Users\strik\.cargo\bin\cargo.exe" clippy --manifest-path "Tarantula-SERVER\provas\compatibilidade\Cargo.toml" --all-targets --all-features -- -D warnings'
```

WSL Ubuntu, com fonte montada e runtime ext4 privado:

```powershell
rtk proxy C:\Windows\System32\wsl.exe -d Ubuntu --exec python3 -X utf8 /mnt/c/Repositórios/Tarantula/Tarantula-SERVER/provas/compatibilidade/tools/generate_test_certs.py --openssl /usr/bin/openssl --output /home/netadmin/.local/share/tarantula-homologacao/t4-certs-validated
rtk proxy C:\Windows\System32\wsl.exe -d Ubuntu --exec python3 -X utf8 -m unittest discover -s /mnt/c/Repositórios/Tarantula/Tarantula-SERVER/provas/compatibilidade/tools/tests -p test_generate_test_certs.py -v
rtk proxy C:\Windows\System32\wsl.exe -d Ubuntu --exec bash -lc 'env CARGO_HOME=/home/netadmin/.local/share/tarantula-homologacao/cargo-home RUSTUP_HOME=/home/netadmin/.local/share/tarantula-homologacao/rustup-home CARGO_TARGET_DIR=/home/netadmin/.local/share/tarantula-homologacao/target TARANTULA_T4_CERT_DIR=/home/netadmin/.local/share/tarantula-homologacao/t4-certs-validated /home/netadmin/.local/share/tarantula-homologacao/cargo-home/bin/cargo test --manifest-path /mnt/c/Repositórios/Tarantula/Tarantula-SERVER/provas/compatibilidade/Cargo.toml'
```

No Linux não havia `cargo`, `rustc` nem `protoc` no PATH da distro. O `rustup-init` Linux x86_64 e seu `.sha256` foram baixados de `https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/`; `sha256sum -c` confirmou `dda7234360b7f578ca8b0ddcb80145646fa61a67c1720a5abc7051b35c9fcb71`. A instalação usou `--no-modify-path --profile minimal --default-toolchain 1.97.1`, com `CARGO_HOME` e `RUSTUP_HOME` privados, sem pacotes de sistema, perfil ou PATH global alterados. O `protoc` da crate vendorizada executou no build Linux. O download e checksum provêm do mesmo servidor; não representam auditoria independente da cadeia de distribuição.

O lock da prova registra `axum` 0.8.9, `tonic` 0.14.6, `prost` 0.14.4, `rustls` 0.23.43, `ring` 0.17.14 e `protoc-bin-vendored` 3.2.0. A API e as features utilizadas foram compiladas/testadas nos dois targets auxiliares. Metadados dos manifests locais consultados: axum/tonic/protoc-bin-vendored MIT, prost Apache-2.0 e ring `Apache-2.0 AND ISC`. Isso não substitui revisão jurídica ou de todas as dependências transitivas antes de escolha para o produto.

O gerador `tools/generate_test_certs.py` invoca OpenSSL apenas após validar descendência real do caminho resolvido sob `C:\Repositórios\Tarantula\.local\homologacao\windows` ou, no Linux, `/home/netadmin/.local/share/tarantula-homologacao`. O caminho sob `compatibilidade/.local/homologacao-backup` é rejeitado antes de criar diretório. Certificados/chaves/caches/targets/logs ficam fora do Git; `rtk git check-ignore -v` confirmou a regra `/.local/homologacao/` para chave privada e log Windows. O runtime WSL fica no home ext4, fora do repositório. Nenhuma CA foi instalada no SO/browser; nenhum endpoint externo ou ativo real foi acessado. A execução WSL inicial dentro do sandbox retornou `Wsl/E_ACCESSDENIED`; a prova foi feita fora do sandbox com comandos delimitados à distro Ubuntu e ao runtime privado.

## Evidências e limites

| Log no runtime privado | SHA-256 | Evidência |
|---|---|---|
| `windows/t4-red.log` | `5ebde53a2cee7f4d530af1b04a2793ff4ccda9678a95c98efd6a03df43309f84` | Falha funcional RED pelo digest anterior. |
| `windows/t4-full-v2.log` | `8ea9dc1493690ec9920be5ef2e139da734bd2dcf272d1e5d33df36eb8f4486ba` | Suíte final Windows 9/9 com certificados novos. |
| `windows/t4-clippy-v2.log` | `42742544e6620f4f618c30d6f2e328a453d0b8fda31c28aac801f35753890198` | Clippy sem avisos finais. |
| `windows/t4-path-tests-windows.log` | `a31e0677ae0bf11a854d788f322991665e3272ff1bd5d1fdf87901766302a196` | Testes de caminho 4 PASS + 2 skips WSL. |
| `/home/netadmin/.local/share/tarantula-homologacao/t4-full-v2.log` | `03a2dbeb0c36bee9fac4458ccacbf3f5a82e381090e5b71d5740ab8a32d4632c` | Suíte final WSL 9/9 com certificados novos. |
| `/home/netadmin/.local/share/tarantula-homologacao/t4-path-tests-linux.log` | `13f54ebd8a5fb04596588a15457c8067305eb0110ce345e88c260ae080d88e4b` | Testes de caminho WSL 6 PASS. |

Os relatórios JSON privados `windows/t4-windows-report.json` e `windows/t4-linux-report.json` passaram pelo validador T2 em Python Windows 3.13 e Python Ubuntu 3.14.4, respectivamente, ambos com exit 0. O primeiro usou `--runtime-root C:\Repositórios\Tarantula\.local\homologacao\windows`; o segundo usou `--runtime-root /home/netadmin/.local/share/tarantula-homologacao`. O auxiliar verificou esquema e contenção dos caminhos declarados; os hashes da tabela foram calculados separadamente com Python `hashlib.sha256` no Windows e `sha256sum` no Linux. Uma leitura independente comparou todos os arquivos aos SHA-256 dos JSONs e retornou `True` nos dois ambientes. O validador não atesta autenticidade dos comandos ou asserts.

Comandos de validação dos recibos T2, a partir da raiz do repositório:

```powershell
rtk proxy C:\laragon\bin\python\python-3.13\python.exe -X utf8 docs\desenvolvimento\homologacao\validar_prova.py --report C:\Repositórios\Tarantula\.local\homologacao\windows\t4-windows-report.json --repo-root C:\Repositórios\Tarantula --runtime-root C:\Repositórios\Tarantula\.local\homologacao\windows
rtk proxy C:\Windows\System32\wsl.exe -d Ubuntu --exec python3 -X utf8 /mnt/c/Repositórios/Tarantula/docs/desenvolvimento/homologacao/validar_prova.py --report /mnt/c/Repositórios/Tarantula/.local/homologacao/windows/t4-linux-report.json --repo-root /mnt/c/Repositórios/Tarantula --runtime-root /home/netadmin/.local/share/tarantula-homologacao
```

Os testes simulam identidade/organização e não provam PKI, política central, autorização de produto, rede privada entre hosts, persistência, idempotência, carga, 30 dias offline, credenciais de ativos ou compatibilidade em servidores alvo. O hash de payload demonstra convergência do contrato para o vetor e entradas ensaiadas; não é contrato canônico de backup. O `Cargo.lock` é da crate de prova e não do workspace/produto. A revisão independente ASTRA/medium foi aprovada em 14/10; o aceite permanece restrito à prova auxiliar e não homologa produto ou servidor-alvo.
