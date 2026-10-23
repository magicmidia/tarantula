# Inventário de ambiente — T1

**Data da leitura:** 13/10/2026. **Escopo:** inventário e diagnóstico seguro do WSL para a prova OND-00. Nenhuma dependência de produto foi instalada, nenhum serviço do Tarântula ou do laboratório foi iniciado e nenhum teste funcional do produto foi executado. A própria distro WSL foi iniciada para as leituras delimitadas.

`rtk git rev-parse --show-toplevel` retornou `C:/Repositórios/Tarantula`. `rtk git status --short` mostrou somente arquivos/diretórios não rastreados, incluindo `docs/`; não há baseline de commit e esta tarefa não fez commit. O repositório e o trabalho alheio foram preservados.

## Ferramentas observadas

| Ferramenta | Caminho confirmado | Versão / SO | Comando de conferência | Resultado e limitação |
|---|---|---|---|---|
| PHP | `C:\laragon\bin\php\php-8.4-Win32-vs17-x64\php.exe` | 8.4.20 ZTS x64 / Windows | `rtk proxy <caminho> --version` | Exit 0; extensões e aplicação não verificadas. |
| Composer | `C:\laragon\bin\composer\composer.bat` | 2.10.0 / Windows | `rtk proxy <caminho> --version` | Exit 0; dependências do produto não resolvidas. |
| Node | `C:\laragon\bin\nodejs\node-v24.15.0-win-x64\node.exe` | 24.15.0 / Windows | `rtk proxy <caminho> --version` | Exit 0; build não executado. |
| npm | `C:\laragon\bin\nodejs\node-v24.15.0-win-x64\npm.cmd` | 11.12.1 / Windows | `rtk proxy <caminho> --version` | Exit 0. `Get-Command npm` aponta para `npm.ps1`; usar o `.cmd` explícito evita depender da política de execução do PowerShell. |
| Cargo | `C:\Users\strik\.cargo\bin\cargo.exe` | 1.97.1 / Windows | `rtk proxy <caminho> --version` | Exit 0; nenhuma crate compilada. |
| rustc | `C:\Users\strik\.cargo\bin\rustc.exe` | 1.97.1 / Windows | `rtk proxy <caminho> --version` | Exit 0; target e dependências do produto não verificados. |
| Python auxiliar | `C:\laragon\bin\python\python-3.13\python.exe` | 3.13.0 / Windows | `rtk proxy <caminho> -X utf8 --version` | Exit 0; ferramenta auxiliar, não coletor. |
| WSL | `C:\Windows\System32\wsl.exe` | 2.7.10.0 / Windows | `rtk proxy <caminho> --version` | Exit 0 fora do sandbox; versão do kernel WSL reportada como 6.18.33.2-2. |
| Ubuntu WSL | `Ubuntu` | Ubuntu 26.04 LTS, `x86_64` / WSL 2 Linux | `rtk proxy <wsl.exe> -d Ubuntu --exec cat /etc/os-release`; `... uname -m` | Exit 0; confirma a distribuição executada, não Ubuntu Server nativo nem homologação do produto. |
| Python Linux | `/usr/bin/python3` | 3.14.4 / Ubuntu WSL | `rtk proxy <wsl.exe> -d Ubuntu --exec which python3`; `... python3 --version` | Exit 0. |
| Cargo, rustc, Docker, Podman Linux | Nenhum caminho encontrado no `PATH` da distro | Versões não confirmadas / Ubuntu WSL | `rtk proxy <wsl.exe> -d Ubuntu --exec which <ferramenta>` | Cada consulta retornou exit 1. Isso não demonstra ausência de instalação fora do `PATH` e não autoriza instalação. |

`Get-Command php,composer,node,npm,cargo,python,wsl` confirmou os caminhos Windows acima, com a ressalva do alias `npm.ps1`. A identificação do host por CIM retornou **Microsoft Windows 11 Pro**, arquitetura 64 bits, versão `10.0.26300`, build `26300`. O registro informou `EditionID=Professional`, `DisplayVersion=26H2`, `CurrentBuildNumber=26300`, `UBR=9550`, mas também o nome legado `ProductName=Windows 10 Pro`. Registrar o host como Windows 11 Pro reportado pelo CIM, com identificação de release ainda sujeita à conferência independente; este host não comprova Windows Server 2025 nem valida a matriz de produto.

## WSL e recursos

No sandbox, `rtk proxy C:\Windows\System32\wsl.exe --status` e `--list --verbose` retornaram `Wsl/E_ACCESSDENIED`. As mesmas leituras específicas, repetidas fora do sandbox, retornaram exit 0: distribuição padrão `Ubuntu`, WSL padrão 2; `Ubuntu` e `podman-machine-default` estavam **Stopped**, ambas WSL 2, antes da tentativa. O nome `podman-machine-default` não comprova runtime OCI disponível. Não se iniciou essa máquina.

O inventário anterior em [AMBIENTE-HOMOLOGACAO](../AMBIENTE-HOMOLOGACAO.md) registrou falha histórica ao criar a VM Ubuntu: `Wsl/Service/CreateInstance/CreateVm/HCS/0x800705aa` (recursos de sistema insuficientes). Antes de repetir a leitura de `/etc/os-release`, a medição atual por CIM fora do sandbox mostrou `FreePhysicalMemory=13684056 KiB` (cerca de 13 GiB), `FreeVirtualMemory=32005700 KiB` e `HypervisorPresent=True`. São instantâneos, não garantia permanente de capacidade. As consultas CIM no sandbox falharam com recurso CIM indisponível; não foram alterados memória, swap, virtualização, VMs ou serviços.

Com essa evidência nova de recursos, ocorreu **uma** tentativa delimitada de `rtk proxy C:\Windows\System32\wsl.exe -d Ubuntu --exec cat /etc/os-release`: exit 0, `Ubuntu 26.04 LTS`. `uname -m` confirmou `x86_64`. Não houve repetição do erro histórico nem necessidade de ler HCS para diagnosticar falha atual.

`wslpath -u C:\Repositórios\Tarantula` retornou `/mnt/c/Repositórios/Tarantula`; `test -r /mnt/c/Repositórios/Tarantula/AGENTS.md` retornou exit 0. `findmnt` identificou o mount da fonte em `/mnt/c` como `9p`. A fonte editável permanece no Windows. O diretório privado criado exclusivamente para runtime Linux é:

`runtime_linux_root: /home/netadmin/.local/share/tarantula-homologacao`

Esse caminho está no filesystem Linux `ext4`, pertence ao usuário da distro e tem modo `700` (`stat` e `findmnt`, exit 0). Um `tempfile.TemporaryFile` criado nele pelo Python Linux escreveu e leu `T1` com exit 0 e foi fechado/removido pela própria chamada. Nenhum cache, target, volume ou dependência foi compartilhado com o mount Windows.

`linux_gate: PASS` — limitado à execução de comandos na distro identificada, leitura da fonte montada e escrita/leitura no runtime privado. Ainda **não** comprova Cargo/Rust Linux, Docker/Podman, PostgreSQL/NATS/S3, NTS, serviços, disponibilidade após reinício, Ubuntu Server nativo ou qualquer funcionalidade/compatibilidade do Tarântula. Provas Linux dependentes permanecem sujeitas aos demais gates e à seleção de ferramentas de T2/T3; não há reparo de WSL a propor agora.

O validador T2 verifica estrutura do JSON e contenção dos caminhos de artefatos no runtime recebido; não executa comandos do relatório, verifica a existência ou o hash dos artefatos, nem comprova que comandos e asserções correspondem a execuções reais. `PASS` neste auxiliar significa somente que o registro atende ao contrato estrutural e de caminhos, não que a evidência ou a plataforma do produto foi validada.

## Auditoria local de evidência — 19/10/2026

A releitura local confirmou a integridade deste relatório e sua delimitação textual de `linux_gate: PASS` ao ensaio básico de leitura/escrita de 13/10. A cópia, seu SHA-256 e o resultado constam em [audit.json](../../../.local/homologacao/t1_t3/audit.json) (`e62a183531b6a024a2a8bbb75cd0b9e912fcc87ebbe93f464a3a47dd36c99fed`). O [recibo T1 limitado](../../../.local/homologacao/t1_t3/t1-limited-report.json) tem SHA-256 `f129eb6da3456b4d0f1258917c901900f4495b2fae3fa0b31e75c70e27e98c0d` e estado **BLOCKED** para comprovação da execução histórica: os logs brutos e códigos de saída originais não estavam disponíveis nessa evidência. O validador T2 aceitou o formato/caminhos, e uma conferência independente recalculou os hashes das cópias. Não houve nova execução do WSL nem rechecagem do estado atual do host/distro; as versões e observações acima continuam datadas de 13/10, não são uma leitura atual.

## Renovação executada — 19/10/2026

Uma nova execução delimitada de T1 gerou seus próprios stdout/stderr brutos, códigos de saída e horários, sem reconstruir os logs de 13/10. Os recibos históricos acima continuam **BLOCKED**. A tentativa no sandbox registrou `Wsl/E_ACCESSDENIED` e indisponibilidade CIM; foi preservada em `.local/homologacao/t1_t3/renew-2026-10-19/`. A repetição aprovada fora do sandbox está em `.local/homologacao/t1_t3/renew-2026-10-19-approved/` e passou os 17 comandos de T1, todos com exit 0.

| Leitura atual | Evidência e limite |
|---|---|
| Ferramentas Windows | PHP 8.4.20 ZTS x64, Composer 2.10.0, Node 24.15.0, npm 11.12.1, Cargo/rustc 1.97.1 e Python 3.13.0 confirmados nos mesmos caminhos da tabela inicial por `--version`. |
| Host | CIM: Microsoft Windows 11 Pro, 64 bits, versão 10.0.26300/build 26300. Registro: Professional, 26H2, UBR **9711**; `ProductName=Windows 10 Pro` legado continua divergente. Isso identifica este host auxiliar, sem certificar toda a matriz de produto. |
| WSL | `--version`, `--status` e `--list --verbose`: WSL 2.7.10.0; Ubuntu e Podman estavam parados antes. A leitura iniciou somente Ubuntu; depois Ubuntu estava Running e `podman-machine-default` continuava Stopped. Nenhum shutdown/terminate global foi executado. |
| Ubuntu e runtime | Ubuntu 26.04 LTS, x86_64, Python 3.14.4. Fonte `/mnt/c/Repositórios/Tarantula/AGENTS.md` acessível. Runtime **existente** `/home/netadmin/.local/share/tarantula-homologacao`, proprietário igual ao usuário da prova, modo `0700`, filesystem `ext4`. `TemporaryFile` escreveu, sincronizou com `fsync` e releu o conteúdo antes de ser fechado. |
| Ferramentas Linux | Python em `/usr/bin/python3`; cargo, rustc, docker e podman não encontrados no PATH da distro. Não houve instalação, atualização, alteração de PATH, configuração do host, serviço ou acesso a ativos. |

**`linux_gate: PASS` atual**, restrito à fonte acessível e ao teste temporário no runtime privado. Rust/OCI Linux, Ubuntu Server nativo, reboot, serviço e produto continuam fora dessa conclusão.

O executor reproduzível é `.local/homologacao/t1_t3/renew.py`: `rtk proxy C:\laragon\bin\python\python-3.13\python.exe -X utf8 .local\homologacao\t1_t3\renew.py`. `commands.json` preserva os argumentos exatos de cada comando; a cópia `renew.py` em cada tentativa fixa o código daquela execução. Os recibos atuais são [T1 Windows](../../../.local/homologacao/t1_t3/renew-2026-10-19-approved/t1-windows-current.json), SHA-256 `901f5560f4be6079823ad948330cb3a5f7b3d4b3376a45d83a519ebfccb936c5`, e [T1 Linux](../../../.local/homologacao/t1_t3/renew-2026-10-19-approved/t1-linux-current.json), SHA-256 `8fd4771490049c1af4ac3f148a2c63013a56ac8f06f9f79be40261a772ac8dc7`, ambos **PASS** no escopo descrito e com validação estrutural T2 exit 0. `verify_renew.py` recalculou os hashes e confrontou os exit-code files; a verificação conjunta T1/T3 passou 6/6 recibos, 148/148 hashes e 44/44 códigos entre as duas tentativas. [renew-verification.json](../../../.local/homologacao/t1_t3/renew-verification.json): SHA-256 `54bddc396c24f73d2c6d76e57b12138c9c8f5bfab4f45f7c53e4ad89cffb1290`.
