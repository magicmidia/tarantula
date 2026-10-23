# Ambiente auxiliar de testes e homologação

Uso de Laragon e WSL aprovado em DEC-042, após aprovação do desenho em DEC-041. Este documento registra o ambiente observado e os limites da preparação; tarefas executáveis ficam nos planos, sem uma segunda fonte de arquitetura. Nenhum teste de produto foi realizado.

## Inventário observado — 13/10/2026

| Item | Evidência local | Limite da conclusão |
|---|---|---|
| Laragon | `C:\laragon\laragon.exe` e diretórios `bin`, `etc`, `www` existentes | Versão do aplicativo e estado dos servidores HTTP não confirmados |
| PHP | `C:\laragon\bin\php\php-8.4-Win32-vs17-x64\php.exe`, versão 8.4.20 ZTS x64 | Extensões necessárias ao projeto e comportamento HTTP ainda não verificados |
| Composer | `C:\laragon\bin\composer\composer.bat`, versão 2.10.0 usando PHP 8.4.20 | Dependências do produto não resolvidas/instaladas |
| Node | `C:\laragon\bin\nodejs\node-v24.15.0-win-x64\node.exe`, versão 24.15.0 | Build, pacote npm e compatibilidade do projeto ainda não verificados |
| Rust | Cargo 1.97.1 e rustc 1.97.1, `C:\Users\strik\.cargo\bin\cargo.exe` e `rustc.exe` | Versões Windows confirmadas; target/produto ainda não compilados |
| Python | 3.13.0, execução Windows com `-X utf8` | Auxilia ferramentas/testes; não é runtime de coleta |
| Windows | Registro: `EditionID=Professional`, `DisplayVersion=26H2`, build 26300; `OSVersion` 10.0.26300.0 | `ProductName` do registro informa Windows 10 Pro; esse nome legado não basta para certificar edição/versão da matriz. Identificação final do host permanece no inventário executável |
| WSL | WSL 2.7.10.0; `Ubuntu` e `podman-machine-default` estavam paradas antes da tentativa delimitada; kernel 6.18.33.2-2 | Ubuntu foi iniciada para leitura; não se iniciou a máquina Podman nem serviços de laboratório |
| Ubuntu WSL | A tentativa histórica de iniciar Ubuntu falhou com `Wsl/Service/CreateInstance/CreateVm/HCS/0x800705aa`; em 13/10, após nova leitura de recursos, uma única tentativa delimitada confirmou Ubuntu 26.04 LTS, `x86_64` | Gate PASS somente para comandos, leitura da fonte montada e escrita/leitura temporária no runtime privado ext4; não homologa Ubuntu Server nem o produto |
| Rust/OCI Linux | Cargo, rustc, Docker e Podman não encontrados no `PATH` da distro | Não instalaram ferramentas nem runtime; a disponibilidade de Rust/OCI Linux segue pendente |

Laragon também possui diretórios de outras ferramentas/serviços, inclusive bancos. Existência de diretório não comprova serviço ativo, versão compatível ou autorização para usar seus dados. Não aproveitar bancos/filas/volumes de outros projetos como laboratório do Tarântula.

A listagem WSL exigiu execução de leitura escalonada, após `Wsl/E_ACCESSDENIED` no sandbox. A leitura CIM de recursos também ficou indisponível no sandbox; fora dele mostrou cerca de 13 GiB de memória física livre e hypervisor presente no momento. O erro `0x800705aa` fica registrado como histórico, superado pela tentativa delimitada atual. Não houve reinício global, instalação, alteração de `.wslconfig`, remoção de distribuição ou mudança de serviços alheios. A evidência detalhada está em [00-ambiente.md](homologacao/00-ambiente.md).

## Papel de cada ambiente

| Ambiente | Uso previsto | Evidência que não substitui |
|---|---|---|
| Laragon / Windows | PHP/Composer/Node, prova de integração Laravel/Inertia/Vue/FlyonUI, servidor HTTP local e navegação/inspeção visual | Aceite WEB em implantação final, autenticação real do SERVER, testes Linux ou fidelidade sem comparação renderizada |
| WSL 2 / Ubuntu | Ferramentas Rust/Linux, serviços isolados de laboratório, simuladores e testes de protocolo/persistência | Ubuntu Server real 24.04/26.04, reboot/serviço nativo completo, empacotamento ou ensaio físico de rede |
| Rust nativo Windows | Testes e provas dos binários Windows/CLI; AGENT conforme identificação efetiva do host | SERVER em Windows Server 2025 Core/Desktop Experience; um host Windows 11 não homologa Windows Server |
| Máquinas/VMs da matriz e equipamentos autorizados | Homologação final por combinação DEC-040 e cobertura física | Recursos ainda não disponíveis não podem ser apresentados como laboratório pronto |

## Fonte única e separação de recursos

O repositório canônico permanece `C:\Repositórios\Tarantula`. Não mover o projeto para `C:\laragon\www`, criar outro repositório ou manter cópia editável divergente no WSL. Um virtual host dedicado poderá apontar para `Tarantula-WEB\public`; a prova inicial também pode usar o PHP do Laragon em servidor local de desenvolvimento. Configuração de host é gerada/revisada para este projeto, sem mudar o document root global ou servir a raiz do repositório.

Fontes podem ser lidas pelo WSL via caminho montado, após confirmação do caminho real. `target`, caches, artefatos e dependências Windows/Linux ficam separados por plataforma; não alternar instaladores sobre o mesmo `vendor`/`node_modules`. Dados SQLite, spool e volumes Linux de teste devem ficar no filesystem Linux local apropriado, não em compartilhamento de rede. Se uma prova exigir workspace materializado, ele é artefato gerado com manifesto/hash a partir da fonte canônica, sem Git próprio ou edição manual; não é outra fonte de manutenção.

Microsoft recomenda armazenar arquivos no filesystem correspondente ao ambiente das ferramentas para desempenho; a fonte canônica no Windows é uma restrição de preservação desta etapa. Medir impacto de ler fontes montadas e separar caches/dados Linux. Não usar esse resultado de filesystem cruzado como benchmark definitivo de produção. [Fonte Microsoft](https://learn.microsoft.com/en-us/windows/wsl/filesystems).

Endpoint, portas, diretórios, credenciais sintéticas, nomes de banco/bucket/stream e quotas pertencem ao laboratório do projeto. Verificar colisões antes de iniciar. Não assumir usuário/senha padrão de banco do Laragon, compartilhar credenciais reais ou publicar serviços em interfaces de rede por conveniência. Rede inicial de teste fica em loopback/rede isolada aprovada; discovery, SSH e escrita só contra simuladores definidos.

## Gate de disponibilidade do WSL

O diagnóstico T1 está concluído. O inventário de [13/10/2026](homologacao/00-ambiente.md) identificou Ubuntu 26.04 LTS x86_64, leitura da fonte em `/mnt/c` e runtime Linux privado em ext4 com modo `700` e escrita/leitura temporária bem-sucedida. As leituras escalonadas foram limitadas a WSL e recursos necessários, com saídas sanitizadas.

Não executar `wsl --shutdown`, `--unregister`, reinstalação, conversão/importação de distribuição ou mudanças globais de memória/swap/virtualização sem avaliar impacto e obter a aprovação necessária. A autorização para usar WSL não significa autorização para interromper trabalhos alheios ou apagar dados. Preparar correção concreta e reversível para revisão quando necessária.

Gate básico Linux PASS para o WSL conforme T1; Rust/OCI Linux, serviços, reinício, dependências e provas de produto ainda não foram validados. Ubuntu WSL não substitui Ubuntu Server 24.04/26.04 nativo. Seguir as provas previstas em OND-00 com os demais gates; não instalar outra distribuição apenas para contornar ferramenta ausente.

## Dependências e resultados

O plano deve produzir inventário reproduzível, matriz de dependências fixadas com fontes/licenças, contratos/provas mínimas e relatório por ambiente. Laragon e WSL disponíveis não comprovavam PostgreSQL, JetStream ou fonte NTS no inventário inicial. Podman foi iniciado em 14/10; os serviços isolados PostgreSQL 18.6/NATS 2.15.1 passaram verificações básicas de disponibilidade e protocolo. A persistência após reinício, os clientes Rust e capacidades locais de artefatos ainda dependem da execução T5. Por DEC-044, S3 é opcional e não bloqueia a prova padrão. Preservar DEC-023/044.

Context7 foi consultado para Laravel 13 e FlyonUI. Um trecho indexado de Laravel mencionou Inertia 2; a página oficial atual do [kit Vue Laravel 13](https://laravel.com/framework/docs/13.x/starter-kits) confirma Inertia 3. Preservar DEC-031, registrar a divergência de fonte e resolver dependências concretas antes de alegar compatibilidade. Exemplos FlyonUI incluem integrações opcionais: não instalar jQuery, DataTables e outros extras em bloco; provar apenas componentes usados e o lifecycle na navegação Inertia. [Integração FlyonUI/Vue](https://flyonui.com/docs/framework-integrations/vuejs/).

O ensaio real de 30 dias, isolamento, recuperação, validação física de fabricantes e comparação visual continuam gates de entrega; provas locais reduzidas não os substituem. Relatórios distinguem planejado, configurado, iniciado, compilado, testado e homologado.
