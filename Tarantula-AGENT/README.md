# Tarantula-AGENT

Coleta de configurações, backups, status e evidências técnicas junto aos ativos de rede.

Organizações atendidas (DEC-030/041): AGENT exclusivo ou compartilhado, com SQLite, diretórios de artefatos e chaves separados por organização. Certificado identifica a instância; vínculos assinados concedem escopo organizacional. Isolamento deve permanecer offline, após reinício e na sincronização; não protege contra comprometimento integral do processo compartilhado.

## Implementado nesta onda

O crate Rust `tarantula-agent` foi adicionado ao workspace. `spool::OrganizationStore` abre uma base SQLite própria por identificador de organização; bloqueia IDs fora do formato seguro, raiz/base symlink e chaves diferentes da chave que inicializou a base. Eventos são cifrados com AES-256-GCM antes da persistência, com organização, EventId e SHA-256 associados como AAD. SQLite usa WAL, `synchronous=FULL` e uma conexão para serializar escrita. Pendências mantêm ID, conteúdo e hash ao reabrir a base.

A chave é injetada pelo chamador e mantida apenas em memória pelo store; o provider deriva chaves independentes por organização. No Windows, o módulo `windows_dpapi` protege/recupera o segredo mestre no contexto da conta do serviço. No Linux, `from_systemd_credentials` lê a credencial transitória que `systemd-creds` entrega à unidade, sem guardar a chave em variável de ambiente ou arquivo permanente. O fluxo de emissão/enrollment ainda precisa fornecer o segredo. A etapa inicial do spool não incluía cliente mTLS, recibo central autenticado, retenção, scheduler ou coleta real; essas capacidades foram adicionadas parcialmente em incrementos posteriores, sem comprovar 30 dias offline.

**Obrigatório desde a primeira versão:** iniciar novas coletas agendadas e verificações de status durante perda de comunicação com SERVER, persistir localmente e sincronizar posteriormente. Apenas guardar resultados já recebidos não atende ao requisito.

Horizonte offline confirmado: **até 30 dias**, com continuidade de novas coletas/status e armazenamento para sincronização posterior (DEC-014).

Falta de espaço (DEC-025): preservar resultados ainda não sincronizados, pausar novas coletas que precisem de espaço e sinalizar o problema. Não descartar pendências antigas para continuar coletando. Limiares, reserva operacional e critérios de retomada ainda serão especificados.

Abrangência confirmada: **todos os fabricantes atuais**, com extensão futura (DEC-016). Extensão híbrida: modelos JSON canônicos/versionados para protocolos existentes e conectores Rust compilados para novos protocolos/comportamentos especiais (DEC-017/041). Schemas e evidências por modelo/firmware/capacidade serão construídos; não há integração implementada ou validada nesta etapa.

Telnet legado (DEC-038): opcional na primeira versão para coletas e alterações autorizadas, desligado por padrão, habilitado explicitamente por organização e ativo. A escolha do transporte não concede permissão de operação; confirmação, regras, escopo e validade seguem os contratos existentes. Negociação/sessões, credenciais e compatibilidade ainda serão especificadas e testadas em laboratório.

Plataformas/modalidade confirmadas (DEC-018/039/040): **x86_64 nativo**, Ubuntu Server **24.04/26.04 LTS**, Windows Server **2025 Standard/Datacenter** (Core e Desktop Experience) e Windows **11 Pro 25H2/26H2**. macOS futuro; ARM64 não incluído na matriz inicial. Formatos de pacotes e procedimentos ainda serão definidos. Validar serviço, persistência, reinício, atualização/recuperação e autonomia offline em cada combinação aprovada.

Credenciais (DEC-021): cofre local cifrado abastecido pelo SERVER, cofre externo acessível sem o SERVER ou combinação explicitamente autorizada, conforme a organização. Provedores, proteção das chaves, validade e contingência ainda serão definidos.

Expiração offline sem possibilidade de renovação (DEC-026): política configurável por organização. O padrão suspende somente operações afetadas e mantém as válidas; a alternativa suspende todas as operações da organização afetada. Preservar resultados e sinalizar o motivo em ambos os modos, sem usar credenciais/autorizações vencidas. Retomada e alcance sobre trabalhos em andamento e canais de diagnóstico/sincronização ainda serão especificados.

Tempo não confiável (DEC-036/041): suspender somente operações dependentes até recuperar referência comprovável, sem renovar prazos e distinguindo expiração. Desenho prevê NTS local independente do SERVER ou referência local protegida demonstrável; viabilidade/condições/provas continuam em PEN-018. Último timestamp salvo não comprova tempo desligado; suspensão prolongada não valida 30 dias de continuidade.

Estado: crate Rust inicial e spool cifrado entregues parcialmente; enrollment, serviço/coletas e provas por plataforma seguem pendentes. Rust executa serviço/coletas; Python auxilia ferramentas/testes/integrações (DEC-012). Laragon/WSL auxiliam testes (DEC-042), sem substituir a matriz de plataformas.

Escrita offline (DEC-020/035): bloqueada por padrão. A organização pode habilitá-la explicitamente, somente para ações previamente autorizadas pelo SERVER dentro do escopo e da validade definidos. Administrador autorizado configura teto obrigatório por organização/tipo de ação; cada autorização recebe prazo explícito dentro desse teto. Valores e renovação ainda serão especificados; reinício não renova o prazo. A autonomia de coleta por 30 dias não determina a validade dessas autorizações.

Ver [continuidade offline e contratos](../docs/arquitetura/ARQUITETURA.md) e [roteiro de aceite](../docs/desenvolvimento/QUALIDADE.md).

## Proveniência de eventos no spool

A migration 0003_event_origin.sql persiste boot_id e revisão do vínculo junto ao evento. Os dois campos entram no AAD do AES-256-GCM; adulterá-los faz a leitura falhar fechada. Linhas antigas permanecem preservadas e legíveis, mas sem proveniência não podem ser transmitidas. PendingEvent::to_protocol_event monta a mensagem usando a organização validada pelo store e os campos persistidos. O produtor deve informar boot e revisão validados; a autorização continua sendo verificada pelo SERVER em cada evento.

Na etapa descrita acima ainda não existiam cliente mTLS, scheduler, coleta ou sincronização ponta a ponta, nem prova de autonomia de 30 dias.


## Cliente de sincronização gRPC do AGENT

O módulo src/session.rs adiciona AgentSyncClient: só aceita endpoint HTTPS com ClientTlsConfig fornecida pelo chamador, envia HELLO v1 e referências pendentes, transmite eventos com proveniência persistida e aplica recibos somente após conferir organização, EventId e SHA-256. A confirmação local continua cifrada e idempotente; qualquer erro, rejeição ou recibo divergente conserva a pendência. Eventos antigos sem proveniência são contados como não enviáveis e ficam preservados. Limites desta sessão: até 10.000 referências e 64 KiB por evento.

A suíte usa um servidor gRPC sintético em loopback: recibo válido, rejeição e repetição com o mesmo ID em nova sessão, recibo divergente, indisponibilidade, e recusa de endpoint plaintext. Isso valida o protocolo e a reconciliação local, mas não é prova de handshake mTLS, certificado real, integração com enrollment/DPAPI/systemd, nem operação nas plataformas aprovadas. O chamador precisa construir TLS com identidade mTLS e chave fornecida pelo provedor aprovado.

Atualização da prova mTLS (20/10/2026): o teste cria CA, certificado de servidor e certificado de cliente descartáveis em diretório temporário, executa servidor TLS que exige cliente autenticado e usa AgentSyncClient.connect_mtls. O fluxo válido entrega e confirma um evento; tentativa sem identidade não confirma nem remove a pendência. Cinco testes gRPC sintéticos continuam cobrindo protocolo/retry; a prova adicional cobre handshake TLS/mTLS do cliente. Isso substitui a afirmação acima de que nenhum handshake mTLS foi testado. A integração com enrollment, identidade registrada no banco do SERVER, DPAPI/systemd e a matriz de produção continua pendente.

Atualização E2E SERVER/AGENT (20/10/2026): o teste server_mtls_e2e passou uma vez com PostgreSQL 18.6 descartável em loopback, migrations 0001-0019, handler real de sessão mTLS, certificado registrado, vínculo na revisão atual, ingestão e recibo duráveis e leitura do artefato cifrado. Certificado confiável pela CA porém não cadastrado foi recusado e sua pendência permaneceu. Essa prova supera as notas anteriores que descreviam apenas receptor sintético. Enrollment do certificado e testes de revogação/rotação, crash/reboot e matriz ainda não estão cobertos.

O provedor TLS de cliente usa `ClientTlsIdentity`: no Windows a identidade pode ser cifrada/recuperada por DPAPI no contexto do serviço; em Linux, certificado e chave são lidos de `CREDENTIALS_DIRECTORY` como credenciais do systemd, recusando links simbólicos e chave com permissão de grupo/outros. A chave privada fica em memória `Zeroizing`, inclusive durante a leitura. `AgentSyncClient::connect_mtls_with_identity` liga essa identidade ao cliente gRPC sem fallback plaintext. Round-trip DPAPI, handshake sintético, E2E com SERVER/PostgreSQL descartável e suíte Rust workspace (61 testes) passaram em Windows. O loader systemd ainda requer execução de prova em Ubuntu; emissão/enrollment, rotação e revogação continuam pendentes.

O crate compartilhado agora define `AgentStatusEvent`: o AGENT pode empacotar ID do ativo e um estado tipado no spool cifrado; o mesmo payload fica protegido pelo hash e pelo recibo da sessão mTLS. A prova E2E verificou atualização do inventário no SERVER, preservação de eventos opacos, recusa de ativo ausente/payload malformado e retry sem recibo. O scheduler local foi adicionado depois; ainda falta um coletor que produza medições reais dos equipamentos.

Verificação em 21/10/2026: suíte workspace com 94 testes em 25 suites passou; os E2Es mTLS e de retomada após ACK perdido passaram separadamente. A prova mTLS usa PostgreSQL 18.6 descartável e reinicia o SERVER em processo separado; a prova do AGENT usa subprocesso do harness, spools A/B e receptor loopback que perde o ACK. Certificados, chaves e banco são sintéticos; os containers foram removidos. Ver `docs/STATUS-IMPLEMENTACAO.md` para limites e gates que continuam abertos.

`status_scheduler::run_due_tcp_statuses` executa agendas de status versionadas persistidas no SQLite da organização; endpoint/ativo/timeout ficam cifrados com a chave local. `run_status_scheduler` mantém ticks até shutdown, descarta atrasos para evitar rajadas e conserva eventos no spool enquanto o SERVER estiver indisponível. O `TrustedTimeGuard` exige evidência atual, do boot corrente, não regressiva, com limites UTC; impede início prematuro e não inicia uma sonda que possa atravessar a expiração. O produtor da evidência ainda precisa autenticar a fonte NTS/da plataforma; a guarda não trata a hora do sistema como prova. O scheduler processa até 256 itens por tick e até 32 sondas simultâneas. A sonda mede somente conectividade TCP, não autentica nem envia comandos. O binário/supervisor instalável ainda precisa abrir os stores por organização e iniciar o runner; receber e validar agendas do SERVER, coleta de configuração, descoberta e compatibilidade de fabricantes também seguem pendentes.

`trusted_time::TimeEvidence::authenticated_sample` é uma fronteira de confiança: o chamador só deve construir a evidência depois de autenticar criptograficamente a amostra e calcular seus limites UTC; o método verifica apenas a estrutura. `TrustedTimeGuard` rejeita amostras com mais de 30 segundos, boot divergente, intervalo invertido ou regressão. Não persiste o watermark e não restaura confiança após reinício. Sem adapter NTS/plataforma ou evidência válida, o runner mantém as agendas suspensas.

`nts_time::NtsTimeSource` fornece o adapter assíncrono NTS via `rkik-nts`, com validação TLS obrigatória, resposta autenticada, limite de RTT e intervalo contido na validade do certificado. Configure a incerteza máxima fornecida pelo operador; a biblioteca não fornece consenso de fontes nem limite completo de dispersão. `status_scheduler::run_status_scheduler_with_nts` integra diretamente a consulta NTS ao loop e falhas deixam as agendas suspensas. O adapter não altera o relógio nem faz fallback para NTP simples. Isso ainda não instala ou configura um serviço AGENT e não resolve bootstrap/âncora após reboot descritos em DEC-036.

`runtime::run_organization_service` coordena, para um store de organização já aberto e autenticado, o scheduler local e sincronizações mTLS periódicas. Cada tentativa de sync tem timeout de 30 segundos; falha é reportada como `SyncOutcome::Unavailable` e não interrompe a operação local. Shutdown encerra as tarefas e cancela amostra NTS em andamento. O chamador ainda é responsável pelo enrollment, abertura segregada dos stores, carga segura de identidade/configuração e supervisão do processo. Não há ainda binário/serviço instalável ou prova de operação contínua de 30 dias.
