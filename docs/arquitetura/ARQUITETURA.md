# Arquitetura aprovada

**Estado:** desenho consolidado aprovado em DEC-041, em 13/10/2026. As recomendações técnicas apresentadas estão aprovadas com suas condições e limites; alternativas não escolhidas, bibliotecas/versões e parâmetros ainda não definidos não recebem aprovação implícita. A implementação depende da revisão do plano executável. “SERVER” é a nomenclatura atual para o componente denominado “Master” nos SDDs.

Limites e núcleo administrativo preservam DEC-001 a DEC-040; contratos, confiança offline, capacidades/retenção, implantação e aceite foram aprovados conjuntamente em DEC-041. [REQUISITOS](../analise/REQUISITOS.md), [QUALIDADE](../desenvolvimento/QUALIDADE.md) e [REFERENCIA-VISUAL](../design/REFERENCIA-VISUAL.md) complementam esta fonte única. Laragon e WSL auxiliam testes/homologação conforme DEC-042, sem substituir a matriz de plataformas. O plano executável continua sujeito à aprovação antes de codificação.

| Bloco do desenho | Decisões anteriores | Recomendações técnicas aprovadas em DEC-041 |
|---|---|---|
| Autoridade e contratos | Núcleo Rust no SERVER, WEB e CLI/TUI com mesma autoridade e continuidade administrativa | REST/OpenAPI administrativo, gRPC/mTLS dos agentes, sessões revogáveis com segundo fator, PostgreSQL compartilhado com RLS, SQL de migrações e crates no SERVER |
| Confiança offline | Novas coletas/status por 30 dias, cofres por organização, validade e suspensão segura, instâncias compartilhadas | Pacotes assinados, SQLite/chaves por organização, PKI separada, NTS local ou referência protegida demonstrável, catch-up e transferência sem sobreposição |
| Capacidades e dados | Todos os fabricantes/extensão, mudanças manuais/automáticas, terminal/descoberta/topologia, Git e Telnet opcionais | JSON canônico e conectores compilados, protocolos/permissões/matriz de evidências, estados incertos, semântica da retenção e exportação sanitizada por padrão |
| Implantação e aceite | Modalidades e matriz x86_64 de DEC-039/040, referência visual escolhida | `.deb`/`.msi`/OCI, configuração/upgrade/recuperação, perfis sintéticos progressivos, ensaio real offline, comparação visual e provas de compatibilidade |

**Implantação confirmada (DEC-013/041):** instalação própria para várias organizações/clientes desde a primeira versão, com PostgreSQL compartilhado e RLS complementar no desenho aprovado. Banco separado por organização permanece alternativa não escolhida; limites de confiança e testes de isolamento estão explicitados abaixo.

## Limites dos componentes

```mermaid
flowchart LR
    U[Operador] --> W[Tarantula-WEB]
    C[CLI / TUI] --> API[API comum do SERVER]
    W <-->|Chamadas e resultados versionados| API
    subgraph S[Tarantula-SERVER / Rust]
        API --> M[Gestão e autorização]
        M --> E[Coordenação e ingestão]
    end
    A[Tarantula-AGENT] -->|Conexão iniciada pelo agente| E
    E -->|Trabalhos no canal existente| A
    A --> D[Ativos de rede]
    A <--> L[Agenda local, SQLite e spool cifrado]
    M <--> P[(Metadados transacionais)]
    E <--> P
    E <--> O[(Conteúdo de configurações)]
```

O diagrama é lógico. DEC-034 aprova núcleo administrativo Rust integrado ao SERVER, com autoridade única para WEB/CLI/TUI. Infraestrutura em DEC-023 e desenho de contratos/persistência/isolamento/migrações SQL em DEC-041 estão aprovados. Schemas detalhados, bibliotecas executoras e provas continuam em PEN-007.

| Componente | Deve concentrar | Não duplicar |
|---|---|---|
| WEB | Interface administrativa Laravel/Inertia/Vue/FlyonUI, sessão do navegador e adaptação de chamadas à API comum | Regras canônicas de domínio/autorização, execução SSH e scheduler operacional independente |
| SERVER | Autoridade administrativa e autorização final, API comum, sessões de agentes, despacho, coordenação, ingestão e status operacional | Regras/cadastros duplicados ou dependência do backend WEB para administração pela CLI/TUI |
| AGENT | Acesso aos ativos, transporte, execução limitada, observações, agenda offline autorizada, spool e sincronização | Administração de usuários ou leitura da base central inteira |

O cadastro de uma agenda é diferente da materialização de sua ocorrência. Conforme DEC-024/034, WEB e CLI/TUI administram a intenção pela API comum; módulos do SERVER validam/persistem essa intenção e coordenam a execução. O AGENT continua as ocorrências offline autorizadas conforme DEC-006/014. O contrato de delegação local ainda será detalhado. Nenhum componente deve criar uma segunda ocorrência apenas porque houve reconexão.

WEB administra usuários e permissões pela interface de gestão; a autoridade técnica e a autorização final pertencem aos módulos Rust do SERVER conforme DEC-034. A CLI/TUI usa a mesma API. A divisão não autoriza cadastro ou autorização paralelos, nem substitui a responsabilidade do AGENT pelo acesso aos ativos. DEC-033 exige administração completa pela CLI/TUI quando o backend de gestão WEB estiver indisponível.

DEC-029 aprova administração completa pela CLI/TUI desde a primeira versão, incluindo usuários, permissões, inventário, políticas e agendas. DEC-034 estabelece que esses domínios possuem autoridade única no SERVER, acessada pelas duas interfaces.

Continuidade aprovada em DEC-033: a CLI/TUI precisa autenticar e realizar alterações administrativas efetivas sem depender do backend de gestão WEB, com SERVER e dependências necessárias disponíveis. Na recuperação, a WEB deve consultar os mesmos registros atualizados. Não reduzir esse requisito a consulta de cache, autorização desatualizada irrestrita ou fila de mudanças para execução posterior. O núcleo integrado foi aprovado em DEC-034; contratos de autenticação e implementação ainda serão especificados. A decisão não comprova alta disponibilidade de banco, broker ou armazenamento.

## Núcleo administrativo aprovado

**Estado em 13/10/2026:** comportamento aprovado em DEC-033 e alternativa A aprovada em DEC-034. A decisão esclarece a divisão funcional de DEC-024: WEB oferece a interface administrativa e SERVER concentra a autoridade técnica dos domínios.

| Alternativa analisada | Organização | Estado e consequência |
|---|---|---|
| A — Núcleo administrativo integrado ao SERVER | Módulos Rust no serviço SERVER, acessados pela WEB e CLI/TUI por uma API comum | Aprovada em DEC-034; gestão e coordenação compartilham o ciclo de vida do SERVER |
| B — Núcleo administrativo em processo separado dentro do SERVER | Processo Rust de gestão integrante do Tarantula-SERVER, com API para WEB, CLI/TUI e coordenação | Não escolhida; permitiria reinício/dimensionamento separados, acrescentando comunicação, implantação e dependência operacional |

O fluxo aprovado está no diagrama de limites dos componentes acima. A escolha A considera a ausência de implementação existente e o requisito de continuidade com SERVER funcionando.

Responsabilidades confirmadas em DEC-034:

- **SERVER:** autoridade de usuários, vínculos organizacionais, permissões, inventário, políticas e agendas; regras canônicas, autorização final, persistência e propriedade técnica das migrações centrais. Cadastro de agenda e materialização de ocorrências permanecem funções distintas.
- **WEB:** administração pela interface Laravel/Inertia/Vue/FlyonUI, sessão do navegador e adaptação de chamadas à API. Validação de formulário pode auxiliar a interação; a decisão final fica nos mesmos módulos usados pela CLI/TUI. Preservar identidade do operador e organização; credencial de serviço não concede acesso irrestrito.
- **CLI/TUI:** autenticação, renovação e operações administrativas pela API comum, sem backend WEB ou banco direto. Sessões revogáveis/segundo fator foram aprovados em DEC-041; endpoints, schemas e comandos ainda serão detalhados.

Com WEB parada, alterações administrativas só são reportadas como concluídas após persistência confirmada na autoridade comum. Solicitação de operação em equipamento, despacho e execução concluída possuem estados distintos. Com WEB retomada, os mesmos registros atuais são consultados; formulários antigos precisam detectar conflito antes de sobrescrever alterações realizadas por CLI/TUI.

PostgreSQL permanece necessário para alterações centrais; broker, objetos e AGENTs são dependências conforme a operação. O endpoint da CLI/TUI deve permanecer acessível sem atravessar o processo WEB. A organização aprovada não promete disponibilidade diante da falha do SERVER/banco ou define alta disponibilidade. Executor/formato de migrações e a implementação da API permanecem pendentes; a recomendação Laravel do SDD-003 não constitui escolha aprovada.

## Infraestrutura aprovada e alternativa avaliada

| Tecnologia aprovada em DEC-023 | Responsabilidade |
|---|---|
| PostgreSQL | Metadados transacionais centrais |
| NATS JetStream | Persistência e entrega de eventos/trabalhos |
| Armazenamento persistente local do SERVER | Armazenamento padrão de configurações, backups e evidências, conforme DEC-044 |
| Armazenamento compatível com S3 | Backend opcional, não necessário para a instalação padrão (DEC-044) |
| SQLite no AGENT | Agenda, estado e controle da persistência/sincronização local |

**Avaliação em 07/10/2026:** recomenda-se manter o conjunto. A alternativa concreta seria usar PostgreSQL também como fila, eliminando o serviço NATS. O PostgreSQL documenta `SKIP LOCKED` para consumidores concorrentes de tabelas que funcionam como fila; isso fornece um mecanismo, não um sistema completo de mensageria. Essa alternativa reduz componentes operacionais, mas demanda implementar ou integrar entrega, tentativas, confirmação e reprocessamento. O JetStream já oferece persistência, consumidores duráveis e reentrega. A preferência pelo conjunto aprovado é uma avaliação arquitetural para o escopo distribuído do Tarântula; não há benchmark que demonstre superioridade de desempenho. Fontes: [PostgreSQL — SELECT](https://www.postgresql.org/docs/current/sql-select.html) e [NATS — JetStream](https://docs.nats.io/concepts/jetstream).

Detalhamentos recomendados, ainda sujeitos à especificação: manter conteúdo volumoso no filesystem persistente local do SERVER por padrão ou em backend compatível com S3 quando esse modo opcional for habilitado; guardar referências/metadados no banco. Usar identificadores estáveis e deduplicação na aplicação, pois reentrega de mensagem não garante execução única em equipamento; manter transações locais curtas. Caso seja adotado SQLite em WAL, haverá um escritor por vez e a base deverá estar em disco local, pois esse modo não funciona sobre sistema de arquivos de rede. Fonte: [SQLite — WAL](https://sqlite.org/wal.html).

Versões, bibliotecas, caminho local, política de recuperação do volume, parâmetros de retenção, replicação e empacotamento permanecem a especificar; o modelo de retenção central foi aprovado em DEC-027. S3 compatível é um backend opcional, sem fornecedor selecionado e sem requisito de nuvem pública. Git é somente integração opcional de exportação de versões autorizadas conforme DEC-037/044; não substitui a cópia canônica local do SERVER. A configuração padrão não promete replicação ou alta disponibilidade e não comprova capacidade para milhares de ativos ou durabilidade durante 30 dias; esses requisitos exigem medições e testes de falha.

## Organização do código compartilhado — DEC-041

DEC-028 aprova um único repositório para documentação e aplicações. DEC-041 aprova contratos/crates compartilhados dentro do SERVER, com workspace Cargo na raiz. Isso permite alterações coordenadas sem obrigar os componentes à mesma versão de release.

Recomenda-se hospedar `protocol/` e crates compartilhadas dentro de `Tarantula-SERVER`, referenciadas pelo AGENT, com workspace Cargo na raiz e lockfile comum. Assim se preservam as três pastas de aplicação pedidas, sem quarto projeto. OpenAPI administrativo e `.proto` dos agentes têm fontes únicas em `protocol/`; clientes gerados não são fontes editáveis paralelas. Tipos/validações reutilizados ficam nas crates, sem acoplar o AGENT à implementação administrativa. Alternativa: pasta auxiliar `shared/`, com melhor neutralidade de localização, mas outra pasta estrutural; não recomendada sem necessidade demonstrada.

Um workspace Cargo na raiz coordena compilação, sem transformar a raiz em serviço. Rust executa serviços/coletas e Python auxilia ferramentas, testes e integrações (DEC-012). A localização está aprovada; scaffold aguarda plano. DEC-034/041 atribuem migrações centrais ao SERVER: SQL ordenado, checksum e histórico no PostgreSQL, comando explícito com credencial de manutenção e bloqueio concorrente. Laravel não executa migrações dos domínios. SQLite tem migrações próprias do AGENT; sessão WEB tem migrações Laravel restritas a seu schema. Usar expansão/transição/remoção compatíveis e recuperação ensaiada, sem reversão destrutiva automática. A biblioteca executora será selecionada na prova de compatibilidade; a recomendação Laravel do SDD-003 é histórica.

### API comum, identidade e isolamento — DEC-041

Recomenda-se REST/JSON sobre HTTPS, contrato OpenAPI versionado, para WEB e CLI/TUI. Módulos Rust de identidade/autorização, inventário, políticas/agendas, coordenação e ingestão controlam seus casos de uso e persistência. Mutação administrativa responde sucesso após commit; trabalho duradouro retorna ID/estado e aceitação distinta de conclusão. Atualizações exigem revisão conhecida (`If-Match`/equivalente do contrato), recusando sobrescrita concorrente. Comandos repetíveis têm chave idempotente vinculada a solicitante, organização, operação e hash do conteúdo; reutilizar a chave com conteúdo diferente é conflito. Erros expõem código estável, campos válidos para o usuário, correlação e possibilidade de tentar novamente, sem SQL ou segredos.

AGENT/SERVER: propor gRPC/Protobuf sobre TLS mútuo, sessão bidirecional iniciada pelo AGENT para comandos, controle, ACKs e eventos pequenos. Objetos volumosos usam HTTPS separado, com autorização restrita ao artefato; agente nunca recebe credencial geral de S3/broker. Nova conexão negocia versões/capacidades e retoma IDs persistidos; ordenação dentro do stream não garante ordenação entre reconexões. Alternativa REST/JSON com espera prolongada também para agentes reduziria variedade de contratos, mas acrescentaria coordenação para sessões interativas; não há benchmark comparativo. Contratos devem permitir evolução aditiva, rejeitar versão principal incompatível explicitamente e preservar campos/enum desconhecidos quando seguro, sem downgrade de autorização.

Autenticação proposta: SERVER mantém contas locais, senha com hash Argon2id, segundo fator TOTP e recuperação controlada. Política local: mínimo de 15 caracteres, permitir pelo menos 64, aceitar frases-senha, bloquear senhas comuns/comprometidas, sem regras de composição ou troca periódica salvo comprometimento (DEC-051). A prova Argon2id parte do piso OWASP de 19 MiB, 2 iterações e paralelismo 1; perfis serão medidos na matriz SERVER e os parâmetros de produção aprovados antes do código (DEC-052). A lista local de bloqueio é assinada e atualizada com releases; consulta remota por k-anonymity pode ser habilitada por organização, desligada por padrão (DEC-053). Perfil TOTP para prova: HMAC-SHA1, seis dígitos, 30 segundos, janela máxima de ±1 passo; rejeitar código já validado e exigir tempo confiável. Compatibilidade com autenticadores usuais precisa ser provada antes de aprovar/implementar (DEC-054). No bootstrap único pelo console do SERVER, a senha é digitada em prompt mascarado; o QR/segredo TOTP aparece uma vez; senha e código inicial precisam ser validados antes de persistir a conta e encerrar o bootstrap. Senha e segredo não vão a argumentos, ambiente ou logs (DEC-046/047/048/050). Cada código inválido incrementa o contador persistente, sem armazenar senha, segredo TOTP ou conta incompleta (DEC-055); o quinto código inválido bloqueia novas tentativas por 15 minutos (DEC-056). Reinício antes do commit descarta o estado transitório e exige novo segredo, mas preserva o contador/bloqueio ativo (DEC-049/055). Ao fim do prazo, o contador zera e inicia nova janela de até cinco tentativas (DEC-057); prova do bloqueio ainda pendente. Parâmetros Argon2id, assinatura/atualização da lista, falha da consulta opcional, prova operacional, proteção transitória dos segredos e recuperação ainda precisam de contrato e validação. Não exigir IdP externo para administração sem WEB. WEB e CLI/TUI usam sessões opacas revogáveis; automação tem identidade de serviço com escopo, validade e revogação próprios. WEB conserva segredo de sessão do operador no lado servidor e encaminha credencial pelo canal autenticado; o navegador recebe apenas cookie de sessão protegido, com CSRF. Identidade de serviço WEB não permite inventar operador. CLI/TUI oferece login direto/segundo fator e armazenamento protegido de credencial; segredos não são argumentos de linha de comando nem saída JSON. Segundo fator, recuperação e parâmetros de senha serão exercitados em prova de compatibilidade, sem criptografia própria.

Cada requisição verifica sessão, vínculo organizacional e permissões atuais na autoridade SERVER. Trabalho é aceito quando a solicitação fica duravelmente persistida no SERVER e o SERVER devolve seu recibo/ID (DEC-071); confirmação de broker/AGENT não é necessária. Se o broker falhar, a entrega permanece pendente. Trabalho que ainda não chegou a esse commit é reavaliado contra autorização e estado atuais antes do aceite. Conforme DEC-070/071, suspender uma organização bloqueia somente o escopo dela, preserva acesso válido às demais organizações e não cancela trabalho dessa organização já aceito, mesmo que a entrega esteja pendente. Esse trabalho continua sujeito à autorização original, validade, referência temporal e políticas offline (DEC-020/035/036); a suspensão não renova autorização nem cancela efeitos já iniciados. Sessão interativa recebe encerramento, com efeito observado/auditado, quando a revogação atingir seu escopo. Revogação não desfaz ação já iniciada nem alcança instantaneamente AGENT isolado; offline segue pacote/validade e DEC-020/035/036. Papéis agrupam permissões por recurso/operação/escopo; administração global e vínculos em organizações são explícitos, sem papel global implícito por estar no mesmo host.

Isolamento central recomendado: PostgreSQL compartilhado, `organization_id` obrigatório nos dados organizacionais, FKs compostas, índices por escopo e RLS complementar. Papel de runtime não é proprietário, superusuário nem `BYPASSRLS`; cada transação recebe contexto organizacional autorizado, ausência de contexto nega acesso e conexão reutilizada não herda organização anterior. Workers usam a mesma fronteira. Identidades globais/vínculos têm caminhos específicos; operações entre organizações exigem autorização explícita e auditada. Sessão WEB usa schema/credencial restritos, sem acesso direto aos domínios. Objetos, cache, filas, diretórios locais e links temporários também precisam preservar escopo; conhecer um caminho ou prefixo isoladamente não autoriza acesso.

Alternativa de banco separado por organização oferece separação operacional maior, mas multiplica migrações, conexões e recuperação. Recomenda-se isolamento lógico inicial, reconhecendo que RLS não isola organizações contra comprometimento integral de um serviço autorizado a selecionar seus contextos. Para o AGENT compartilhado, propor SQLite, diretório de artefatos e chaves separados por organização, com cotas e contexto de execução obrigatórios. Isso reduz impacto de erro/corrupção, mas não isola contra comprometimento integral do processo. Instância exclusiva já aprovada em DEC-030 atende implantações que exigem fronteira operacional separada.

Mutação central grava domínio, auditoria e outbox na mesma transação; publicador envia ID estável ao JetStream, consumidor confirma após efeito/inbox duráveis. Falha do broker não transforma commit administrativo em falha fictícia; expõe entrega operacional pendente. Auditoria inclui ator, escopo, revisões, decisão e resultado, sem credenciais; runtime pode acrescentar eventos, não alterá-los/apagá-los. Manutenção tem autorização separada, sem promessa de imutabilidade contra administradores da infraestrutura.

Para artefatos, SERVER grava por padrão em diretório persistente local sob sua configuração de dados; não usar diretório temporário nem expor caminho físico ao AGENT. Reserva identidade/destino temporário por organização/coleta, verifica tamanho e integridade, finaliza o arquivo e confirma a referência no PostgreSQL; só esse ACK libera a pendência local. Estados intermediários são recuperáveis, com limpeza de órfãos sem remover referência confirmada. Raw cifrado, normalizado e sanitizado possuem hashes/referências distintos; não deduplicar entre organizações. Backend S3 é opcional e deve cumprir o mesmo contrato antes de habilitação. Readiness é específica por capacidade: falha no volume local pode bloquear backup sem impedir alteração de usuário disponível no banco; ausência de S3 não bloqueia a configuração padrão.

Fontes e limites: [OpenAPI](https://spec.openapis.org/oas/latest.html) descreve contratos, não autorização; [gRPC](https://grpc.io/docs/what-is-grpc/core-concepts/) oferece streams/deadlines, não rollback de efeitos; [RLS PostgreSQL](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) requer papéis/contexto corretos; [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) fundamenta uso de hash de senha maduro. Nenhuma biblioteca/versão específica foi instalada ou aprovada implicitamente.

Aceite: WEB parada com CLI/TUI autenticando/administrando; revogação, troca de organização em conexão reutilizada, tentativa cruzada por ID/objeto/fila, conflito de revisão, replay idempotente e interrupção em cada etapa outbox/inbox/objeto. Permissões e persistência devem ser reais, sem cache irrestrito ou mutação apenas enfileirada reportada como concluída.

## Contratos necessários antes do scaffold

| Contrato | Conteúdo mínimo | Verificação |
|---|---|---|
| API WEB/SERVER | Autenticação de serviço, organização, idempotência, versão, comando, erro e correlação | Consumidor antigo/novo e permissão cruzada |
| Sessão AGENT/SERVER | Identidade vinculada ao certificado, capacidades, epoch, heartbeat e revogação | Reconexão, duplicidade de identidade e downgrade |
| Dispatch | Job, tentativa, dispatch, lease, ativo, risco, snapshot e versão de modelo | Redelivery não repete dispatch conhecido |
| Evento | event_id estável, agent_id, boot_id, sequência, horário observado e recebido, organização | Duplicatas, buracos e eventos fora de ordem |
| Agenda offline | ID/versão, escopo, intervalo/calendário, validade, políticas/credenciais referenciadas e limites | Ocorrência local reconhecida na sincronização |
| Artefato | Tipo, tamanho, hashes por representação, encoding, cifra, upload e estado de finalização | Retomada, corrupção, quota e upload órfão |
| Coleção | collection_id, ativo, tipo, modelo, execução/origem offline, resultado e referência de versão | Coleta idêntica conta como coleta bem-sucedida |
| Avaliação | Policy/version, inputs/hash, contexto temporal, resultado, evidência e fingerprint | Reavaliação determinística |
| CLI/TUI | API utilizada, credencial, organização, códigos de saída, JSON e paginação | Uso interativo e automação sem TTY |

Campos de organização recebidos não são autoridade de autenticação: precisam corresponder à identidade autenticada e ao escopo permitido. Timeouts, tamanhos, janelas e quotas devem ser configuração tipada com validação.

DEC-030 permite AGENT exclusivo ou compartilhado entre organizações. A identidade do AGENT e seus vínculos autorizados precisam ser tratados separadamente: uma sessão autenticada não concede permissão genérica para qualquer organização informada no payload. Credenciais, agendas, trabalhos, resultados e pendências locais devem preservar o escopo de cada organização durante coleta, reinício e sincronização. Certificados, concessão/revogação de vínculos, organização da persistência e divisão de recursos permanecem a especificar; a escolha não determina um banco ou certificado por organização. As políticas de escrita offline, cofres e expiração continuam aplicadas por organização conforme DEC-020/021/026.

## Continuidade offline desde a primeira versão

Fluxo proposto para cumprir DEC-006:

DEC-014 fixa o horizonte offline em até **30 dias**. Carga, armazenamento e autorização local precisam ser dimensionados para essa janela; mecanismos e limites ainda dependem das decisões correspondentes.

1. SERVER disponibiliza atribuições, agenda versionada e modelos necessários ao AGENT. Define-se explicitamente o que pode continuar durante isolamento.
2. AGENT persiste o pacote de operação e a validade antes de confirmá-lo. DEC-021 permite cofre local cifrado abastecido pelo SERVER, cofre externo acessível sem o SERVER ou combinação explicitamente autorizada por organização. Proteção das chaves, provedores, validade e contingência permanecem em PEN-004; não pressupor cópia local ao selecionar somente o cofre externo.
3. AGENT inicia cada ocorrência com identificador estável, derivado do contrato aprovado de agenda/versão/ocorrência/ativo. Retransmissão preserva a identidade.
4. Limites por ativo, site e agente impedem sobreposição e excesso de tentativas de autenticação. Relógio monotônico mede durações; horários UTC preservam observação e recepção.
5. Conteúdo sensível é persistido cifrado; metadados de coleção e evento entram em transação local curta. Não manter transação SQLite durante SSH.
6. Reinício recupera agendas válidas, trabalhos e pendências. Estados de execução incerta não são tratados como sucesso.
7. Reconexão negocia versão, identidade e sessão. Eventos e objetos são reenviados com fluxo limitado; eventos atuais críticos não ficam atrás de todo o histórico.
8. SERVER confirma durabilidade somente no ponto definido pelo contrato. Eventos duplicados retornam confirmação consistente.
9. Projeções centrais consideram origem, ordem e freshness. Uma coleta antiga recebida tarde pode completar histórico sem substituir o estado mais recente.
10. AGENT só remove pendência após confirmação e política de retenção. DEC-025 exige preservar resultados ainda não sincronizados quando falta espaço, pausar novas coletas afetadas e sinalizar o problema. DEC-026 define a suspensão configurável por organização quando credenciais/autorizações expiram sem possibilidade de renovação, preservando resultados e sinalizando o motivo.

### Políticas aprovadas e casos ainda a definir

- **Credencial/autorização expirada sem renovação — aprovado em DEC-026:** política configurável por organização. O padrão suspende somente operações afetadas e continua as que possuem credenciais e autorizações válidas; a alternativa configurada suspende todas as operações da organização afetada. Preservar resultados e sinalizar expiração em ambos os modos, sem usar credencial/autorização vencida. Renovação, retomada, trabalhos em andamento e alcance sobre diagnóstico/sincronização permanecem a detalhar; não interromper outras organizações por essa política.
- **Revogação durante isolamento:** não existe conhecimento instantâneo de revogação sem comunicação. A validade da autorização offline limita essa janela; valor a aprovar.
- **Agenda removida no centro:** a antiga pode operar até expirar/reconectar. Definir limite aceitável, histórico da versão e reconciliação.
- **Troca de agente responsável:** evitar dois agentes coletando o mesmo slot sem coordenação; usar epoch de atribuição e janela de validade aprovada.
- **Catch-up:** decidir entre pular, consolidar ou executar ocorrências perdidas. Não disparar milhares de coletas ao voltar.
- **Relógio alterado:** não confiar exclusivamente no timestamp local para determinar a configuração atual. Monotonicidade durante um processo não prova tempo entre boots. DEC-036 suspende somente operações cuja validade temporal não possa ser comprovada até recuperar referência confiável, preservando resultados e sinalizando motivo, sem ampliar prazos. PEN-018 define o mecanismo da referência e sua proteção.
- **Disco cheio — aprovado em DEC-025:** preservar resultados ainda não sincronizados, pausar novas coletas que precisem de espaço e sinalizar a degradação. Não substituir pendências antigas por novas coletas. Reserva para eventos críticos, limiares e critérios de retomada são detalhamentos ainda propostos; jamais confirmar conteúdo não durável.
- **Escrita de configuração:** DEC-019 aprova restauração/correções manuais e correções automáticas na primeira versão. DEC-020 bloqueia escrita offline por padrão e permite habilitação explícita por organização somente para ações previamente autorizadas pelo SERVER, dentro do escopo e da validade definidos. Os 30 dias de coleta não fixam a validade da autorização de escrita. O contrato detalhado de execução e tratamento de resultados incertos permanece a especificar.

### Confiança offline — desenho aprovado em DEC-041

**Estado:** desenho agrupado preparado por Astra Alto e aprovado em DEC-041; política de validade em DEC-035 e conduta de tempo não confiável em DEC-036. PEN-004/013/018 continuam abertas quanto a valores, schemas, provedores e provas de viabilidade restantes. As decisões não fixam prazos por analogia com a coleta de 30 dias.

| Política de escrita offline analisada | Estado e definição do teto |
|---|---|
| A — Configurável por organização e tipo de ação | Aprovada em DEC-035: administrador autorizado define teto explícito obrigatório; cada autorização recebe prazo dentro do teto, sem permitir uso de credenciais vencidas |
| B — Máximo único do produto | Não escolhida: produto estabeleceria teto comum, permitindo prazos menores por organização |

Prazos maiores permitem mais autonomia e ampliam a janela em que alterações/revogações centrais ainda desconhecidas podem não produzir efeito no AGENT. Reinício ou reconexão sem nova autorização não renovam o prazo. Coleta/status e escrita possuem autorizações distintas; DEC-014 não concede 30 dias de escrita. Valores numéricos, padrões, classificação das ações e mecanismo de renovação serão apresentados no desenho conforme a política aprovada em DEC-035.

O desenho conjunto deverá detalhar:

- **Pacote de operação autenticado:** AGENT, organização, atribuições, versões de agenda/modelo, ações permitidas, validade e limites; preservar escopo por organização mesmo em instância compartilhada.
- **Credenciais, chaves e PKI:** manter os cofres aprovados em DEC-021, com proteção/recuperação/rotação em Linux e Windows, sem presumir TPM ou cópia local de cofre externo; definir reestabelecimento autenticado da comunicação quando a credencial de transporte expirar.
- **Tempo e reinícios:** referência temporal autenticada e medição monotônica durante execução; evidência persistida pode detectar regressão, mas não comprova sozinha tempo decorrido com a máquina desligada. Especificar fonte confiável independente do SERVER ou mecanismo local demonstrável na plataforma, com alternativa explícita quando a validade não puder ser comprovada.
- **Degradação e retomada:** preservar resultados, sinalizar motivo e impedir extensão de validade. Expiração comprovada segue DEC-026. Validade impossível de comprovar por falha temporal segue DEC-036: suspender somente operações dependentes até recuperar referência confiável, com diagnóstico próprio; a retomada exige comprovação de validade restante.
- **Aceite:** testar reinício, restauração de estado antigo, relógio regressivo, credencial vencida e reconexão, mantendo durabilidade e isolamento. Os 30 dias de continuidade exigem credenciais e referência temporal adequadas nas condições de implantação suportadas; suspensão prolongada não comprova cumprimento dessa janela.

**Conduta temporal aprovada em DEC-036:** suspender somente operações cuja validade não possa ser comprovada até recuperar referência confiável, preservando resultados e registrando “tempo não confiável”. A alternativa de permitir leituras em contingência com risco de expiração não detectada não foi escolhida. Nenhum modo pode reiniciar ou ampliar prazos automaticamente. Expiração comprovada segue DEC-026; suspensão por tempo indeterminado não é evidência de continuidade de 30 dias. Mecanismo de referência e condições de implantação permanecem em PEN-018.

### Agenda, credenciais e tempo — DEC-041

Recomenda-se pacote assinado por organização/AGENT, com atribuições, epoch, agenda/versionamento, modelos/políticas por hash, ações, referências de credencial, validade e limites. Persistir pacote completo antes do ACK; atualização é atômica, sem substituir versão válida por versão incompleta. Uma ocorrência tem identidade determinística por organização, ativo, agenda/versão e instante programado; tentativas conservam essa identidade. SERVER e AGENT usam a mesma definição de slot/fuso; UTC é a referência de execução, com calendário/fuso de autoria explícitos. Reinício materializa novas ocorrências válidas, não apenas recupera trabalhos recebidos.

Catch-up proposto: quando o próprio AGENT ficou indisponível, registrar lacunas e fazer uma coleta atual por agenda/ativo ao recuperar, com limites. Não inventar medições para horários perdidos nem produzir uma tempestade de trabalhos atrasados. Escrevendo, não reproduzir automaticamente ações vencidas/incertas; reavaliar condições atuais e autorização. Esse caso difere de isolamento do SERVER com AGENT ativo, no qual todas as novas ocorrências autorizadas continuam normalmente.

Transferência entre agentes: exigir liberação confirmada pelo anterior ou término comprovado da autorização de atribuição antes de conceder escopo sobreposto ao sucessor. Epoch central sozinho não impede um agente isolado de executar. Isso limita a velocidade de transferência durante isolamento — uma autorização longa pode exigir aguardar sua validade —, mas evita concorrência não controlada; transferência imediata que aceita esse risco é alternativa não recomendada. Escrita incerta exige reconciliação adicional. Aceitar resultados históricos da atribuição antiga com proveniência, sem regredir estado atual nem descartar resultados duráveis.

Cofres de DEC-021: criptografia autenticada para segredos/artefatos, chaves distintas por organização e abertura sob identidade do serviço ou provedor autorizado. Backups de dados não contêm sua própria chave de abertura; recuperação de chaves é procedimento separado, testado. No Windows, proteção do sistema operacional vinculada à identidade de serviço; no Linux, segredo de serviço montado/provisionado com permissões restritas ou provedor externo. Proteção de arquivo não equivale a proteção contra administrador do host. Não exigir TPM como pressuposto universal. Modo só externo não cria cópia local/fallback; pré-verificação precisa demonstrar acesso ao provedor após reboot sem SERVER, validade e condições de renovação. Indisponibilidade do cofre bloqueia operações dependentes e informa esse motivo; expiração comprovada segue DEC-026.

PKI proposta: raiz fora do serviço SERVER, emissor restrito e finalidade separada entre certificado de transporte, assinatura de pacotes e chaves de cifra. Certificado identifica AGENT; vínculos assinados autorizam organizações, sem certificado por organização obrigatório. Enrollment usa autorização de uso único de administrador e prova de posse da chave; não libera segredos antes da vinculação. Renovar online enquanto identidade válida. Identidade vencida/perdida exige reenrollment autorizado e reconciliação, sem ignorar validade do certificado. Preparar validade/renovação para a janela offline; continuidade local não depende do emissor disponível, mas retorno do transporte precisa de identidade válida ou recuperação concluída. Ferramentas de emissão/recuperação pertencem ao componente SERVER, sem quarto projeto obrigatório; emissor externo compatível é possibilidade de implantação.

Tempo após reboot: propor fonte NTS na infraestrutura local, independente do SERVER e acessível durante seu isolamento, sem Internet pública obrigatória. Na preparação online, estabelecer confiança temporal/material NTS e persistir o necessário de modo protegido; após reboot, exigir resposta autenticada nova, tratando atraso, incerteza, deriva e suspensão do sistema. Usar intervalo temporal conservador: operação só começa se todo o intervalo comprovado estiver dentro da validade. Monotonicidade durante processo não prova tempo desligado. A negociação NTS inicial também depende de certificados; se precisar negociar novamente sem comprovar a validade, não desabilitar verificação para prosseguir. Rotação, persistência e recuperação das chaves/cookies da fonte precisam ser demonstradas no laboratório. Fonte: [RFC 8915, inclusive seção 8.5](https://www.rfc-editor.org/rfc/rfc8915.html#section-8.5).

Alternativa temporal: referência local protegida com continuidade entre desligamentos comprovada no hardware utilizado. Não é presumida em qualquer x86_64 nem substituída por último timestamp salvo. Fonte temporal acessível ou mecanismo local comprovado é condição proposta de implantação para validar os 30 dias com reinícios; não é quarto componente Tarântula nem dependência do SERVER. Sem comprovação, aplicar DEC-036; suspensão segura prolongada não satisfaz o aceite de continuidade. A prova de compatibilidade do plano deve demonstrar viabilidade de NTS em Rust/Linux/Windows e o bootstrap seguro antes de implementar a autonomia de produção.

Validade de leitura/agenda e credenciais deve cobrir os 30 dias nas condições de aceite, incluindo incerteza temporal e recuperação; esse dimensionamento não autoriza prolongar uma credencial expirada. Escrita usa teto obrigatório por organização/tipo, sem valor numérico universal, prazo explícito, ação/modelo/ativo/parâmetros e identidade estáveis. Validar antes de cada etapa mutante e usar orçamento de duração para controlar o envio e não iniciar novas etapas fora da autorização. Limites/cancelamento locais não garantem interromper efeito já iniciado no equipamento; extrapolação sem resultado comprovado exige reconciliação. Compensação é outra escrita e também precisa de autorização. Persistir intenção antes do envio; se a conexão cair depois, estado incerto exige leitura autorizada de reconciliação ou decisão contextual, nunca repetição cega.

Aceite: 30 dias de novas coletas/status sob carga documentada, reboot/relogio regressivo/estado restaurado, rotação temporal, validade vencida, falha de cofre, disco cheio, transferência e escrita interrompida. Necessidades de fonte temporal, armazenamento, chaves e equipamentos são requisitos do laboratório, não recursos disponíveis presumidos. Bloqueio de validação deve ser informado como tal.

### Dimensionamento a preencher com dados reais

Requisito confirmado: **suportar milhares de ativos, com volume variável e sem estimativa inicial precisa** (DEC-015). A indicação anterior acima de 10.000 é referência de avaliação, não previsão fixa de implantação. Definir perfis de carga e distribuição por AGENT para dimensionamento e benchmarks; não aplicar o total da instalação ao dimensionamento de cada agente. A arquitetura deve permitir crescimento, mas os mecanismos concretos de escala e os limites validados ainda serão especificados.

`spool necessário ≈ ativos × coletas/dia × dias offline × bytes médios por coleta persistida + metadados + reserva`.

Usar **30 dias** na janela offline (DEC-014), com bytes medidos após compressão/cifra; incluir inventário/status e arquivos temporários de upload. Deduplicação pode reduzir uso, mas não deve ser requisito para caber no pior caso. Dimensionar o horizonte solicitado sob carga acordada; retenção e conduta após esse prazo ainda serão definidas.

## Persistência e consistência

- `config_collections` registra cada coleta; `config_versions` representa conteúdo/revisão; `asset_configuration_state` é projeção de leitura. Mesma configuração não deve apagar evidência de que o backup foi realizado.
- Objetos raw, normalizados e sanitizados têm semânticas e hashes separados. Dados de organizações distintas não devem compartilhar deduplicação que revele igualdade de segredos.
- Proposta de pipeline: limitar entrada → preservar raw → normalizar com versão do modelo → sanitizar → calcular hashes adequados → comprimir → cifrar → persistir. A ordem exata e os hashes autenticados são parte do contrato.
- Outbox transacional evita salvar intenção sem publicar; inbox impede efeitos duplicados. Deduplicação do broker não substitui integridade no consumidor.
- Finalização do objeto e commit da coleção exigem estados recuperáveis: upload iniciado, objeto validado, registro confirmado, projeção atualizada. Coletor de órfãos respeita retenção e referências.
- FK composta com organização, índices coerentes e autorização são necessários. RLS pode complementar, mas precisa de contexto correto em pools e workers.
- Retenção central aprovada em DEC-027: configurações/backups já sincronizados seguem políticas por organização, com prazo e/ou quantidade de versões e proteção explícita contra exclusão automática. Valores padrão, combinação dos critérios e referência temporal para sincronização atrasada permanecem a especificar. Não aplicar essa retenção a pendências do AGENT nem presumir que também define retenção de logs/auditoria.
- Retenção não pode quebrar silenciosamente referências, cadeia de integridade ou evidências de conformidade. Versão protegida e conteúdo ainda referenciado precisam ser preservados. Definir proteção/desproteção autorizada, tombstones/checkpoints e purga auditada; o mecanismo de proteção não está escolhido.

### Integração Git opcional aprovada

O mockup aprovado apresenta “Manter tudo (Git)” e um repositório remoto conectado com envio a cada backup em `Tarantula App.dc.html`, linhas 576/589. DEC-037 aprova integração Git opcional por organização na primeira versão; frequência e contratos detalhados permanecem em PEN-012. Telnet foi aprovado separadamente em DEC-038.

Capacidade aprovada em DEC-037, após proposta de Astra Alto: exportar versões autorizadas das configurações a repositório escolhido, mantendo registros centrais e armazenamento persistente local do SERVER como histórico operacional independente. Backend S3 é opcional por DEC-044; Git não substitui a cópia canônica no SERVER. A alternativa de não oferecer integração Git na primeira versão não foi escolhida.

Backup central confirmado e estado de exportação Git são resultados distintos: falha no destino deve aparecer como exportação pendente/com erro. Retenção central de DEC-027 e retenção no repositório têm contratos próprios; exclusão central não garante remoção do histórico no destino. “Manter tudo (Git)” não determina retenção ilimitada obrigatória. Conteúdo permitido para exportação, proteção de segredos, credenciais do destino, configuração de branch, frequência e política de reenvio ainda serão especificados antes de habilitar a integração. Nenhum repositório externo foi conectado nesta preparação.

Telnet aparece desabilitado e restrito a equipamentos legados marcados no mockup, linha 598; DEC-038 aprova a capacidade com habilitação explícita por organização e ativo.

### Telnet legado opcional aprovado

DEC-038 aprova suporte opcional na primeira versão para coleta e alterações autorizadas, habilitado explicitamente por organização e ativo legado e desligado por padrão, conforme proposta de Astra Alto. Habilitar o transporte não concede permissão de alteração: continuam aplicáveis confirmação manual, regras automáticas e autorizações offline/validade de DEC-019/020/035/036. As alternativas de restringir a coleta/status ou não oferecer Telnet na primeira versão não foram escolhidas.

Telnet tradicional normalmente expõe credenciais e conteúdo da sessão; extensões de segurança exigem habilitação explícita e verificação da negociação. Restringir a coleta não elimina essa exposição. Fonte: [RFC 4248, seção 3](https://www.rfc-editor.org/rfc/rfc4248.html#section-3). O desenho deverá detalhar negociação, sessões, credenciais, limites e evidências de compatibilidade; a aprovação da capacidade não comprova suporte a equipamentos nem autoriza acesso a redes reais.

## DeviceModel e Policy

DEC-016 exige suporte a todos os fabricantes atuais e extensão para fabricantes/modelos futuros. A lista inicial de marcas não é uma restrição arquitetural. DEC-017 aprova o mecanismo híbrido: modelos configuráveis para equipamentos que usam protocolos existentes e conectores Rust para novos protocolos ou comportamentos especiais. Os formatos, contratos e meios de distribuição ainda serão especificados. Extensibilidade não prova compatibilidade automática; documentar capacidades e evidências por modelo/firmware, preservando a execução de coletas em Rust (DEC-012).

Uma única semântica canônica deve substituir exemplos divergentes entre SDDs. Preferir schema estrito, rejeição de chaves desconhecidas, YAML limitado, limites de tamanho/profundidade e regex controlada. Não interpretar templates como linguagem de execução geral.

Proposta: modelo descreve coleta e ações disponíveis; política descreve o que avaliar, sem transportar comandos arbitrários. Ações de remediação referenciam ações publicadas do modelo e passam pelo fluxo de autorização de mudança. DEC-019 confirma restauração/correções manuais com solicitação e confirmação de operador autorizado e correções automáticas por regras/permissões previamente definidas, sem confirmação por execução automática. Separar avaliação, decisão autorizada e execução permite auditar os dois fluxos; o contrato detalhado ainda será especificado.

Todo resultado precisa diferenciar aprovação, violação, não aplicável e dados insuficientes/erro. Ausência de dado não equivale a conformidade. Inputs devem carregar validade e proveniência. Regras temporais recebem horário de avaliação explícito para reprodutibilidade.

Packs requerem manifesto, dependências travadas, assinatura, confiança no publicador e rollback. Assinatura comprova origem, não ausência de defeitos; fixtures e revisão continuam necessárias.

## Capacidades da primeira versão — contratos de DEC-041

**Estado:** recomendações técnicas aprovadas em DEC-041 para PEN-002/003/012; schemas, parâmetros e evidências continuam a detalhar. Capacidades de DEC-016/019/022/037/038 não são opcionais no escopo da entrega; habilitação operacional pode ser opcional por organização. Nenhum protocolo genérico comprova suporte a todos os modelos de um fabricante.

### Modelos, protocolos e cobertura

Recomenda-se modelos declarativos em JSON, com schema versionado, sem scripts embutidos, produzidos/validados pelas ferramentas do SERVER e interpretados em Rust pelo AGENT. YAML limitado é alternativa de autoria com conversão obrigatória ao mesmo formato canônico; não manter dois motores semânticos. Herança/reutilização de trechos é resolvida na publicação, com ciclos rejeitados e bundle imutável referenciado por hash. Conectores especiais são crates Rust compiladas no AGENT, com registro explícito de capacidades; não carregar bibliotecas nativas arbitrárias em runtime na primeira versão. A alternativa de plugins binários dinâmicos ampliaria riscos de ABI, publicação e isolamento sem necessidade demonstrada.

Cada modelo declara identificação, famílias/firmwares conhecidos, transporte, descoberta de capacidades, coleta, parsing/normalização, sanitização, paginação/prompts, limites e ações tipadas de escrita. Parâmetros possuem tipos e validação específicos do protocolo; nenhuma interpolação passa por shell do sistema hospedeiro. A política de conformidade referencia dados e ações publicadas, não injeta código/comandos de sistema. Modelos/comportamentos repetidos reutilizam o mesmo conector. Python auxilia geração de fixtures, verificadores e integrações, mantendo coleta em Rust.

| Transporte/capacidade propostos | Uso e controle |
|---|---|
| SSH | CLI de equipamentos, coleta e ações publicadas; host key conhecida ou enrollment autorizado, nunca aceitação silenciosa de chave alterada |
| Telnet | Capacidade aprovada em DEC-038; opt-in por organização e ativo legado, permissões de operação independentes; negociação limitada e fixtures de protocolo |
| SNMPv3 autenticado e cifrado | Inventário, status, interfaces e vizinhança; perfis/credenciais separados por organização. SNMPv1/v2c somente como perfil legado explicitamente aprovado no desenho, desabilitado por padrão |
| NETCONF sobre SSH | Configuração/capacidades; usar lock, candidate, validação/commit confirmado somente quando anunciados pelo equipamento. Outros transportes requeridos por modelos seguem extensão Rust |
| RESTCONF e APIs HTTPS de fabricante | Endpoints e schemas por modelo/versão; validação TLS, limites, autenticação e operações declaradas; não aceitar URLs arbitrárias vindas do conteúdo coletado |

A matriz de cobertura terá fabricante, família/modelo, firmware, protocolo, coleta, status, backup/restauração, ações, terminal, descoberta/topologia, fixtures e evidência física. Estados propostos: requerido, em desenvolvimento, validado em simulador, validado em equipamento, falha conhecida e não aplicável. A lista é aberta; não existe recorte autorizado para apenas seis fabricantes. Antes do aceite, construir catálogo rastreável dos fabricantes atuais e identificar lacunas de modelos/firmwares. Um resultado “não testado” não pode virar “suportado” nem autorizar lançamento com redução silenciosa de DEC-016. Cobertura física exige acesso autorizado a equipamentos; disponibilidade desse laboratório não foi presumida.

### Conformidade, restauração e correções

Políticas possuem revisões imutáveis, ciclo rascunho/publicada/retirada, escopo, severidade, exceções com validade e condições tipadas. O motor inicial proposto oferece presença/ausência, comparação de campos normalizados e regex com limites de entrada/execução; não incorpora linguagem de programação geral. Resultados canônicos propostos: conforme, violação, não aplicável, dados insuficientes e erro. Avaliação referencia coleção, versão do modelo/política e horário/contexto, preservando explicação e evidência sanitizada. Diff compara representações da mesma classe; normalização não altera o backup bruto restaurável.

Restauração/correção usa ação publicada, parâmetros validados, pré-condições e verificação posterior. Solicitação manual apresenta ativo/organização, ação, origem, versão desejada, impacto e confirmação contextual do operador autorizado. Fluxo automático usa regra/permissão predefinida sem confirmação por execução, conforme DEC-019. Autorizações amarram ação/modelo, escopo, validade e pré-condições; habilitar transporte ou escrita offline não as substitui. Comparar estado esperado antes de aplicar; divergência exige nova avaliação, sem sobrescrever alteração recente às cegas. Travar operações conflitantes por ativo e limitar tentativas/ciclos de remediação.

Estado de mudança proposto: solicitada → autorizada → preparada → iniciada → verificada/concluída, falhou ou resultado incerto. Registro local de início precede efeito externo. Queda após envio não prova falha nem permite repetir automaticamente; reconciliar por leitura quando seguro ou exigir decisão contextual. Alguns equipamentos não oferecem transação/rollback; registrar essa capacidade sem prometer atomicidade universal. Cancelamento encerra intenção futura, mas não desfaz efeitos já produzidos.

### Terminal, descoberta e topologia

Terminal WEB: abertura pela API comum exige sessão/organização, ativo e permissão específica para comandos interativos, com confirmação contextual. SERVER emite ticket de uso único para canal WebSocket e coordena o fluxo pelo AGENT; o navegador não recebe credenciais do ativo nem acessa shell do hospedeiro AGENT. Prazo, inatividade, concorrência, limites de saída e revogação são controlados. Reconexão não reabre silenciosamente sessão nem reenvia teclas. A sessão interativa autoriza seu escopo explícito; não é possível garantir classificação de todo comando por simples filtro textual. Auditoria registra abertura/encerramento, identidade, destino e motivo; gravação de conteúdo é política explícita, cifrada e restrita, sem registrar senhas/teclas como log comum. Tratar sequências de terminal e links como entrada não confiável.

Descoberta: organização define CIDRs/endereços permitidos, AGENT, protocolos, credenciais, portas, concorrência e janela. Não há varredura automática de redes não cadastradas. Tarefas usam conexão TCP e consultas autenticadas onde adequadas; ICMP que exija privilégio adicional precisa de mecanismo mínimo revisado, sem executar todo o AGENT como administrador por conveniência. Resultados são candidatos com proveniência; associação/criação no inventário passa por operador autorizado ou regra previamente cadastrada. Endereços sobrepostos de organizações distintas não fundem ativos. Identidade usa evidências como serial/chassis e identificadores dos protocolos, preservando ambiguidades.

Topologia: combinar observações de interfaces e vizinhança (por exemplo LLDP/CDP por coleta autorizada), inventário e relações manuais, sem inventar enlaces pela proximidade dos IPs. Cada relação informa origem, coleta, horário, confiança e estado observado/inferido/manual/obsoleto. Mudança de nome/IP não apaga identidade física confirmada; conflito fica explícito para reconciliação. Consulta, descoberta, terminal e escrita têm permissões próprias.

### Retenção central e exportação Git

Proposta de semântica para DEC-027: política por organização/ativo com idade máxima, quantidade mínima de versões recentes a manter ou ambas; havendo ambas, excluir somente quando ultrapassar a idade **e** estiver fora da quantidade protegida. Versões explicitamente protegidas e conteúdo necessário a referências retidas não são purgados. Idade conta da confirmação central durável, para não eliminar imediatamente sincronização atrasada; preservar também horário original da observação. Mostrar estimativa de espaço e efeito antes de alterar política. Valores são configuração administrada, sem prazo/quantidade universal embutidos; implantação deve registrar política inicial antes da coleta operacional.

Purga é tarefa auditada em fases: marcar elegíveis, revalidar proteção/referências, apagar conteúdo sem referência e finalizar metadados/tombstones. Coleta bem-sucedida sem mudança de conteúdo mantém registro próprio; quantidade de versões mede revisões de conteúdo, não quantidade de coletas. Política de logs, status, auditoria, transcrições e tombstones é separada; apresentar parâmetros no plano de operação. Esta retenção nunca alcança pendências não sincronizadas do AGENT.

Git: propor envio por backup confirmado, configurável por organização, com destino/branch explicitamente escolhidos, fila persistente, backoff e identidade estável da versão. Exportação sanitizada é padrão proposto; conteúdo bruto requer política/permissão explícitas de exportação de segredos e destino autorizado. Sanitização é validada por modelo e não deve ser apresentada como garantia de detectar qualquer segredo desconhecido. Repositório de trabalho isolado por organização, envios serializados por destino, sem force-push para resolver conflito. Indisponibilidade/divergência do remoto mantém pendência visível e não reverte backup central. Exclusão no S3 não apaga histórico Git; política do destino e cópias externas precisam de tratamento próprio. Não conectar destinos reais nesta fase.

Aceite do bloco: fixture e equipamento autorizado para cada capacidade declarada, modelos malformados rejeitados, nenhuma permissão transferida entre organizações, resultado incerto sem repetição cega, terminal sem acesso ao hospedeiro, descoberta fora do escopo bloqueada, topologia com proveniência, retenção protegida e Git com falha/reenvio independente do backup.

## Implantação e aceite — desenho aprovado

**Estado:** modalidades e matriz x86_64 aprovadas em DEC-039/040, formatos `.deb`/`.msi`/OCI e perfis/critérios de ensaio aprovados em DEC-041. Geradores, base OCI/runtime, hardware, parâmetros operacionais e provas permanecem em PEN-003/010. macOS futuro continua conforme DEC-018.

| Modalidade de instalação analisada | Estado e organização |
|---|---|
| A — Nativa para ambos e contêiner Linux opcional para SERVER | Aprovada em DEC-039: SERVER/AGENT nativos como serviços em Linux/Windows; contêiner Linux opcional para SERVER |
| B — Somente nativa para ambos | Não escolhida: deixaria a modalidade de contêiner para etapa futura |

O desenho consolidado deverá detalhar serviço, atualização e recuperação para a matriz aprovada abaixo. Artefato disponível, compilação concluída, testes executados e plataforma validada são evidências diferentes. Contêiner Linux hospedado em Windows não valida um binário Windows. Runtime de contêiner e formatos de pacotes permanecem a especificar.

### Matriz inicial aprovada — DEC-040, pergunta 30

Preparada por Astra Alto, conferida nas fontes oficiais e aprovada pelo usuário na opção A em 13/10/2026. **Base x86_64 aprovada; ARM64 não incluído na matriz inicial.** A escolha abrange os sistemas e componentes da tabela, não apenas a CPU.

| Sistema aprovado | Componentes e modalidade | CPU aprovada | Alternativa ARM64 não escolhida |
|---|---|---|---|
| Ubuntu Server 24.04 LTS e 26.04 LTS | SERVER e AGENT nativos como serviços | x86_64 | Ambos nativos em ARM64 |
| Hosts Linux de referência: Ubuntu Server 24.04/26.04 LTS | SERVER em contêiner Linux opcional | x86_64 | Imagem e execução ARM64 |
| Windows Server 2025 Standard/Datacenter | SERVER e AGENT nativos como serviços; validar Server Core e Desktop Experience | x86_64 | Não proposta; os requisitos oficiais são x64 |
| Windows 11 Pro 25H2 e 26H2 | AGENT nativo como serviço | x86_64 | AGENT nativo ARM64 |

Ubuntu é a distribuição aprovada para validação inicial; outras distribuições não foram avaliadas e não são declaradas incompatíveis. SERVER Windows fica em Windows Server 2025 na matriz inicial; SERVER em Windows 11, outras edições/versões e outras CPUs exigem nova aprovação. macOS permanece futuro (DEC-018). As versões listadas são combinações para validação, não uma promessa de compatibilidade com qualquer versão posterior.

Fontes: [ciclo Ubuntu](https://ubuntu.com/about/release-cycle), [ciclo Windows Server 2025](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025), [requisitos Windows Server](https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements), [ciclo Windows 11 Home/Pro](https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro) e [targets Rust](https://doc.rust-lang.org/stable/rustc/platform-support.html). Os targets GNU Linux e MSVC Windows x86_64/ARM64 possuem Tier 1 com ferramentas de host no Rust; isso não comprova compatibilidade das dependências futuras nem do Tarântula. Justificativas e limites em [FONTES](../analise/FONTES.md).

Para cada combinação aprovada, o plano deverá verificar instalação e serviço, permissões e isolamento, persistência/reinício, atualização e recuperação, coleta e sincronização offline. Eventual ampliação ARM64 exige aprovação e evidência em ambiente representativo; compilação cruzada ou emulação isolada não basta para declarar a operação validada. Formatos de pacote, base da imagem, runtime, infraestrutura de laboratório/CI e versões das dependências continuam pendentes; a aprovação da matriz não os escolheu implicitamente.

Alternativas apresentadas: **A**, aprovar a matriz base x86_64 (escolhida); **B**, aprovar a mesma matriz com as ampliações ARM64 indicadas (não escolhida); **C**, ajustar sistemas, componentes, versões ou CPUs antes de aprovar (não escolhida). A aprovação não autoriza acesso a equipamentos reais nem comprova implementação.

Perfis de carga propostos: crescimento progressivo de ativos/organizações, distribuição por AGENT, frequência de coleta/status, tamanhos persistidos, concorrência e agentes exclusivos/compartilhados. Milhares de ativos são requisito; acima de 10.000 permanece referência de avaliação, sem número inicial presumido ou capacidade já demonstrada. Limiares de aceite e recursos necessários serão apresentados para revisão.

Laboratório e aceite propostos: simuladores e equipamentos autorizados que representem protocolos/comportamentos distintos; operação contínua, 30 dias offline, reinícios, armazenamento insuficiente, validade temporal, reconexão e sincronização acumulada. Medir recursos, atrasos e integridade; registrar cobertura por modelo/firmware separadamente dos resultados de escala. Nenhuma modalidade foi instalada ou validada nesta preparação.

### Pacotes, configuração e recuperação — proposta

Recomenda-se pacote `.deb` para Ubuntu com unidade systemd e instalador Windows `.msi` com integração ao Service Control Manager, ambos x86_64. Conta de serviço sem login, privilégios mínimos e diretórios de dados separados do executável. AGENT Windows 11 usa o mesmo contrato de serviço. Binário portátil pode auxiliar diagnóstico, mas não substitui teste dos instaladores/serviços. Ferramentas geradoras e assinatura dos artefatos serão escolhidas na etapa de compatibilidade; certificados de assinatura reais não são presumidos. Artefatos de desenvolvimento sem assinatura não contam como distribuição de produção validada.

SERVER em contêiner: propor imagem OCI Linux sem credenciais embutidas, execução com usuário sem privilégios, filesystem de aplicação somente leitura e diretórios graváveis explícitos. Docker Engine/Compose e Podman são candidatos a validar; a aprovação da imagem não certifica automaticamente ambos. Escolher runtime de referência e base de imagem na prova de compatibilidade, apresentando resultado antes de fixar o plano de distribuição. Dependências PostgreSQL/NATS são serviços próprios, com identidades/volumes/backup separados; armazenamento S3 é uma opção adicional, não um serviço obrigatório. A modalidade nativa do SERVER se refere ao seu serviço Rust, sem exigir nuvem nem declarar todas as dependências nativas no mesmo host Windows. Implantação pode hospedar dependências acessíveis em outra máquina/VM Linux autorizada, sem confundir isso com validação do SERVER Windows.

Configuração de bootstrap: arquivo tipado/validado com endpoints, identidade da instância, caminhos e referências de segredos. Configurações operacionais por organização/ativo são administradas pela API comum, versionadas e auditadas; limites de infraestrutura não podem ser ampliados por usuário de organização. Credenciais reais vêm de proteção do SO/provedor autorizado, nunca de arquivos de exemplo ou Git. `doctor` verifica versão, conectividade às dependências permitidas, persistência, espaço, certificados e tempo, com saída sanitizada e sem conectar automaticamente a ativos.

Upgrade: entrar em manutenção quando necessário, verificar backup e compatibilidade, aplicar migração explícita, trocar binário/imagem e verificar readiness por capacidade. Modelos/políticas/configuração conservam revisão anterior para recuperação. Rollback de binário só ocorre se schema/contrato permanecer compatível; caso contrário restaurar cópia coordenada sob procedimento autorizado. Não prometer downgrade automático nem executar migração destrutiva no simples início do serviço.

Backup da plataforma inclui PostgreSQL, volume local de artefatos e catálogo de referências, configuração necessária, PKI/chaves recuperáveis sob custódia separada e estado relevante de mensageria/outbox. Se um backend S3 opcional estiver habilitado, incluir sua política de cópia/recuperação. Restaurar em ambiente isolado, conferir IDs e efeitos antes de habilitar despacho; servidor restaurado não assume que trabalhos antigos podem ser repetidos. No AGENT, recuperação preserva spool/IDs e exige comprovar novamente confiança temporal/identidade, sem importar chave de outra organização. RPO/RTO e retenção de auditoria/status/logs serão parâmetros operacionais explícitos por instalação; não há SLA numérico aprovado.

### Perfis e condições de aceite propostos

Os números abaixo são vetores sintéticos de ensaio, **não limites do produto, estimativa inicial de clientes, defaults operacionais ou capacidade já comprovada**. Registrar CPU/RAM/disco, versões, latência, largura de banda, quantidade/distribuição de agentes, organizações e tamanho persistido em cada execução. Lab/CI não estão presumidos disponíveis.

| Perfil proposto | Carga e objetivo |
|---|---|
| Funcional | Duas organizações e AGENT exclusivo/compartilhado, ativos simulados com comportamentos distintos; todas as jornadas de autorização/erro |
| Escala central | Progressão de 1.000, 5.000, 10.000 e 20.000 ativos totais, distribuídos entre agentes/organizações; acrescentar pontos conforme recursos/resultado, sem teto arbitrário |
| Dados | Configurações sintéticas de 50 KiB, 250 KiB e 2 MiB; saídas/status medidos separadamente, versões iguais e alteradas, bursts e artefatos grandes |
| Cadência | Combinar coletas a cada 6/24 horas e status a cada 1/5 minutos; variar concentração de horários e concorrência. São entradas de teste, não agenda imposta ao cliente |
| Offline | 30 dias por AGENT sob perfil acordado, SERVER ausente antes dos novos slots, reinícios, referência temporal e credenciais válidas; medir todo o conteúdo/metadado realmente persistido |
| Reconexão | Upload acumulado, ACK perdido, reentrega, objetos parciais/corrompidos e status atual concorrente; limitar fluxo sem perder pendência ou regredir estado |
| Falha/recuperação | Disco cheio, cofre/tempo/broker/banco/objetos indisponíveis, mudança de relógio, certificado/autorizações expirados e upgrade/restore por plataforma |

Dimensionamento usa carga por AGENT, representações realmente armazenadas, status/inventário, metadados, WAL, arquivos temporários e reserva operacional. Não presumir que compressão/deduplicação tornará suficiente um disco escolhido sem medição. Testes com relógio virtual exercitam transições/expiração; não substituem o ensaio contínuo real de 30 dias para a declaração final de autonomia. Ensaio de escala com simulador não certifica equipamentos físicos.

Critérios de correção propostos: nenhuma perda de resultado cujo commit/ACK durável foi confirmado; nenhuma operação cruzada entre organizações; nenhuma escrita repetida cegamente em estado incerto; replay de evento produz um efeito lógico; coleta antiga não regride estado atual; nenhum segredo em logs/fixtures/exports sem permissão; disco cheio preserva pendências e pausa novas operações afetadas. Coletas não realizadas aparecem como lacuna/falha, nunca sucesso fabricado.

Critérios de desempenho: sob cada perfil e orçamento de recursos registrados, filas não crescem indefinidamente em regime estável; sincronização acumulada converge sem bloquear observação atual; medir throughput, p50/p95/p99, tempo de coleta, atraso de sync, ocupação do spool e CPU/RAM/IO. Os limiares quantitativos de latência/tempo de drenagem e o hardware de referência serão propostos com o primeiro benchmark reproduzível e aprovados antes do aceite, sem alegar SLA com base apenas no desenho.

Entrega inicial passa por todas as capacidades previstas no roadmap, matriz de plataformas e cobertura explicitamente validada; laboratório autorizado comprova coleta, escrita/resultado incerto, terminal, descoberta/topologia e Git. Se faltar equipamento/tempo/hardware, registrar evidência ausente e levar a lacuna ao responsável, sem reduzir requisito ou declarar release completo.

### WEB e evidência visual — contrato de integração proposto

Laravel atua como adaptador de interface: controllers/services consomem a API comum, páginas Inertia recebem view models tipados e Vue 3 apresenta os estados. Reutilizar FlyonUI com inicialização/descarte controlados, tokens e SVGs extraídos, sem runtime React/Babel/support.js do mockup. Formulário local ajuda interação; autorização e consistência finais ficam no SERVER. Paginação/filtros são centrais; evitar carregar milhares de ativos no navegador. Alertas em tempo real e terminal não podem instalar um segundo scheduler administrativo em PHP.

Preservar marca, Manrope/JetBrains Mono, paleta, medidas, temas, densidades e responsividade de [REFERENCIA-VISUAL](../design/REFERENCIA-VISUAL.md). Fontes/ícones precisam de distribuição local com licença verificada, sem depender de CDN para uso em redes restritas. Bibliotecas de gráficos, editor/diff e terminal serão escolhidas por compatibilidade/necessidade na prova WEB, preservando FlyonUI e evitando componentes duplicados. Mockup continua autoridade visual; dados de demonstração não viram produção.

Estados obrigatórios por jornada: carregando, vazio, falha, permissão insuficiente, dados atrasados, AGENT offline, SERVER/dependência indisponível e operação aceita/em andamento/concluída/incerta. Ações de equipamento sempre informam organização/ativo/escopo; terminal offline aparece indisponível, não como sessão simulada. Comparar implementação renderizada aos mesmos viewports/temas da referência, com teclado, foco, zoom e mobile. Ajustes necessários de acessibilidade que alterem a referência são apresentados para revisão, sem redesenho estético silencioso.

### Alcance da aprovação conjunta — DEC-041

DEC-041 aprova o desenho e permite preparar o plano executável com etapas de prova de compatibilidade, schemas/contratos detalhados, implementação e verificação. Não significa aprovação de dependências exatas ainda não resolvidas, infraestrutura real inexistente, acesso a redes, publicação ou funcionalidade validada. DEC-042 inclui Laragon/WSL como ambientes auxiliares. Remoto/licença/releases e atualização do Impeccable permanecem pendências próprias. Escolhas materiais novas identificadas nas provas retornam ao responsável antes de substituição/implementação correspondente; execução aguarda plano aprovado.

## Status, CLI/TUI e operação

DEC-022 inclui terminal remoto pela WEB, descoberta de ativos em redes autorizadas e topologia na primeira versão. Fluxo proposto conforme DEC-034: WEB apresenta operações e propaga identidade/organização; SERVER aplica autorização final e coordena sessões/resultados; AGENT acessa equipamentos dentro do escopo permitido. Ainda serão definidos os contratos de sessão, protocolos/limites da descoberta e fontes das relações de topologia. A apresentação deverá preservar a origem e a idade da evidência, distinguindo conexões observadas de inferidas. O terminal WEB é uma capacidade distinta da CLI/TUI administrativa do SERVER.

DEC-018/039/040 confirmam SERVER/AGENT nativos nas combinações x86_64 da matriz acima e SERVER em contêiner Linux opcional, com macOS futuro. O desenho deverá acomodar diferenças de serviço, caminhos, permissões e persistência. Pacotes/imagens, runtime e procedimentos de atualização/recuperação permanecem em PEN-010.

Separar estado administrativo, alcançabilidade, autenticação, coleta, conformidade, presença do agente e idade da evidência. Um agente desconectado não prova que seus ativos estão inacessíveis. A UI deve mostrar última observação e atraso de sincronização.

Escopo confirmado em DEC-029: operação e diagnóstico, administração de agentes, coletas/backups, solicitação de restaurações/correções e gerenciamento de usuários, permissões, inventário, políticas e agendas, tanto pela CLI quanto pela TUI. `status`, `agents`, `jobs`, `backups`, `sync` e `doctor` são apenas exemplos propostos de comandos, não um limite ao escopo aprovado. Nomes, telas, autenticação e contratos de acesso remoto/local continuam em PEN-014. Comandos remotos utilizam API autenticada; tarefas locais de serviço não ganham implicitamente acesso administrativo. Mutação respeita as mesmas autorizações: confirmação contextual para operações manuais e regras/permissões previamente definidas para correções automáticas (DEC-019). Saída JSON e códigos estáveis são propostas para automação sem raspagem da TUI.

HA pode ser posterior, mas idempotência, IDs estáveis, durabilidade e fronteiras de autorização precisam nascer no núcleo. A infraestrutura de backup da própria plataforma deve incluir banco, objetos, chaves e catálogo de versões, com recuperação exercitada.
