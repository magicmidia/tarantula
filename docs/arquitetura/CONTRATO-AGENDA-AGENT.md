# Contrato incremental de agenda de status do AGENT

## Estado

Implementação funcional parcial em 20/10/2026. Este contrato cobre somente agendas periódicas de sondagem TCP para endpoints explicitamente configurados. Ele não substitui o contrato de agenda de coletas de configuração nem prova a autonomia completa de 30 dias.

## Entrada e autoridade

`StatusSchedule` contém ID estável, revisão crescente, ID do ativo, endpoint TCP, intervalo em segundos, primeira ocorrência, expiração e timeout de conexão. O consumidor só deve instalar a agenda depois de validar a identidade do SERVER, vínculo e escopo do ativo e validade temporal. `OrganizationStore::install_status_schedule` é uma primitiva de persistência: ela não autentica atribuições por conta própria.

IDs de agenda/ativo usam até 64 caracteres ASCII alfanuméricos, hífen ou sublinhado. Revisão e intervalo devem ser positivos e representáveis no SQLite; expiração deve ser posterior à primeira ocorrência. Timeout permitido: 1 ms até 30 s. Porta zero é inválida. A configuração contendo ativo, endereço e timeout é cifrada com AES-256-GCM usando a chave exclusiva da organização; AAD liga ciphertext à organização, agenda, revisão, intervalo, expiração e próxima ocorrência. A revisão antiga não substitui a atual; replay idêntico da revisão atual é idempotente. Revisão nova cancela ocorrências antigas ainda não concluídas.

## Execução e recuperação

`run_due_tcp_statuses(store, trusted_now, origin)` é o ponto de execução por tick. Ele deve receber horário de fonte confiável conforme DEC-036 e proveniência de boot/vínculo validada. Até 256 ocorrências são reservadas por transação curta; a operação de rede acontece fora da transação SQLite e no máximo 32 sondas TCP são feitas simultaneamente.

Para um intervalo perdido durante indisponibilidade, executa-se uma ocorrência coalescida para a agenda e move-se a próxima para `trusted_now + intervalo`, limitada pela expiração. Não há execução em rajada dos slots perdidos. Uma ocorrência em execução guarda snapshot cifrado e pode ser retomada por um novo processo. A gravação do evento tipado no spool e a conclusão da ocorrência são atômicas. O ID do evento é determinístico por agenda/revisão/slot, preservando idempotência em retries e reinícios.

A sonda TCP classifica conexão aceita como `reachable` e recusa, erro ou timeout como `unreachable`. Ela só mede conectividade TCP do endpoint; não inicia protocolo de aplicação, autenticação, SSH, Telnet ou comandos. Resultados ficam no spool SQLite cifrado da organização, podendo ser enviados depois pelo cliente mTLS existente.

## Distribuição e revogação pelo SERVER

No handshake mTLS, o AGENT informa as organizações locais que sincroniza. O SERVER responde com atribuições correspondentes à identidade mTLS e à revisão de sessão vigente. Para cada organização, o SERVER emite apenas agendas cujos vínculos, organização, ativo e endpoint de gestão continuam válidos; agendas expiradas, revogadas ou invalidadas por suspensão ou remoção do endpoint são enviadas como tombstones sem host, porta nem parâmetros de sondagem. Uma sincronização sem eventos também busca atribuições.

O AGENT valida organização, estado, identificadores, IP literal, porta e limites do intervalo e timeout antes de persistir uma atribuição ativa. Tombstones são gravados mesmo se a atribuição nunca foi recebida, impedem novos ticks e cancelam ocorrências locais ainda reservadas. Uma sonda de rede já iniciada pode terminar e gerar observação; resultados já gravados no spool permanecem disponíveis para sincronização. Revisões iguais são idempotentes; revisão antiga é ignorada ou rejeitada conforme o estado local; reativação exige revisão maior que a última revogação.

## Limites atuais

- O ciclo ainda não está iniciado por daemon ou serviço do AGENT; um chamador precisa invocar o tick periodicamente.
- A entrega no handshake mTLS, cadastro, edição, reativação por nova revisão e revogação foram exercitadas em PostgreSQL descartável; ainda não há daemon que execute continuamente o tick.
- A API administrativa lista, cria, edita/reativa e revoga agendas. Mutação exige administrador global ou da organização, e usa `Idempotency-Key`, `If-Match` e auditoria. PATCH revalida ativo, IP de gestão e vínculo do AGENT antes de incrementar a revisão e ativar a agenda; replay idêntico devolve a resposta persistida. `GET /organizations/{organization_id}/status-agents` lista os vínculos ativos elegíveis, com último contato opcional, somente para administradores. A listagem não equivale a disponibilidade em tempo real; o SERVER revalida o vínculo durante cada mutação.
- A atribuição depende da confiança mTLS e da autoridade da sessão; não é uma assinatura offline independente, lease temporal ou prova de que a instalação do AGENT foi feita por instalador verificado.
- Catch-up, sonda TCP e persistência foram testados em loopback sintético; equipamentos reais e escala não foram exercitados.
- A sonda TCP não substitui coleta de configuração, descoberta, terminal, conformance nem compatibilidade de fabricantes.
- Expiração depende de tempo confiável fornecido pelo chamador; o scheduler não integra diretamente o serviço NTS.
- A janela de 30 dias e a preservação de resultados antigos ainda exigem ensaios de carga, disco cheio, crash e cada plataforma aprovada.
