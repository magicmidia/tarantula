> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Implementado (seção "Implementação e prova" no fim). Revisão do Sênior obrigatória (SSRF, segredo, TLS).**

## Notificações externas: e-mail e webhook (04-T9)

Fontes: DEC-023/071/082/105/127, DEC-129 (P-43, P-44), roadmap 3.4, [04-T8](04-T8-alertas.md) (eventos), 03-T17 (lista de hosts, teste limitado, `Runner`, A3/M1), 03-T9 (perfis de credencial e finalidade, A2). Código novo: `Tarantula-SERVER/src/notifications.rs`, `smtp.rs`, `webhook.rs`, `egress.rs` (**extrair** a lógica de lista de hosts/IP bloqueado de `git_export` em vez de duplicá-la; Ponytail, LIÇÕES 10), migração `0270_notifications.sql`, `tests/notifications.rs`. Dependência: `lettre` **aprovada pelo responsável com versão fixa (DEC-130 #10)**, condicionada ao relatório de dependência (P-01) entregue por esta tarefa e à revisão do Sênior; o resto usa `hyper` + `tokio-rustls` + `webpki-roots` + `ring::hmac` já presentes.

### Princípios

- **Falha fechada de destino (P-43):** nenhum canal alcança nada sem **lista de destinos da instalação**, definida pelo **Administrador global** (nunca por organização). Lista ausente ou vazia ⇒ nenhum envio, visível no canal (`destination_not_allowed`), alerta e ingestão seguem normalmente.
- Conteúdo enviado é **sanitizado por construção**: códigos, tipo, severidade, sujeito (rótulo curto), instantes, link. Nada de linhas de configuração, evidência, comando, nem `detail` livre.
- O envio **nunca** acontece na transação HTTP nem na do alerta: é consumidor do outbox (DEC-071), com tentativa, atraso e *dead-letter*.
- Segredo do canal (assinatura do webhook; senha SMTP) **nunca** em log, auditoria, URL, resposta, evento ou entrega (LIÇÕES 9).

### Lista de destinos da instalação (P-43)

Rota fora de `/organizations/{o}/`: `GET|POST /notification-destinations`, `PUT|DELETE …/{id}`, **somente Administrador global** (sem vínculo, auditada). Cada entrada: `kind webhook`, `host` (nome exato ou `*.sufixo`; **IP literal só se listado exatamente**, nunca por curinga), `port` (padrão 443), `allow_private` (bool, padrão **false**), `note`. Regras no envio (função pura `egress::check`, testada com entradas hostis e depois pelo soquete real):
1. Só `https` (TLS ≥ 1.2, certificado validado por `webpki-roots`; sem opção de ignorar erro; sem CA própria na v1).
2. O host da URL tem de casar uma entrada. **Resolve o nome e conecta no IP validado** (anti *DNS rebinding*: o IP verificado é o IP conectado; SNI/`Host` do nome). **Todos** os endereços que o nome resolve têm de passar nas regras 3 e 4 (um só bloqueado ⇒ recusa); conecta-se ao primeiro validado. O resolvedor é **injetável** (`trait Resolver` passado a `egress`), para o teste de *rebinding*: o falso responde um IP público na validação e `127.0.0.1` na segunda resolução, e o conector falso prova que o único endereço usado é o validado.
   **Normalização antes de comparar:** todo IPv6 é normalizado; IPv4 embutido em IPv6 (`::ffff:a.b.c.d`) é extraído e julgado como IPv4, e as faixas de tradução/túnel abaixo são **sempre bloqueadas**.
3. **Sempre bloqueados**, mesmo que a entrada permita: metadados de nuvem (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `metadata.*`), `0.0.0.0/8`, `255.255.255.255`, multicast (`224.0.0.0/4`, `ff00::/8`), `::`, **`::ffff:0:0/96` (IPv4 mapeado), `64:ff9b::/96` (NAT64), `2002::/16` (6to4), `fec0::/10` (site-local obsoleto) e `198.18.0.0/15` (teste de desempenho de rede)**.
4. **Bloqueados por padrão** (liberados só por `allow_private=true` **na entrada**): loopback, *link-local* e faixas privadas (RFC 1918, `fc00::/7`, `100.64/10`). A organização não consegue liberar.
5. **Nenhum redirecionamento** é seguido (3xx = falha `redirected`). Corpo da resposta lido até 4 KiB e **descartado** (nunca devolvido nem registrado). Timeout total 10 s.
6. SMTP: relé **da instalação** (DEC-130 #10), host/porta/credencial na configuração do SERVER (`Zeroizing`) e **configurável só pelo Administrador global**, não por organização; o relé passa pelas mesmas regras 3 e 4 de `egress`. **P-43 cobre SMTP, mas esta regra limita apenas o relé, não os destinatários:** a organização escolhe destinatários (sintaxe validada, CR/LF recusados, ≤ 20 por canal) e a regra de teto sobre **quem** pode receber é a Pergunta 18 do índice (recomendação provisória adotada: destinatários livres com **limite de taxa por organização**, 60 mensagens/h, excedente descartado **com contador visível**).

### Canais e regras (contrato de canal `tarantula.channel/v1`)

```json
{ "schema": "tarantula.channel/v1", "name": "Plantão NOC", "enabled": true,
  "kind": "webhook", "webhook": { "url": "https://hooks.example/…", "format": "generic|slack_text",
                                  "credential_profile_id": "<perfil purpose=notification>" } }
{ "schema": "tarantula.channel/v1", "name": "Admins", "kind": "email",
  "email": { "to": ["a@example.org"], "subject_prefix": "[Tarantula]" } }
```

Chave desconhecida recusa. `name` único sem caixa por organização, ≤ 80; ≤ 20 canais por organização (provisório); e-mail: 1–20 destinatários, sintaxe validada, **CR/LF recusados** em qualquer campo (injeção de cabeçalho); `subject_prefix` ≤ 40 sem controle. Webhook exige sempre `credential_profile_id`: em `generic` o segredo é a chave do HMAC; em `slack_text` o segredo é **o caminho com o token** da URL de entrada (o canal guarda só `https://host`, e o caminho nunca é lido de volta; o Slack não valida assinatura) e o corpo é `{"text": "…"}`. O segredo é um **perfil de credencial com finalidade `notification`** (nova finalidade na 0270: imutável, gatilho e API como `git_export`, 03-T17 A2; perfil de outra finalidade usado aqui é recusado nas **duas camadas**, com mutação nas duas juntas).

`notification_rules` `{name, channel_ids[1..5], alert_types[]|"all", min_severity, mode: "immediate"|"daily_digest", enabled}`; regra com canal de outra organização `404`. Resumo diário: um envio por dia às 08:00 UTC (Pergunta 16) com contagens por severidade e alertas novos em 24 h; **dia sem alerta aberto nem novo não envia**. Regra (revisão 0271): o resumo só é avaliado entre 08:00 e 08:59 UTC (tolerância de 1 h, provisória); o dia avaliado é **registrado** mesmo sem envio (linha final `suppressed`/`nothing_to_report`), então um alerta que abre às 15:00 não gera resumo às 15:00 e um SERVER que ficou fora do ar na hora **não** recupera o dia perdido.

### Entrega (estados e retentativa)

`notification_deliveries`: `pending → sending → delivered` \| `retry` (volta a `sending`) \| `dead`. Final: `delivered`, `dead`. Atraso entre tentativas 30 s, 2 min, 10 min, 30 min, 1 h (teto), com *jitter*; **até 8 tentativas ou 24 h**, o que ocorrer primeiro, depois `dead` (*dead-letter*: fica listado, reenvio manual por `notification.manage`, e uma notificação **in-app** para administradores; **nunca** outro envio externo, para não criar laço). Falha de DNS, TLS, 3xx, 4xx (exceto 408/429) e 5xx contam; 429/`Retry-After` respeitado até 1 h. Duplicata: entrega **única por (canal, evento de alerta)** (`UNIQUE(channel_id, dedupe_key)`); como o transporte é *at-least-once*, o webhook leva `X-Tarantula-Delivery: <id estável entre tentativas>` para o receptor deduplicar. Proibido: `delivered`/`dead` → qualquer; reabrir `dead` (reenvio cria **nova** tentativa com novo `id`); entrega de canal desligado ou de organização cujo vínculo do canal foi removido.

### Assinatura HMAC do webhook `generic`

`X-Tarantula-Timestamp: <unix>` e `X-Tarantula-Signature: v1=<hex HMAC-SHA256(segredo, timestamp ‖ "." ‖ corpo)>` (`ring::hmac`; comparação em tempo constante no verificador de exemplo da documentação). Janela de reprodução recomendada ao receptor: 5 min. Corpo `tarantula.notification/v1` ≤ 16 KiB:

```json
{ "schema": "tarantula.notification/v1", "delivery_id": "…", "event": "alert.opened",
  "organization": {"id": "…"}, "alert": {"id": "…", "type": "agent_offline", "severity": "critical",
  "state": "open", "subject": {"kind": "agent", "id": "…", "label": "…"}, "occurrences": 1,
  "opened_at_unix_seconds": 1762776000, "codes": {"threshold_minutes": 15}}, "url": "<base da WEB>/alerts/<id>" }
```

### Dados (migração 0270)

`notification_destinations` (instalação, só global), `notification_channels` (config **sem** segredo; `credential_profile_id` com FK composta), `notification_rules`, `notification_deliveries`, `notification_test_log` (limite do teste). Ajuste de `credential_profiles.purpose` para `notification` (CHECK + gatilhos como `git_destinations_purpose_guard`; **conferir quem usa/substitui as rotinas antes de `CREATE OR REPLACE`**, LIÇÕES 12). RLS `FORCE`, `PTA20`; runtime sem `UPDATE` de entrega fora da rotina `notification_mark`.

### API (sob `/api/v1/organizations/{o}/` salvo a lista de destinos)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET|POST notification-channels`, `GET|PUT|DELETE …/{id}` | `notification.manage` | `If-Match` no `PUT`; apagar canal em uso por regra `409` |
| `POST notification-channels/{id}/test` | `notification.manage` | **um por vez por canal, no máximo 6/min por organização** (`429 notification_test_rate_limited`; semáforo global `503 notification_busy`); toda falha que depende da resposta do remoto vira `remote_unreachable` (sem oráculo de SSRF; mesmo desenho de 03-T17 A3); mensagem `test` identificada |
| `GET|POST notification-rules`, `PUT|DELETE …/{id}` | `notification.manage` | |
| `GET notification-deliveries`, `POST …/{id}/retry` | `notification.manage` | lista (cursor; `state`, `channel`, `alert`); reenviar `dead` |
| `GET|POST|PUT|DELETE /notification-destinations[/{id}]` | **só Administrador global** | lista de destinos da instalação |

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `notification.manage` | A* | A | — | — |
| destinos da instalação | A | — | — | — |

### Auditoria

`notification_channel.created|updated|deleted|tested`, `notification_rule.*`, `notification_delivery.dead|retried`, `notification_destination.*` (global). Nunca URL completa (host apenas), nunca segredo, nunca corpo.

### Invariantes de segurança

1. **SSRF:** hostil por função pura e pelo soquete real — IP literal em decimal/hexa/octal/curto, `localhost`, `*.localhost`, loopback, metadados (inclusive IPv6 e nome), link-local, `0.0.0.0`, `255.255.255.255`, `198.18.0.1`, `::ffff:127.0.0.1` e `::ffff:169.254.169.254` (IPv4 mapeado), `64:ff9b::7f00:1` (NAT64), `2002:7f00:1::` (6to4), `fec0::1`, nome que resolve a vários endereços com um bloqueado, `@` na URL, porta fora da lista, redirecionamento 3xx, DNS que muda entre a validação e a conexão (**resolvedor injetável**: teste de *rebinding* com falso). Lista ausente ⇒ nada sai. Mutação por guarda.
2. **TLS:** certificado inválido/expirado/nome errado ⇒ falha, nunca envio em claro; SMTP só com TLS (STARTTLS exigido ou implícito), `AUTH` só após TLS.
3. **Segredo no cofre:** a assinatura usa o perfil `notification`; ele não é legível por outra funcionalidade; varredura de vazamento ponta a ponta (tabelas, auditoria, outbox, respostas, logs) com o segredo plantado.
4. **Isolamento:** canal/regra/entrega de outra organização `404`; um evento nunca é entregue a canal de outra organização; consumidor confia na organização do *subject* do broker.
5. **Duplicata:** reentrega do evento do broker e retentativa não duplicam (`UNIQUE`); reenvio manual é tentativa nova rotulada.
6. Conteúdo: nenhum campo livre de equipamento no corpo; e-mail somente texto simples.

### Provas exigidas

`tests/notifications.rs` com receptores **falsos locais** (HTTPS de teste com CA de teste e SMTP de teste; nunca rede real): entrega ok; HMAC conferido por verificador independente; retry/backoff com relógio injetado; *dead-letter* após 8; duplicata; TLS inválido; todos os casos SSRF acima com controle positivo (destino permitido envia); lista ausente; finalidade do perfil (API e gatilho); segredo plantado; limite do teste e semáforo; isolamento; matriz; resumo diário com e sem alertas. **Mutações:** lista ausente = aberto; bloqueio de metadados; **normalização de IPv4 mapeado removida; faixa `64:ff9b::/96`/`2002::/16`/`198.18/15` removida**; conexão no IP não validado (o teste de *rebinding* a mata); seguir redirecionamento; ignorar erro de TLS; assinatura sem timestamp; `UNIQUE` de duplicata; finalidade só na API; teste sem limite.

### Riscos

Biblioteca SMTP (`lettre`, aprovada na DEC-130 #10, com versão fixa) e variações de servidores (STARTTLS, `AUTH`); Slack incoming não autentica o remetente: a segurança é o token do caminho, por isso ele vive no perfil `notification` e não na configuração do canal; reputação de remetente de e-mail está fora do escopo.

## Implementação e prova (04-T9, Pleno)

Estado: implementado e provado contra o banco descartável e contra receptores falsos em loopback (resultados abaixo). **A revisão do Sênior (SSRF, segredo, TLS, RLS) e o relatório P-01 abaixo são condição do merge; a `lettre` só entra no lockfile depois deles (DEC-130 #10).** Nada aqui toca a WEB (04-T14), o sino (04-T10), as mudanças (T5) nem `main.rs`: o Gerente liga o consumidor e o worker (ver "Ligação em `main.rs`").

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/migrations/0270_notifications.sql` (+ linha em `tests/fixtures/migrations.sha256`) | Finalidade `notification` em `credential_profiles` (CHECK; os gatilhos de 0191 já recusam o perfil como credencial de ativo e de destino Git, e `git_export_credential` já exige `git_export`); `notification_destinations` (instalação, só o Administrador global, com a sessão viva), `notification_channels` (sem segredo; FK composta para o perfil; gatilho de finalidade; limite de 20), `notification_rules` + `notification_rule_channels` (canal em uso por regra: `RESTRICT`), `notification_deliveries` (fila e histórico; `UNIQUE (channel_id, dedupe_key)`; gatilho de estados: `delivered`, `dead` e `suppressed` são finais, o conteúdo nunca muda), `notification_test_log`; RLS `FORCE` em todas; o runtime só lê entregas. Rotinas `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC`: `notification_enqueue` (consumidor), `notification_digest_due`, `notification_claim`/`_mark`/`_die` (worker), `notification_retry`, `notification_test_begin`, `notification_channel_secret`, `notification_destination_list`, `notification_purge`, `notification_authorize`/`_system_gate`. |
| `src/egress.rs` | Funções puras: `classify`/`check_ip` (faixas), `shape`/`match_url` (lista de destinos; reusa `parse_remote`, `numeric_form`, `canonical_ipv4` e `listed` de `git_export/remote.rs`, que ganharam `pub(crate)` e nada mais), `valid_entry_host`, `Resolver` injetável e `resolve_checked` (resolve **uma vez**, todo endereço tem de passar). |
| `src/notifications_send.rs` | `Transport`: HTTPS POST (`hyper` + `tokio-rustls` + `webpki-roots`, TLS 1.2+, sem redirecionamento, resposta lida até 4 KiB e descartada, 10 s no total) e e-mail por `lettre` (STARTTLS **exigido** ou TLS implícito; conecta ao IP validado com o NOME do relé como nome do certificado). `SendFailure` é um código, nunca texto do remoto. |
| `src/notifications.rs` | `Notifier` (worker `deliver_due`/`cycle`/`run_worker`, teste de canal), `NotificationConsumer` (inbox, consumidor `notifications`), `sign` (HMAC-SHA256), corpo `tarantula.notification/v1`, texto simples de e-mail/Slack, `relay_from_environment` (relé SMTP da instalação, `Zeroizing`). |
| `src/notifications_api.rs`, `protocol/admin.openapi.yaml` | 12 operações sob `/organizations/{o}/` (canais: lista, criar, ler, substituir, apagar, testar; regras: lista, criar, substituir, apagar; entregas: lista, reenviar) mais 4 fora de organização (`/notification-destinations`, só global). Lint do OpenAPI: 0 violações (2026-11-11). |
| `authorization.rs` (1 linha em `catalog!` + braços de `role_rule`), `roles.rs`, `audit_read.rs` (8 chaves de detalhe), `lib.rs`, `http.rs` (`AppState::with_notifier`), `credential_profiles.rs` (aceita `purpose: notification` só com o tipo `https_token`), `tests/authorization_matrix.rs` (3 endpoints × 7 papéis × 6 condições) | Toques mínimos. Capacidade nova: `notification.manage` (administrador da organização e global; operador e leitor `403`). |
| `tests/notifications.rs`, `tests/notifications_egress.rs`, `tests/notifications_support/` | Suítes (abaixo). Receptores falsos: HTTPS com uma CA de teste (feita com o comando `openssl`, vida de 1 dia), SMTP com STARTTLS, TLS implícito e só-claro, resolvedor roteirizado. |
| `Tarantula-SERVER/Cargo.toml`, `Cargo.lock` | `lettre = "=0.11.23"`, `default-features = false`, features `smtp-transport`, `builder`, `tokio1-rustls-tls`. |

### Decisões onde o contrato era omisso ou pedia escolha (o Gerente confirma; valores provisórios)

1. **Relé SMTP = configuração do SERVER (ambiente), não cofre de organização.** O perfil de credencial é por organização; o relé é da instalação (DEC-130 #10, rascunho "relé da instalação, host/porta/credencial na configuração do SERVER"). `TARANTULA_SMTP_HOST/_PORT/_TLS/_USERNAME/_PASSWORD/_FROM/_ALLOW_PRIVATE` (`relay_from_environment`; presente e inválido para o serviço; não existe opção de texto claro). A senha fica em `Zeroizing` no SERVER e nunca em tabela (varredura com a senha plantada). O relé passa pelas mesmas faixas de endereço; `ALLOW_PRIVATE` é a decisão de quem opera o SERVER (padrão `false`).
2. **Eventos que notificam:** `alert.opened`, `alert.escalated`, `alert.silence_expired` e `alert.resolved` (este só para o canal que já **recebeu** o início: entrega `delivered` de `opened`/`escalated`/`silence_expired`). `alert.acknowledged` não notifica.
3. **Silêncio, ordem e alerta resolvido são julgados na reivindicação (`notification_claim`)**, como pediu a seção "Revisão do Sênior (0261)" do T8: alerta com `silenced_until` no futuro => `suppressed/silenced`; revisão mais antiga que outra entrega do mesmo (canal, alerta) => `suppressed/superseded` (ordem pelo `revision` do payload, nunca pela chegada); alerta já `resolved` para evento que diz "aberto" => `suppressed/alert_resolved`. Canal desligado e organização suspensa também fecham como `suppressed`. `silence_expired` cria entrega nova (chave distinta) e é enviada.
4. **Anti-spam (provisório):** e-mail 60 por hora **por organização** (a Pergunta 18); webhook 120 por hora **por canal**. O excesso **não é descartado**: fica como `suppressed` com `last_error = rate_limited` e aparece na lista de entregas (contador visível). Agrupamento = regra `daily_digest` (08:00 UTC, uma por regra, canal e dia; dia sem alerta aberto nem novo não envia). Backoff 30 s, 2 min, 10 min, 30 min, 1 h com *jitter* de 50 a 100 %; `Retry-After` respeitado até 1 h; 8 tentativas ou 24 h.
5. **Rótulo do sujeito:** o `hostname` do inventário (caracteres de controle removidos, até 80) para ativos; nos demais tipos só `kind` e `id`. É texto digitado por administrador, não configuração de equipamento; se o Gerente preferir só identificadores, é uma linha no `CASE` de `notification_enqueue`. `detail` do alerta vai **filtrado**: só números, booleanos e códigos `[a-z][a-z0-9_]{0,63}` (`notification_codes`).
6. **Link `<base>/alerts/<id>`:** `NotifierOptions.web_base_url` (o Gerente liga ao `public_url` de `instance_settings` ou a uma variável); ausente, o corpo não leva `url`.
7. **Webhook `generic`:** a chave do HMAC é o `token` do perfil `https_token`. **`slack_text`:** o canal guarda só `https://host`; o caminho (o token) é o `token` do perfil e é validado por alfabeto estrito (`/`, letras, dígitos, `_-.`); URL com caminho para `slack_text` é `400 path_not_allowed`. Query e fragmento são sempre recusados.
8. **`GET` de canais, regras e destinos** não é paginado por cursor (limites 20, 100 e 200 impostos na escrita; `x-bounded-list` no OpenAPI). Entregas têm cursor.
9. **Destinos da instalação** (`/notification-destinations`) não usam `Idempotency-Key` (o par host+porta é único e o `If-Match` protege a troca; `x-idempotent-by-nature`). `host` aceita nome, `*.sufixo` e IPv4 canônico; recusa `localhost`, `*.localhost`, `metadata`/`metadata.*`, IPv6, loopback/link-local/`0.0.0.0` literais e numéricos fora da forma canônica. Loopback só entra por **nome que resolve a ele com `allow_private`** (é como os testes funcionam).
10. **Dois ganchos de teste no código de produção, sem efeito na produção:** `notification_claim(..., p_orgs)` (lista de organizações desde a 0271; a produção passa `NULL`; o banco de teste é compartilhado com outras suítes) e `notification_digest_due(p_at)` (relógio injetado, nunca posterior ao relógio central, para ninguém gastar o resumo de um dia futuro). `NotifierOptions.transport.extra_roots` (CA de teste) existe e é vazio na produção; **não há opção que pule a verificação do certificado**.
11. **Reenvio manual:** só de entrega `dead`, uma por vez (`409 delivery_not_dead`), e cria entrega **nova** com `manual_of`; `dead` nunca reabre (gatilho vale para o dono). `dead` gera auditoria `notification_delivery.dead` (sem ator) e o evento de outbox `notification.dead_letter` para o sino (04-T10), e **nenhum** outro envio externo.
12. **Teste de canal:** a contagem do minuto é gravada **antes** de enviar (um destino que falha não pode ser martelado); um por canal e quatro no SERVER (`503 notification_busy`); falha que depende do remoto ou do DNS = `502 remote_unreachable` idêntico (bloqueado, porta fechada e certificado ruim têm o mesmo corpo); o que não depende da rede (lista, credencial, relé) é dito como é (`422 destination_not_allowed`, `422 credential_unavailable`, `503 smtp_not_configured`). As entregas gravam um código mais fino em `last_error` (`tls_failed`, `redirected`, `http_NNN`, `timeout`); bloqueio de endereço e DNS continuam `remote_unreachable` também ali.

### Ligação em `main.rs` (do Gerente)

```text
let relay = notifications::relay_from_environment(|name| std::env::var(name).ok())?;     // para o serviço se inválido
let notifier = Arc::new(Notifier::new(pool.clone(), vault.clone(),
    NotifierOptions::production(relay, public_url)));
http_state = http_state.with_notifier(Arc::clone(&notifier));
tokio::spawn(outbox::run_consumer(pool.clone(), bus, notifications::CONSUMER, NotificationConsumer, options, shutdown.clone()));
tokio::spawn(notifications::run_worker(notifier, notifications::CYCLE_EVERY, shutdown));
```

### Provado, não provado, dívidas

**Provado** (`tools/verificar.py run --suites notifications,notifications_egress,authorization_matrix,migrations_checksums,credential_profiles,git_export,roles,audit_read,contract,policies,host_keys,rls,authorization,alerts,alerts_api,outbox`, 2026-11-11, banco descartável de loopback, `TARANTULA_TEST_REQUIRE_DB=1`: **passou 234, falhou 0, ignorado 0**; fmt e clippy `-D warnings` ok; `notifications` 28 testes e `notifications_egress` 7):

- Faixas e lista (`notifications_egress`): metadados (inclusive `fd00:ec2::254`), `0.0.0.0/8`, multicast/reservado, `198.18/15`, IPv4 mapeado, compatível, NAT64, 6to4, `fec0::/10`, `ff00::/8`, Teredo e fora de `2000::/3` **nunca** passam nem com `allow_private`; privadas passam só com `allow_private` (controle: as vizinhas públicas passam sem); IP literal em decimal, hexa, octal e curto, `localhost`, `*.localhost`, `metadata.*`, `@`, porta fora da lista, `http`, query e fragmento recusados; lista vazia recusa tudo; `*.sufixo` não é o próprio sufixo; literal IPv4 só por entrada exata; um endereço bloqueado entre vários recusa o nome; literal não consulta DNS.
- Pelo soquete real (`notifications`): entrega assinada e **verificador independente** (HMAC recalculado com `ring` a partir de cabeçalho, carimbo e corpo; corpo, carimbo e segredo trocados são recusados), `X-Tarantula-Delivery` estável, corpo sem o texto livre do detalhe (senha plantada **não** vaza); host fora da lista, privado sem `allow_private`, nome que também resolve a metadados e respostas IPv4-mapeada/NAT64/6to4 **nunca** abrem conexão (o receptor conta 0 conexões); redirecionamento `302` não é seguido (1 requisição); DNS roteirizado que muda depois da validação: a conexão vai ao endereço validado e o nome é resolvido **uma vez** (o irmão: a segunda tentativa pergunta de novo e recebe o buraco negro); certificado de outra CA e nome errado: falha, **nenhuma requisição chega** ao servidor; STARTTLS: antes do TLS só `EHLO`/`STARTTLS`, `AUTH` e a mensagem só dentro do TLS; relé sem STARTTLS: nada em claro (sem `AUTH`, destinatário ou mensagem); certificado de outra CA no relé: nada enviado; TLS implícito funciona; sem relé: `smtp_not_configured` visível.
- Estados e retentativa: 7 falhas com os atrasos da tabela (janelas medidas), 8.ª = `dead` (auditoria, evento de dead-letter, nenhum envio a mais); `dead` não reabre nem para o dono; entrega com mais de 24 h morre em vez de ser enviada; reenvio manual cria entrega nova, só de `dead`, uma por vez, só administrador; reentrega do evento e a mesma chamada à rotina não duplicam (1 por canal; evento diferente do mesmo alerta é outra entrega); lease vencido é retomado (2.ª tentativa) e um relatório tardio do worker que morreu não muda nada.
- Silêncio na reivindicação, ordem por revisão (`superseded`), "resolvido" só a quem recebeu o início, regra por severidade e por tipo, canal desligado, organização suspensa (não cria entrega; a que existia é fechada; reativada, notifica), isolamento (evento de A nunca chega a canal de B; evento que nomeia o alerta de outra organização não cria nada; canal, regra e entrega de outra organização `404`; regra com canal alheio `404`), limite de e-mail com contador visível sem afetar o webhook, resumo diário (sem alerta não envia, antes das 08:00 UTC não é devido, uma por dia, conteúdo), purga item a item de entregas finais antigas (a pendente fica).
- Finalidade da credencial nas **duas camadas** (API `400 purpose_not_allowed` e gatilho `23514`, com o controle do perfil certo; o perfil `notification` não liga a ativo nem a destino Git; apagar perfil em uso `409`; `ssh_key` com finalidade `notification` `400`).
- API: papéis e ordem `401` → `404` → `403` → `400` em todas as rotas de organização; destinos da instalação só do global (`403` para administrador da organização, operador, leitor); `If-Match` (`412`/`428`), `Idempotency-Key` (repetição devolve o mesmo), nome único sem caixa, tipo nunca muda, e-mail com CR/LF, espaço, sem ponto no domínio, vazio e 21 destinatários recusados (e de novo no envio: canal escrito pelo dono com destinatário que injeta cabeçalho nunca conecta ao relé), destinatários duplicados colapsam; o runtime não escreve entrega (`42501`), as rotinas do sistema recusam sessão e as de pessoa recusam papel e contexto errados (`42501`, `PTA20`); a lista de destinos não é legível nem gravável por administrador de organização (RLS).
- Segredo: o token do Slack e a senha do relé **não** aparecem em canal, entrega, auditoria nem outbox (varredura que **acha** o texto onde ele existe: controle com o id do perfil); a resposta de criação de canal não carrega segredo; a auditoria guarda o host e nunca URL, caminho, destinatário ou segredo.
- Matriz de autorização: 3 endpoints × 7 papéis × 6 condições (`notification.manage`).

**Mutações (8, todas mortas; arquivo restaurado e conferido por hash a cada uma):** (1) lista vazia abre tudo (`notifications_egress`); (2) endereço de metadados deixa de ser especial (`notifications_egress`); (3) 6to4 deixa de ser recusado (`notifications_egress`); (4) `198.18.0.0/15` deixa de ser recusado (`notifications_egress`); (5) a conexão resolve o nome de novo (`notifications`: o teste de *rebinding*); (6) redirecionamento conta como sucesso (`notifications`); (7) relé aceita texto claro (`notifications`: dois testes); (8) assinatura sem o carimbo (`notifications`: o verificador independente). Redundância deliberada, **não** é mutação sobrevivente: IPv4 mapeado e NAT64 são recusados pela regra explícita **e** pelo fecha-fechado de "fora de `2000::/3`"; remover só a regra explícita não muda o resultado (6to4, que está dentro de `2000::/3`, é o que prova que a regra explícita vale). **Não mutadas por causa do limite de 8:** `UNIQUE (channel_id, dedupe_key)`, o gatilho de finalidade no banco, o limite do teste (6/min), o semáforo do teste, o *jitter* e o `FORCE` de RLS de cada tabela; todas têm teste com controle positivo sem mutação.

**Não provado / dívidas:**

1. **Nada passa pelo NATS** nem pelo laço de `run_consumer`: o consumidor é exercido por `outbox::apply` com a linha real da outbox (como em T8). O worker roda por `deliver_due`, sem o laço de 10 s.
2. **Dois workers ao mesmo tempo** (o `FOR UPDATE SKIP LOCKED` da reivindicação): não há teste com duas reivindicações concorrentes.
3. **Controle de caracteres no rótulo** (`hostname` com CR/LF): a rotina os remove e o texto também, mas não há como inserir esse `hostname` (a tabela de ativos o recusa?) sem DDL; não provado por entrada hostil, só por leitura.
4. **`lettre`:** a senha do relé é copiada para um `String` interno do `lettre` (`Credentials`) que não é zerado ao sair; o erro de certificado recusado no STARTTLS chega como erro de conexão (o código fica `remote_unreachable`, não `tls_failed`; a mensagem não sai de qualquer forma). Só AUTH `PLAIN`/`LOGIN`; sem `XOAUTH2`.
5. **Escala:** a reivindicação lê até `4 × lote` linhas por ciclo e cada entrega faz uma releitura da lista de destinos e do segredo; nada medido (DEC-015). O worker envia até 8 por ciclo de 10 s (provisório).
6. **Perfil expirado/rotacionado durante a espera:** a entrega falha com `credential_expired`/`credential_unavailable` e segue o backoff até morrer ou o administrador rotacionar; não há alerta próprio para "canal que só falha".
7. **Retenção de entregas** (90 d, Pergunta 15) roda no ciclo do worker (`notification_purge`, a cada 360 ciclos); a ligação ao agendador de `retention` é do Gerente se preferir.
8. **WEB (04-T14):** precisa de telas para canais, regras, entregas e, para o global, a lista de destinos, e para o `purpose` `notification` no cadastro de credenciais (03-T17 A2 deixou `purpose` sem tela).
9. **`main.rs`:** a ligação acima não foi exercitada.

### Revisão do Sênior (migração 0271)

A `0270` é imutável; as correções estão em `Tarantula-SERVER/migrations/0271_notifications_review.sql` (rotinas substituídas ou recriadas), `src/notifications.rs`, `src/egress.rs` e `src/credential_profiles.rs`, com testes em `tests/notifications.rs` e `tests/notifications_egress.rs`. A revisão chegou ao Pleno como a lista R1 a R7 do Gerente (o texto integral do Sênior não está neste arquivo; os itens abaixo são a lista recebida).

| Item | Correção | Prova |
|---|---|---|
| R1 vazão e vizinho barulhento | `run_passes`/`run_worker`: outra passada logo em seguida enquanto a anterior reivindicou o lote inteiro (`claimed == CLAIM_BATCH`), sem dormir `CYCLE_EVERY`. `notification_claim` (recriada; o segundo argumento agora é uma LISTA de organizações) entrega **no máximo 2 entregas por organização** por chamada e escolhe os candidatos por organização (janela com `row_number` por organização: as 4 primeiras devidas de cada, depois `FOR UPDATE SKIP LOCKED`), então uma organização com fila longa não enche o lote nem tira a vez das outras | `one_organization_never_takes_the_whole_batch_and_a_quiet_one_is_served` (40 devidas e mais antigas de uma organização, 1 de outra: 2 + 1; segunda chamada: 2 + 0); `the_worker_goes_on_at_once_while_a_pass_takes_a_full_batch_and_waits_when_it_does_not` (passes 2 a 4 em menos de 300 ms, depois espera) |
| R2 relatório tardio | `notification_mark(p_org, p_id, p_attempt, ...)` (assinatura nova; a antiga foi removida) só age quando a entrega está `sending` **na tentativa informada**; senão devolve o estado e não muda nada. `Claimed` carrega `r_attempts` e `deliver` o devolve | `a_late_report_of_an_older_attempt_changes_nothing_while_another_worker_has_the_delivery` (o segundo worker tem a tentativa 2, relatório tardio da 1, sucesso e falha: segue `sending`; controle: o relatório da 2 entrega) |
| R3 (decisão do Gerente: aceita) | `169.254.0.0/16` inteiro, `fe80::/10` inteiro e `168.63.129.16` passam a `Never` (nunca liberados, nem com `allow_private`) | `the_ranges_that_are_never_reachable_are_never_reachable` (extremos e vizinhos de cada faixa) e, como controle, `private_ranges_need_the_entry_to_free_them_and_public_ones_do_not` (`169.253.255.255`, `169.255.0.1`, `168.63.129.15`, `168.63.129.17` e `168.63.128.16` continuam públicos; loopback, RFC 1918, `100.64/10` e `fc00::/7` seguem liberáveis) |
| R4 leituras do remetente | `notification_channel_secret`, `notification_destination_list` e `notification_digest_due` recusam sessão com usuário (`42501`) | `the_reads_of_the_sender_and_the_digest_refuse_a_session` (administrador da organização e global recusados nas três; controle: o contexto de sistema lê) |
| R5 resumo diário | só é avaliado das 08:00 às 08:59 UTC e a avaliação do dia é registrada mesmo sem envio (regra mais simples: uma linha `suppressed`/`nothing_to_report` com a mesma chave única por dia; sem recuperação de dia perdido) | `the_daily_digest_is_one_a_day_after_eight_and_a_day_with_nothing_sends_nothing` (08:30 sem alerta registra e não envia; alerta novo; 15:00 e 08:50 não enviam; 07:59 não avalia; controle: uma regra ainda não avaliada às 08:59 envia uma vez; uma regra que perdeu a hora não é recuperada às 09:00 nem às 15:00) |
| R6 fim do alerta | `notification_enqueue` também cria `resolved` quando o início está `pending`, `retry` ou `sending`. **Acréscimo desta trilha, que o item não pedia:** só com isso o início pendente seria `superseded` pela revisão do fim e o receptor ouviria um fim sem início; por isso `notification_claim` julga o `resolved`: espera (não reivindica nem fecha) enquanto um início está `sending` com lease vivo, só o envia se algum início foi `delivered` e senão o fecha como `suppressed`/`start_not_delivered` | `the_end_of_an_alert_is_told_only_after_a_beginning_that_was_delivered_even_if_that_was_still_in_flight` (início em voo: o fim nasce, espera e sai depois do relatório de entrega do início; início nunca entregue: os dois fechados, o receptor não recebe nada) |
| R7 (barato) | o segredo (`token`) de um perfil de finalidade `notification` tem no mínimo 32 bytes, na criação e na troca do segredo (`400`, `secret.token: too_short`) | `the_secret_of_a_notification_channel_is_at_least_32_bytes_when_created_and_when_replaced` (31 e 10 recusados, 32 e 40 aceitos; controle: perfil `git_export` aceita token curto) |

**Decisões do Gerente sobre as perguntas do Sênior (registradas):** (1) o relé SMTP continua sendo configuração do SERVER por ambiente (confirmado); (2) **sem CA própria na v1** (dívida: arquivo de CA configurável por instalação); (3) `hostname` vindo da descoberta é dado, filtrado como já está (controle de caracteres e limite de 80 no rótulo); (4) organização suspensa fecha as entregas pendentes como `suppressed` (aceito: notificação não é trabalho aceito de DEC-071). O campo `opened_at` do corpo do webhook no exemplo acima foi alinhado ao código (`opened_at_unix_seconds`).

**Mutações (4 neste arquivo; as outras 4 do limite de 8 da trilha estão em 04-T10; cada uma restaurada e conferida por hash, `0271` = `0c137f7a...` no manifesto):** (1) o teto de 2 por organização no `notification_claim` removido: morre `one_organization_never_takes_the_whole_batch_and_a_quiet_one_is_served` (a organização barulhenta leva 4, a janela de candidatos); (2) `notification_mark` sem a conferência da tentativa: morre `a_late_report_of_an_older_attempt...` (o relatório tardio entrega); (3) o resumo sem a linha do dia vazio (só insere quando há o que enviar): morre `the_daily_digest_...` (a avaliação do dia não fica registrada); (4) `notification_claim` sem o `start_not_delivered`: morre `the_end_of_an_alert_is_told_only_after_a_beginning...` (o fim sai sozinho). Nenhuma sobreviveu. Não mutados, com teste e controle positivo: a passada imediata do R1 (`run_passes`: sem a regra seriam 1 passada em vez de 4), as faixas novas de R3, as recusas de R4, o limite de 32 bytes de R7 e a janela que termina às 09:00 do resumo (só o registro do dia foi mutado).

**Verificação (2026-11-11, `CARGO_TARGET_DIR=C:/tarantula-target-p2b`, `tools/verificar.py run --suites notifications,notifications_egress,migrations_checksums,credential_profiles,authorization_matrix,rls,outbox,alerts,alerts_review`, banco descartável de loopback, `TARANTULA_TEST_REQUIRE_DB=1`):** fmt e clippy `-D warnings` ok; passou 120, falhou 0, ignorado 0 (`notifications` 34 testes, `notifications_egress` 7).

**Não provado / dívidas (acrescentadas pela revisão):**

1. **R7, o resto:** tentar o próximo IP do relé SMTP quando o primeiro falha (hoje a `lettre` recebe só o primeiro endereço validado); a corrida do limite de 200 destinos da instalação (a rotina que conta e a que insere não compartilham trava); a janela por `row_number` do `notification_claim` lê todas as entregas devidas a cada passada, nada medido (DEC-015).
2. **CA própria:** sem arquivo de CA configurável por instalação (decisão do Gerente: fora da v1).
3. **Fila grande de uma organização:** com o teto de 2 por organização, uma fila de uma só organização escoa 2 por passada, e a passada imediata só se repete quando ao menos 4 organizações enchem o lote (8); valor provisório, a medir.
4. **Resumo sem recuperação:** o dia que o SERVER perdeu inteiro (fora do ar das 08:00 às 08:59) não é enviado depois; é a regra simples desta correção, a confirmar com o responsável.
5. **NATS e dois workers reais** continuam não exercitados (as reivindicações concorrentes são provadas pela rotina, não pelo laço).

### Relatório de dependência P-01 (`lettre`)

| Item | Valor |
|---|---|
| Crate | `lettre` 0.11.23, `default-features = false`, features `smtp-transport`, `builder`, `tokio1-rustls-tls` (= `tokio1`, `rustls`, `ring`, `webpki-roots`), versão **fixada** (`=0.11.23`) |
| Licença | MIT (lida do `Cargo.toml` da crate no registro local, 2026-11-11) |
| Uso | cliente SMTP assíncrono com TLS exigido (STARTTLS ou implícito) e `AUTH` só depois; montagem de mensagem texto simples |
| Features desligadas | `native-tls` (OpenSSL/SChannel do sistema), `aws-lc-rs`/`fips`, `pool`, `hostname`, `sendmail-transport`, `file-transport`, `dkim`, `serde`, `web`, `tracing`, `async-std1*`, `boring-tls`, `rustls-native-certs`, `rustls-platform-verifier` |
| Árvore transitiva **nova** no `Cargo.lock` | 5 crates além da `lettre`: `base64` 0.23.1 (MIT OR Apache-2.0; a 0.22.1 existente continua), `email-encoding` 0.4.2 (MIT OR Apache-2.0), `email_address` 0.2.9 (MIT), `nom` 8.0.0 (MIT; a 7.1.3 existente continua), `quoted_printable` 0.5.2 (0BSD). Já estavam no lockfile e são reutilizadas sem nova versão: `async-trait`, `fastrand`, `futures-io`, `futures-util`, `httpdate`, `idna`, `mime`, `percent-encoding`, `rustls`, `socket2`, `tokio`, `tokio-rustls`, `url`, `webpki-roots`. O `Cargo.lock` também renomeou as referências a `base64` e `nom` para `base64 0.22.1` e `nom 7.1.3` (desambiguação mecânica, sem mudança de versão). |
| Criptografia | **nenhuma crate nova**: TLS por `rustls` + `ring` (as mesmas do SERVER); `lettre` não traz `aws-lc-rs` |
| Código `unsafe` | contagem de ocorrências da palavra no `src/` do registro: `lettre` 1, `base64` 63 (a mesma crate que o ecossistema inteiro usa), `email-encoding` 1, `email_address` 2, `nom` 4, `quoted_printable` 1 (é busca textual, inclui comentários; não é auditoria) |
| Ferramenta | não há `deny.toml` no repositório, então `cargo deny` não tem política a aplicar; `cargo tree -i lettre` e a leitura das licenças acima são a evidência. Auditoria de vulnerabilidades (`cargo audit`/`deny advisories`) **não foi executada** (sem rede e sem a base de avisos). |
| Superfície | a `lettre` abre a conexão TCP e resolve nomes; por isso o SERVER **não** lhe entrega o nome do relé para conectar: resolve antes (`egress::resolve_checked`, todo endereço validado) e entrega o **IP** validado como destino, mantendo o nome só como o nome que o certificado deve ter. `Tls::Required`/`Wrapper` apenas; `Tls::None` e `Tls::Opportunistic` (que voltam ao claro) não são usados, e a mutação 7 prova que trocar é detectado. |
| Justificativa | DEC-130 #10: SMTP com versão fixa. Escrever um cliente SMTP (máquina de estados, STARTTLS, `AUTH`, codificação de cabeçalhos e de corpo com dot-stuffing, folding e RFC 2047) à mão seria mais código a manter e a revisar do que as 5 crates novas. |
| Pergunta para o Sênior | o desenho "resolver antes e passar o IP" deixa a `lettre` tentar só um endereço (o primeiro validado); aceitável? E a cópia não zerada da senha dentro do `lettre` (dívida 4)? |
