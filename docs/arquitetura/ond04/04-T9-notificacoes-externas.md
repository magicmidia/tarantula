> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Revisão do Sênior obrigatória (SSRF, segredo, TLS).**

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

`notification_rules` `{name, channel_ids[1..5], alert_types[]|"all", min_severity, mode: "immediate"|"daily_digest", enabled}`; regra com canal de outra organização `404`. Resumo diário: um envio por dia às 08:00 UTC (Pergunta 16) com contagens por severidade e alertas novos em 24 h; **dia sem alerta aberto nem novo não envia**.

### Entrega (estados e retentativa)

`notification_deliveries`: `pending → sending → delivered` \| `retry` (volta a `sending`) \| `dead`. Final: `delivered`, `dead`. Atraso entre tentativas 30 s, 2 min, 10 min, 30 min, 1 h (teto), com *jitter*; **até 8 tentativas ou 24 h**, o que ocorrer primeiro, depois `dead` (*dead-letter*: fica listado, reenvio manual por `notification.manage`, e uma notificação **in-app** para administradores; **nunca** outro envio externo, para não criar laço). Falha de DNS, TLS, 3xx, 4xx (exceto 408/429) e 5xx contam; 429/`Retry-After` respeitado até 1 h. Duplicata: entrega **única por (canal, evento de alerta)** (`UNIQUE(channel_id, dedupe_key)`); como o transporte é *at-least-once*, o webhook leva `X-Tarantula-Delivery: <id estável entre tentativas>` para o receptor deduplicar. Proibido: `delivered`/`dead` → qualquer; reabrir `dead` (reenvio cria **nova** tentativa com novo `id`); entrega de canal desligado ou de organização cujo vínculo do canal foi removido.

### Assinatura HMAC do webhook `generic`

`X-Tarantula-Timestamp: <unix>` e `X-Tarantula-Signature: v1=<hex HMAC-SHA256(segredo, timestamp ‖ "." ‖ corpo)>` (`ring::hmac`; comparação em tempo constante no verificador de exemplo da documentação). Janela de reprodução recomendada ao receptor: 5 min. Corpo `tarantula.notification/v1` ≤ 16 KiB:

```json
{ "schema": "tarantula.notification/v1", "delivery_id": "…", "event": "alert.opened",
  "organization": {"id": "…"}, "alert": {"id": "…", "type": "agent_offline", "severity": "critical",
  "state": "open", "subject": {"kind": "agent", "id": "…", "label": "…"}, "occurrences": 1,
  "opened_at": "2026-11-10T12:00:00Z", "codes": {"threshold_minutes": 15}}, "url": "<base da WEB>/alerts/<id>" }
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
