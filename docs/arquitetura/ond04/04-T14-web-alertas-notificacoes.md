> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1).**

## WEB: Alertas e logs, Notificações, Agendamentos completo, sino e relatório de problema (04-T14)

Fontes: roadmap 3.4, mockup (item "Alertas" com selo de contagem; tela "Alertas e logs" com abas, linhas com severidade, "Reconhecer" e "Silenciar", "Log do coletor" com "Ao vivo" e "Baixar"; "Agendamentos" com cron, alvo, tipo, próximo, último e chave liga/desliga; Configurações → Notificações com canais e eventos; sino do cabeçalho; modal "Reportar bug"), API de [04-T8](04-T8-alertas.md), [04-T9](04-T9-notificacoes-externas.md), [04-T10](04-T10-notificacoes-app.md), [04-T11](04-T11-logs-relatorio.md), [04-T12](04-T12-agendas-janelas.md). Código (dono WEB; arquivos compartilhados — `routes/web.php`, `ServerApi.php`, `AppLayout.vue`, `SettingsLayout.vue` — com o Integrador): `Pages/Alerts/**`, `Pages/Schedules/**` (estende o existente `StatusSchedules`), `Pages/Settings/Notifications.vue`, `Components/NotificationBell.vue`, `Components/ProblemReportDialog.vue`, controladores e `app/Support/*Panels.php` correspondentes, `lib/alerts.ts`, `lib/notifications.ts`; testes `tests/Feature/*`, `tests/js/*`. As mesmas **regras de fronteira, estados obrigatórios, tratamento de conteúdo de equipamento e gates visuais** de [04-T13](04-T13-web-conformidade.md) valem aqui; não as repito.

### Telas e dados

| Tela | Dados (SERVER) | Comportamento |
|---|---|---|
| **Alertas** | `GET alerts`, `GET alerts/{id}`, `POST …/acknowledge\|silence\|resolve` | lista com filtros (estado, severidade, tipo, ativo); contagens por severidade; **Reconhecer** e **Silenciar** (seletor de duração limitado ao máximo do papel, que o SERVER ainda confere) só para `alert.acknowledge`; alerta silenciado mostra "silenciado até"; resolvido por sistema ou por pessoa é diferenciado; `resolve` só em tipo manual. Tipos "indisponíveis" (fonte ausente) aparecem como tal, nunca como "sem alertas" |
| **Logs do AGENT** (aba de Alertas e logs) | `GET agents/{id}/logs`, `…/download` | seletor do AGENT da organização; filtros nível/componente; **"Ao vivo"** = *polling* a cada **2 s** com `after=<último>` só com a aba visível (pausa em `visibilitychange`, volta ao retomar; respeita `429`/`Retry-After`; para ao desligar a chave); contador `dropped`/`evicted` visível; "Baixar" só até o limite do SERVER; só para `agent_log.read` (leitor vê o estado "sem permissão") |
| **Agendamentos completo** | `GET schedules`, `…/executions`, `POST pause\|resume\|run`, `POST …/executions/{e}/cancel`, `GET|POST change-windows…` | lista unificada (tipos `config`, `facts`, `status` legado só leitura, `policy_evaluation`, internos somente leitura), próxima execução, último resultado, histórico por agenda; **pausar/retomar/executar agora/cancelar execução** com confirmação; autorização (validade) mostrada e renovação explícita; **janelas de mudança** em aba própria (cron, duração, fuso, escopo) com a explicação fixa "apenas sinaliza, não impede"; não se oferece criar agenda de escrita |
| **Configurações → Notificações** | `GET|POST notification-channels…`, `notification-rules`, `notification-deliveries`, `POST …/test` | canais (e-mail, webhook; Slack como formato do webhook), **nunca** exibe segredo nem URL de Slack (valor oculto; só o host); regras (tipos, severidade mínima, imediato/resumo diário); entregas com estado, tentativas e `dead` com "reenviar"; "Testar" mostra só `ok` ou `remote_unreachable`/códigos de política (sem detalhe de rede); aviso fixo quando a lista de destinos da instalação está vazia ("nenhum destino permitido: nada será enviado"). Somente `notification.manage`; a **lista de destinos da instalação** é tela do Administrador global (fora da organização) |
| **Sino** | `GET notifications`, `unread-count`, `POST …/read`, `read-all` | contador no cabeçalho (*polling* de 30 s com a aba visível), painel com as **próprias** notificações, abrir leva ao alerta, "marcar todas"; lista vazia explica ("nenhuma notificação") sem sugerir que algo está funcionando se o SERVER falhou (`unavailable`) |
| **Reportar problema** | `POST problem-reports`, `GET …/{id}` | diálogo (título, tela atual preenchida pela WEB, severidade, descrição, "incluir diagnóstico") que cria o pacote sanitizado e oferece download; webhook opcional escolhendo **um canal existente**; descrição com segredo suspeito ⇒ erro do campo; **não existe** "Bugtracker" nem a marca de terceiros do mockup (nenhum literal do mockup no produto) |

### Particularidades

- **Silêncio e reconhecimento são do SERVER:** a tela não calcula validade nem papel; mostra `silenced_until` devolvido. O teto de 7 d do operador aparece como rótulo, mas o `400` do SERVER vale.
- **Polling, não WebSocket** (decisão do roadmap): um temporizador por tela, cancelado ao sair, sem acumular requisições em voo (a próxima só depois da resposta), com *backoff* em `429`/falha e indicador "desatualizado" depois de 3 falhas.
- **Chave liga/desliga das agendas** mapeia `pause`/`resume`: ligar exige autorização vigente (o SERVER recusa e a tela mostra o motivo; renovar é nova revisão pelo administrador).
- **Confirmações de ações destrutivas** (apagar canal, janela, agenda; reenviar `dead`; resolver alerta) com texto do efeito; `If-Match` e `Idempotency-Key` conforme o contrato; `412` ⇒ "mudou em outro lugar".
- **Privacidade do sino:** a WEB nunca pede notificação de outro usuário; o teste confere que a rota só envia o contexto da sessão.
- **Menu:** habilita "Alertas" e "Agendamentos" (hoje "Em breve"/parcial) e o selo de contagem usa `alerts` real; "Integrações" e SSO/NetBox continuam fora.

### Matriz (T-04) — o que a tela mostra por papel (a decisão é do SERVER)

| Elemento | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| Ver alertas | sim | sim | sim | sim |
| Reconhecer/silenciar | sim | sim | sim (≤ 7 d) | não |
| Limiares de alerta | sim | sim | não | não |
| Logs do AGENT, relatório de problema | sim | sim | sim | não |
| Canais, regras, entregas | sim | sim | não | não |
| Lista de destinos da instalação | sim (só global) | não | não | não |
| Agendas e janelas (gerir) | sim | sim | não (ver) | não (ver) |
| Sino | sim | sim | sim | sim (vazio) |

### Provas exigidas

Testes Laravel com o SERVER simulado: cada estado obrigatório; contrato dos `POST` (corpo, `Idempotency-Key`, `If-Match`), **polling** (parâmetros `after`, pausa sem foco: coberto no `tests/js` pela função pura de agendamento do temporizador), segredo nunca na resposta ao navegador (planta uma URL de Slack e uma chave HMAC no SERVER simulado e varre a página, o JSON de props e os cabeçalhos), notificação de outro usuário inalcançável, botões por capacidade, `v-html` ausente, agenda de escrita não oferecida, descrição de relatório com segredo ⇒ erro de campo. **Mutações** (≥ 6): exibir o segredo do canal; reconhecer sem checar capacidade; `Ao vivo` sem pausa em aba oculta; sino enviando `user_id`; "executar agora" sem confirmação; contagem de severidade somando resolvidos. Verificação visual no Browser embutido (SERVER sintético), desktop/800 px/móvel, claro e escuro; sem afirmar fidelidade pixel a pixel sem `tests/visual`.

### Dívidas previstas

Selo "Integrações" e Bugtracker do mockup sem decisão (P-03/P-04 têm onda própria); sem teste de componente Vue (limite do projeto); dependência do `GET /roles` servir as capacidades novas; carga de *polling* (sino a cada 30 s, logs a cada 2 s) medida só no laboratório.
