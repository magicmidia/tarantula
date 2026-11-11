> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior: não obrigatória (a lógica é do SERVER, T2/T4/T5).**

## WEB: Ferramentas e painel Vizinhos (05-T10)

Fontes: roadmap 3.5 (T10: "scanner, verificador, sub-redes reais"; "Criar site com esta rede"), mockup `docs/referencias/mockups/Tarantula App.dc.html` (menu **Ferramentas** com **Scanner de rede**, **Verificador de portas**, **Editor de sub-redes**; scanner com "Faixa (CIDR)" e barra de progresso; verificador com "Host ou IP", portas 22/23/80/443/161/830/8443 e resultado Aberta/Fechada/Filtrada; editor com divisão "2/4/8… sub-redes (+n bits)" e botão "Criar site com esta rede"; painel "Vizinhos LLDP" no detalhe do dispositivo), [05-T2](05-T2-descoberta-server.md), [05-T4](05-T4-verificador-portas.md), [05-T5](05-T5-topologia-server.md) (API), DEC-120 (sites com CIDRs opcionais), skills `fidelidade-visual`, `impeccable`, `design-taste-frontend`. Esta tarefa lê o mockup **por inteiro** antes de implementar e registra os afastamentos (a redação deste rascunho conferiu só os trechos citados). Dados e textos de exemplo do mockup (`10.20.3.0/24`, "ICMP + TCP SYN + LLDP · 254 endereços · 8 threads") **não entram**.

Código (dono WEB; compartilhados têm o Integrador como único escritor): `Pages/Tools/{Index,Scanner,PortCheck,Subnets}.vue`, `Components/Tools/{ScopePanel,RunProgress,CandidateTable,RegisterDialog,PortChips}.vue`, `Components/AssetNeighborsPanel.vue` (importado em `Pages/Assets/Show.vue` pelo Integrador), `lib/subnet.ts`, `lib/tools/{polling,candidates}.ts`, `app/Http/Controllers/Tools{Discovery,PortCheck}Controller.php`, `AssetNeighborsController.php`, `app/Support/ToolsPanels.php`; testes `tests/Feature/Tools*Test.php`, `tests/js/{subnet,tools_*}.test.mjs`. Menu "Ferramentas" (hoje desabilitado) é do Integrador. **Nenhuma dependência nova.**

### Regras de fronteira (PHP só adapta)

O controller repassa as rotas de T2, T4 e T5 com a sessão do usuário. **Nada é decidido na WEB:** escopo, grant, limite, papel, correspondência com inventário e estado são do SERVER; a UI valida só para dar retorno rápido (CIDR bem formado, número de portas) e **sempre** mostra o erro do SERVER (`422 target_out_of_scope`, `429`, `409`). A UI esconde o que o **papel** já negaria e trata o **grant** pela resposta. O **editor de sub-redes não chama o SERVER** (cálculo no cliente, DEC/roadmap), salvo o "Criar site".

### Scanner de rede (descoberta)

- **Sem escopo cadastrado:** estado vazio que diz a ação ("Nenhum escopo de descoberta. Um administrador define as redes que podem ser varridas."), com o botão **Novo escopo** para quem pode.
- **Execução:** escolhe um **escopo** (lista de `discovery-scopes`), digita a **faixa (CIDR)** — dica local de que deve caber no escopo (decisão do SERVER), mostra "N endereços" **calculado do SERVER** (`effective_hosts` na resposta), protocolos e portas do escopo **como texto** (nada de "TCP SYN": a v1 faz *connect* TCP e ICMP sem privilégio; afastamento do mockup). **Iniciar varredura** envia `POST discovery-runs` (recibo `202`); a tela acompanha por consulta (`GET discovery-runs/{id}`) com intervalo 2 s e recuo, **para** ao estado final e ao sair da tela; **Cancelar** envia `cancel`. Mostra `wait_reason` (`agent_outdated`, `waiting_agent`, `waiting_package`, `waiting_window`, `waiting_slot`), progresso e resumo (sondados, vivos, candidatos, `icmp_unavailable`, `sanitized_fields`).
- **Estados da execução:** na fila, em andamento, concluída, **parcial** (motivo: janela, prazo, cancelada), falha (`agent_lost`, `agent_out_of_scope`…), cancelada, expirada; cada um com texto próprio.
- **Candidatos** (tabela com cursor, filtros por estado/faixa/execução): IP, estado (**Novo, Conhecido, Ambíguo, Ignorado, Cadastrado**, texto + ícone, não só cor), latência, portas abertas, banner SSH/Telnet e `sysDescr`/`sysName` **como texto** (nunca HTML), serial/chassis, MAC e fabricante (OUI) rotulados **"não verificado"**, ativos correspondentes e o tipo de correspondência (`serial`, `chassis`, `ip_only`). **Ambíguo** mostra os ativos candidatos e **nunca** oferece vínculo automático. Ações (quem tem `discovery.triage` e `asset.create`/`asset.update`): **Registrar** (diálogo: *criar* com nome do host/nome de exibição/site pré-preenchidos do que o SERVER devolveu, ou *vincular* a um dos ativos listados, com `acknowledge_ambiguity` explícito quando o SERVER o exige; mostra `filled[]` do vínculo), **Ignorar**, **Restaurar**. Sem "Exportar CSV" (Pergunta 18).
- **Painel de escopos (administrador):** criar/editar (nova revisão)/remover escopo com os campos do T2; mostra os motivos de `422` (`range_not_private`, `ipv6_unsupported`, `range_denied`, `limit_over_ceiling`…); campo `allow_snmp_v2c` com o aviso fixo "a *community* v2c trafega em claro para todos os hosts vivos"; o seletor de credencial SNMP lista **só perfis de finalidade `discovery`** (M7) e traz o aviso fixo "a credencial de descoberta é apresentada a todos os hosts vivos do escopo, inclusive não cadastrados; use uma credencial dedicada e somente leitura"; execução recusada com `scope_changed` mostra "O escopo mudou depois do pedido; refaça a varredura" (L6).
- Matriz da tela por papel (a decisão é do SERVER): Administrador global/da organização veem execuções e candidatos; o **Operador vê só os escopos, execuções e candidatos dos sites cobertos pelos grants dele** (L4: o SERVER limita; lista vazia sem grant, com texto que descreve a ação); **iniciar** aparece para os três e o grant é conferido pelo SERVER; criar/editar escopo só administrador; Leitor: a ferramenta mostra "sem permissão".

### Verificador de portas

Campo **Host ou IP** (IPv4 literal; aviso de que nome de host não é aceito) **com a escolha do escopo** (`scope_id` vai no corpo, L5) **ou** escolha de um **ativo** (usa o IP do inventário; a UI não o envia; o ativo precisa estar dentro de um escopo de descoberta do AGENT que o serve, H4: erro `asset_outside_discovery_scope` com texto próprio), portas como *chips* (padrão 22, 23, 443; 80, 830, 8443 disponíveis; livre até 16). A porta **161** continua oferecida, com a nota fixa "SNMP usa UDP; este teste é TCP" (afastamento do mockup). **Verificar** ⇒ `POST port-checks`; acompanha como o scanner; resultado por porta **Aberta / Fechada / Filtrada / Inalcançável** com contadores e latência; "Verificar novamente". Erros do SERVER (`target_out_of_scope`, `asset_outside_discovery_scope`, `range_not_private`, `asset_without_address`, `range_denied`, `429`) aparecem com texto próprio. Estados: aguardando AGENT, offline, expirada (10 min), cancelada.

### Editor de sub-redes (cliente)

`lib/subnet.ts`: IPv4, `a.b.c.d/p` com `p` de 0 a 32; calcula máscara, curinga, rede, *broadcast*, primeiro/último endereço utilizável e total de endereços utilizáveis (regras de `/31` com dois endereços, RFC 3021, e `/32` com um); **divide** em 2, 4, 8… sub-redes (+n bits, até `/32`), listando-as; entrada inválida ⇒ mensagem, sem exceção. Aritmética em inteiros sem sinal de 32 bits. **Criar site com esta rede** abre o diálogo de site existente com a rede preenchida e chama o `POST` de sites existente (capacidade `site.manage`: só administrador vê o botão). Sem IPv6 (o mockup não o tem). Nenhuma chamada ao SERVER para o cálculo.

### Painel Vizinhos (detalhe do ativo)

`AssetNeighborsPanel.vue` consome `GET assets/{a}/neighbors`: tabela (porta local → vizinho:porta remota, origem LLDP/CDP/SNMP/manual, confiança, estado derivado, "visto há …"), contador, link ao nó na Topologia e **Redescobrir** (o `refresh` do ativo; recusa do SERVER mostrada com o motivo). Estados: sem coleta ainda (descreve a ação), carregando, falha, dados atrasados (idade da última observação), obsoleto/conflito sinalizados. O mockup mostra só a contagem "Vizinhos LLDP"; a tabela é acréscimo necessário (mesmo design system, P-02).

### Estados obrigatórios (todas as telas)

Carregando, vazio (descreve a ação), falha, permissão insuficiente, dados atrasados, AGENT offline, operação aceita/em andamento/concluída/parcial/falha. Ações de rede sempre mostram organização, escopo/ativo e alvo.

### Conteúdo de equipamento é dado

Banner, `sysDescr`, `sysName`, nome de vizinho: texto com limite visual e `title`; **proibido** `v-html`/`innerHTML`; nunca vira link, comando ou seleção de modelo.

### Provas exigidas

1. **Sub-redes (`subnet.test.mjs`):** vetores conhecidos (`/0`, `/8`, `/16`, `/24`, `/30`, `/31`, `/32`, redes não alinhadas como `10.20.3.7/24` normalizadas para a rede), divisão +1/+2/+3 bits e limite em `/32`, entradas inválidas (`256.0.0.0/8`, `/33`, texto, IPv6) ⇒ erro tratado; os vetores citam a regra (RFC 4632 para CIDR, RFC 3021 para `/31`).
2. **PHP (`Tools*Test.php`, `ServerApi` falso com sentinelas):** tudo que se renderiza vem da API (varredura dos literais do mockup); erros do SERVER viram o texto certo; nenhuma decisão local (grant/escopo simulados não mudam o resultado); Leitor sem ação e URL forçada ⇒ `403`; a faixa digitada fora do escopo mostra o `422` do SERVER.
3. **Candidatos:** `ambiguous` não oferece vínculo automático; `known` não oferece "criar"; `identity_changed_at` sinalizado; banner com `<script>` aparece literal; MAC sempre "não verificado".
4. **Acompanhamento:** o intervalo para ao estado final, ao sair e em `404`; recuo em `5xx`; nenhuma consulta infinita (teste com relógio falso).
5. **Estados:** um teste de DOM por estado.
6. **E2E (T11):** varredura no laboratório (candidatos novo/conhecido/ambíguo), registro idempotente, verificador de portas, painel Vizinhos após `refresh`.
7. **Gates:** `php artisan test`, `npm.cmd run typecheck`, `npm.cmd run build`, `vendor/bin/pint --test`; **gates visuais** de `fidelidade-visual` (viewports e temas do mockup; teclado, foco, zoom, mobile).

### Dívidas previstas e afastamentos do mockup

Sem "Exportar CSV" (Pergunta 18); sem "TCP SYN" (texto real do escopo); porta 161 com nota; execução e candidatos reais no lugar de linhas fixas; mockup não tem escopos, parcial/cancelada nem tabela de vizinhos (acréscimos necessários).
