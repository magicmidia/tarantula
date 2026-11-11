> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior: não obrigatória (a lógica é do SERVER, T5).**

## WEB: Topologia (05-T6)

Fontes: roadmap 3.5 (T6: "hierárquico e força, painel de seleção, filtros, zoom (XL)"; teste: "desempenho com 1.000+ nós (nível de detalhe)"; decisão: layout calculado no cliente por biblioteca de grafos leve, relatório de dependências), mockup `docs/referencias/mockups/Tarantula App.dc.html` (tela **Topologia**: título "Topologia viva", subtítulo "N nós · M enlaces · descoberta LLDP/CDP há *t*", alternância **Hierárquico / Teia**, busca, nó selecionado com painel lateral, contadores como "Vizinhos LLDP"), [05-T5](05-T5-topologia-server.md) (API), [03-T20](../ond03/03-T20-web-abas-config.md) (molde de abas), skills `fidelidade-visual`, `impeccable`, `design-taste-frontend`, `tailwind-patterns` (FlyonUI/Tailwind 4, sem React). Esta tarefa lê o mockup **por inteiro** antes de implementar e registra no arquivo onde a v1 se afasta dele (a redação deste rascunho conferiu só os trechos citados). Os dados do mockup (11 nós, `core-sw-01`, "há 6 min") são **ilustrativos e não entram** no produto (regra "nenhum dado fictício", roadmap 5.2).

Código (dono WEB; arquivos compartilhados — `routes/web.php`, `ServerApi.php`, `AppLayout.vue`, `package.json` — têm o Integrador como único escritor): `Tarantula-WEB/resources/js/Pages/Topology/Index.vue`, `Components/Topology/{Graph,GraphList,NodePanel,LinkPanel,Filters,Legend,ManualLinkDialog}.vue`, `lib/topology/{model,layoutHierarchical,layoutForce,detail}.ts`, `app/Http/Controllers/TopologyController.php`, `app/Support/TopologyPanels.php`; testes `tests/Feature/Topology*Test.php`, `tests/js/topology_*.test.mjs`. Entrada de menu "Topologia" (hoje desabilitada em `AppLayout.vue`: some o "Em breve") é do Integrador. Dependência (**aprovada em DEC-131 #2** como "biblioteca leve de layout de grafo"; a candidata é `d3-force` ou equivalente leve, a escolha final e a **versão fixa** saem do **relatório de dependência P-01** — licença, tamanho, árvore transitiva — com revisão do Sênior antes do lockfile): o layout **hierárquico é escrito no projeto**.

### Regras de fronteira (PHP só adapta)

- **Nenhuma regra canônica na WEB:** a WEB não reconcilia, não decide obsolescência, conflito, confiança nem vínculo; só mostra e envia o que o SERVER devolve. O controller repassa `GET topology/graph` (com `ETag`/`If-None-Match`), `links`, `nodes`, `refresh`, `settings` e as ações de enlace/vínculo; a decisão final é `403/404/409/412/422` do SERVER. A UI **esconde** o que o **papel** já negaria (Leitor não vê "Redescobrir" nem edição; Operador não vê edição de enlace) e trata o **grant** do `refresh` pela resposta (`accepted`/`refused`), sem tentar adivinhá-lo. **Leitor (L4):** o nó vizinho não gerenciado chega **sem endereço de gestão e sem chassis**; a tela mostra o que vier, sem placeholder inventado. `refused.reason = agent_outdated` mostra "AGENT desatualizado" (T0, H2).
- **Só layout no cliente** (posição dos nós); posições **não** são enviadas ao SERVER nem guardadas como dado do produto (preferência local de camada/zoom pode ir a `localStorage` dentro de `try/catch`).
- Nomes, portas e descrições de vizinhos vêm de equipamento: **dado**, sempre texto (sem `v-html`), com truncamento visual e `title`.

### A tela

Cabeçalho: título, resumo **"N nós · M enlaces · última coleta de vizinhos há T"** com `T` = `latest_observation_at` do SERVER (se não houver observação, a frase diz que ainda não há coleta; nada de número inventado), seletor **Hierárquico / Teia**, busca (por nome/IP/porta, só nos dados carregados), botão **Redescobrir** (com o conjunto atual: ativos visíveis, até 50, ou o site) e **Novo enlace** (administrador).

Área do grafo + **painel de seleção**:

- **Nó** selecionado: nome, tipo (ativo gerenciado / vizinho não gerenciado), link ao detalhe do ativo, site, estado do ativo, lista de enlaces (porta local → vizinho:porta remota) com origem, confiança, estado e "visto há …"; para vizinho não gerenciado: sugestão de vínculo (`suggested_asset_id`) e ação **Vincular a ativo** (administrador).
- **Enlace** selecionado: pontas, origem (LLDP/CDP/SNMP/manual; `inferred` não aparece na v1), **confiança**, **estado** (ativo, **obsoleto**, **em conflito**, rejeitado), `observed_by` de cada ponta, últimas observações (≤ 20); ações do administrador: **resolver conflito** (aceitar/rejeitar), **apagar** (só manual), editar nota.
- **Codificação por proveniência** (nunca só por cor, DEC-100): observado = linha contínua; **manual = tracejada longa** com ícone; **obsoleto = pontilhada** e rótulo "obsoleto"; **conflito = traço duplo/alerta** com ícone e texto; confiança `high`/`medium` por espessura e texto no painel. **Legenda** sempre disponível. Utilização de enlace: **inexistente** (P-52): nenhum rótulo "%".
- **Filtros:** site, origem, estado (ativo/obsoleto/conflito), confiança, "ocultar obsoletos"; refletem na consulta (`GET topology/graph`/`links`), não só na tela.
- **Zoom/pan** (roda, gesto, botões, teclado), **ajustar à tela**, **foco no nó** (`focus` + `depth`).
- **Ver como lista** (alternativa acessível e útil acima de centenas de nós): tabela de nós e de enlaces com os mesmos filtros, navegável por teclado e leitor de tela; é acréscimo de acessibilidade fora do mockup e **vai para revisão** (ARQUITETURA: ajustes de acessibilidade que alterem a referência são apresentados, não aplicados em silêncio).

### Camadas e desempenho (1.000+ nós)

O SERVER limita a resposta a **500 nós** e devolve **agrupamento por site** acima de 300 (T5, S5-9): a tela abre no **nível de visão geral** (um nó por site, com contagem e enlaces agregados), e **expandir site** (`expand`) carrega os nós dele; `focus`+`depth` carrega a vizinhança. Nível de detalhe no cliente: acima de ~150 nós visíveis os rótulos só aparecem para seleção, passagem do mouse ou zoom maior; os enlaces de um mesmo estilo são desenhados em **um** elemento `path` por estilo (reduz o DOM); a simulação da "Teia" tem **teto de iterações** (parada fixa) e roda fora da *thread* de renderização quando possível; posições ficam em *cache* por `ETag` (a revisão do grafo). **Orçamento de desempenho:** o contrato **não** afirma número; a tarefa **mede** (grafo sintético de 1.200 nós/2.000 enlaces via `ServerApi` falso; tempo de layout, quadros por segundo no pan/zoom, memória) e registra a medição e a máquina; sem medição, nada de "suporta 1.000+" (DEC-015, LIÇÕES 17).

**Layout hierárquico (escrito no projeto, determinístico):** raízes = nós de maior grau (ou ativos com papel de núcleo no inventário, se o SERVER os informar); camadas por busca em largura; ordenação por baricentro com teto de passadas; componente desconexo em faixa própria; mesmo grafo e mesma semente ⇒ mesmas posições. **Teia:** `d3-force` com semente fixa, teto de iterações e nenhuma posição aleatória do `Math.random`.

### Estados obrigatórios (ARQUITETURA)

Carregando (esqueleto); **vazio** que descreve a ação disponível ("Nenhum enlace conhecido. Use **Redescobrir** (requer permissão de coleta) ou cadastre um enlace manual"; nunca "em breve"); sem permissão (Leitor lê o grafo, não vê ações); falha (`5xx`/rede, com tentar de novo); **dados atrasados** (a faixa mostra a idade de `latest_observation_at`; enlaces obsoletos aparecem como tal); **AGENT offline** (o `refused` de `refresh` mostra `not_served`/offline por ativo); operação aceita/em andamento (`202` do `refresh` com lista de aceitos e **recusados com motivo**); resposta `truncated` (aviso "mostrando parte; refine por site"); filtro sem resultado.

### Matriz (T-04): o que a tela mostra por papel (a decisão é do SERVER)

| Elemento | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| Ver grafo, painel, lista, filtros | sim | sim | sim | sim |
| **Redescobrir** | sim (o SERVER confere o grant por ativo) | idem | idem | — |
| Novo enlace, apagar manual, resolver conflito, vincular/desvincular nó, ajustar obsolescência | sim | sim | — | — |

### Provas exigidas

1. **Layout (`tests/js/topology_layout.test.mjs`):** mesma entrada ⇒ mesmas posições (hierárquico e teia com semente); nunca `NaN`/`Infinity`; componentes desconexos, grafo com ciclo, nó isolado, um nó, vazio; raízes escolhidas conforme a regra; o teto de iterações é respeitado.
2. **Modelo (`topology_model.test.mjs`):** expandir/colapsar site; `truncated`; filtros; busca; mapeamento de estado/origem/confiança para o estilo **e** o texto (nunca só cor); `inferred`/campo desconhecido não quebra a tela.
3. **PHP (`Topology*Test.php`, `ServerApi` falso com valores sentinela):** o que se renderiza vem da API (nenhum literal do mockup: varredura da lista de literais bloqueados em `resources/js`, `app`, `lang`); `If-None-Match`/`304` repassados; `refresh` com `refused` mostra os motivos; **nenhuma decisão local** (papel/grant simulados no teste não mudam o resultado); Leitor sem ações e URL de ação forçada ⇒ `403`.
4. **Sem `v-html`/`innerHTML`** (varredura) e nomes com `<script>`/controle aparecem como texto.
5. **Estados:** um teste de DOM por estado do quadro acima.
6. **Desempenho:** medição registrada (ver acima); sem limiar escrito no contrato.
7. **E2E (T11):** contra o laboratório com personas SNMP/LLDP: grafo com proveniência, enlace manual criado e apagado, conflito resolvido, obsolescência.
8. **Gates:** `php artisan test`, `npm.cmd run typecheck`, `npm.cmd run build`, `vendor/bin/pint --test`; **gates visuais** de `fidelidade-visual` (mesmos viewports e temas do mockup; contraste, foco, teclado, zoom, mobile); aprovação visual só com comparação renderizada.

### Dívidas previstas e afastamentos do mockup

Visão em lista (acessibilidade) e agrupamento por site são acréscimos; o mockup não mostra confiança, conflito, obsolescência nem enlaces manuais (necessários ao contrato: mesmo design system, P-02); sem utilização de enlace; sem dado fictício; a lista exata de raízes do hierárquico depende de o SERVER informar o papel do ativo (conferir em CONTRATO-INVENTARIO).
