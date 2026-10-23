# Referência visual do Tarântula

**Escolha confirmada:** `Tarantula App.dc.html` e sua marca atual (DEC-007). Documento de referência para implementação posterior em Vue/Inertia/FlyonUI. Não existe ainda uma implementação WEB para comparar.

## Fonte e ativos

O [mockup principal](<../referencias/mockups/Tarantula App.dc.html>) é a autoridade visual. App v1, estudo de identidade e opções de marca permanecem como histórico. O [manifesto](../referencias/manifesto.json) registra hashes das cópias preservadas.

Ativos extraídos do arquivo escolhido, sem redesenhar geometrias:

- [Marca da aplicação](assets/marca-app.svg): símbolo em teia/rede, pernas e nós; versão da barra lateral, 30 × 30, viewBox 100 × 100.
- [Marca do login](assets/marca-login.svg): variante para fundo escuro, 56 × 56.
- [Marca móvel](assets/marca-mobile.svg): versão simplificada original, 26 × 26.
- [Tokens completos](assets/tokens.json): 29 variáveis do tema claro e overrides escuros, compactos e móveis; inclui SHA-256 da fonte.

Os SVGs receberam apenas namespace XML e variáveis CSS do tema original para abertura independente. Não substituir a marca por emoji, ícone genérico ou logotipo criado por IA. Nome exibido: **Tarantula**, com subtítulo **Network Config Manager** conforme mockup; a grafia editorial “Tarântula” nos documentos não altera a marca.

## Tipografia e cor

| Uso | Referência |
|---|---|
| Interface, títulos, botões | Manrope, pesos 500/600/700/800 |
| IP, hostname, versão, código, dados técnicos | JetBrains Mono, pesos 400/500/600 |
| Texto base | 13 px, line-height 1,5; compacto 12 px |
| Fundo claro / cartão | `#F7F8F6` / `#FFFFFF` |
| Texto principal / secundário | `#15201D` / `#5F6E69` |
| Borda | `#E1E6E3` |
| Primária / hover | `#0E9F8E` / `#0B8577` |
| Superfície ativa / texto ativo | `#EEF8F5` / `#0C6B61` |
| Sucesso / aviso / erro / informação | `#2FB37A` / `#D98F22` / `#DC4A4A` / `#3B9FE0` |
| Fundo escuro / cartão escuro | `#0C1412` / `#132019` |
| Texto escuro / primária escura | `#EEF3F0` / `#2DC5B2` |
| Fundo de código claro / escuro | `#0F1A17` / `#0A1210` |

Não trocar por fontes padrão de um starter. O mockup carrega fontes via Google Fonts e runtime via CDNs; distribuição local das fontes e licenças deverá ser definida para a aplicação em ambientes restritos. A inspeção observou fontes carregadas, mas não valida ainda instalação offline das fontes.

## Desvios de acessibilidade em relação ao mockup (DEC-100)

O mockup reprova WCAG 2.1 AA (4,5:1 para texto; 3:1 para componentes) no tema claro. Por decisão do responsável (DEC-100, "escurecer só o texto"), a WEB desvia **apenas** nos itens abaixo; fundos, bordas, marca e o tema escuro permanecem os do mockup. Os valores do mockup continuam em `assets/tokens.json` (e em `app.css` como estão); os desvios são **tokens derivados** em `Tarantula-WEB/resources/css/app.css` (`--ok-text`, `--warn-text`, `--info-text`, `--err-text`, `--btn-pri`, `--btn-prih`), fora de `tokens.json`. `tests/Unit/DesignTokensTest.php` calcula os contrastes e falha se algum par cair abaixo do mínimo; a auditoria de geometria registra cada desvio como "justificado: DEC-100".

| Item (tema claro) | Mockup | WEB | Contraste antes → depois |
|---|---|---|---|
| Texto da pill "ok" sobre `#E3F5EC` | `#2FB37A` | `#1D7A50` | 2,36 → 4,69 |
| Texto da pill "warn" sobre `#FBF1DF` | `#D98F22` | `#8A5A10` | 2,37 → 5,28 |
| Texto da pill "info" sobre `#E4F1FB` | `#3B9FE0` | `#1F6FA8` | 2,53 → 4,69 |
| Texto da pill "err" sobre `#FBE7E7` | `#DC4A4A` | `#B23434` | 3,45 → 5,15 |
| Texto de erro (`.field-error`, `.req`, ação perigosa) sobre cartão `#FFFFFF` | `#DC4A4A` | `#B23434` | 4,10 → 6,12 |
| Botão primário, fundo em repouso (texto `#FFFFFF`) | `#0E9F8E` | `#0B8577` (`--prih`) | 3,30 → 4,53 |
| Botão primário, hover | `#0B8577` | `#097A6E` | 4,53 → 5,22 |
| Anel de foco (botões, links, selects, `tabindex`) | contorno padrão do navegador | contorno sólido 2 px `--pri`, deslocado 2 px | 3,30 sobre cartão e 3,10 sobre fundo (≥ 3:1); no escuro 7,80 e 8,66 |

O ponto das pills mantém a cor do mockup (`--ok`, `--warn`, `--info`, `--err`). Campos de texto mantêm o foco do mockup (borda `--pri` + anel `--acc`), que já destaca o campo; o contorno acima vale para os demais controles. **Foco dos campos de texto (`.ui-input:focus-visible`, `.login-input`; decisão: igual ao mockup):** sem contorno do navegador; o indicador é a borda de 1 px em `--pri` (3,30:1 sobre o cartão e 3,10:1 sobre o fundo no claro; 7,80 e 8,66 no escuro, ≥ 3:1) mais o halo de 3 px em `--acc`. O halo sozinho é quase invisível no claro (`#EEF8F5`); quem carrega o requisito de 3:1 é a borda. Não trocar por contorno sem nova decisão. No tema escuro nenhum valor mudou (todos os pares já passam: mínimo 5,16:1).

## Interruptor da consulta de senhas (DEC-108)

O interruptor de Configurações > Organizações reproduz o do mockup ("Ignorar linhas voláteis", linha 580): trilho 36×20 px, raio 999 px, botão 16×16 px a 2 px das bordas, ligado = `--pri` com o botão a 18 px, desligado com o botão a 2 px e sombra `0 1px 2px rgba(0,0,0,.2)`; texto de 13 px com nome em 700 e dica de 11 px em `--mfg`. Medido no navegador: 36×20, raio 999 px, `rgb(14,159,142)`, botão 16×16 em top 2 px / left 18 px. **Desvio de acessibilidade (DEC-100):** o trilho desligado do mockup (`--bd`) não chega a 3:1 contra o cartão, então ganha um contorno interno de 1 px em `--mfg`; o estado também é dito em texto ("Consulta ligada/desligada") e o controle é um `<input type="checkbox" role="switch">` com foco visível (anel de 2 px `--ring`). O harness de geometria não pareia este controle porque o mockup só o tem na seção Retenção/Segurança, que a WEB não renderiza (ver SEM_EQUIVALENTE em `tests/geometry/pairs.ts`).

## Desvio declarado: navegação inferior móvel (DEC-103)

O mockup tem, no móvel, Visão geral, Dispositivos, Topologia, Conformidade e Alertas (os três últimos desabilitados na WEB). Por decisão do responsável (DEC-103, "só itens habilitados"), a barra da WEB leva **Visão geral, Dispositivos, Agendamentos, Usuários e Configurações**; os ícones e rótulos dos itens 3 a 5 são os do menu lateral da WEB. **Usuários** só existe para o administrador global (a tela é só dele): para os demais a barra tem 4 itens, em colunas iguais (`grid-auto-flow: column; grid-auto-columns: minmax(0, 1fr)`), sem item morto. Preservado do mockup: altura de 69 px, itens de 56 px, largura de ~76 px com 5 itens (95,5 px com 4), ícone de 20 px e rótulo de 10 px. O item ativo reflete a rota (`aria-current="page"`). O harness visual mascara os itens 3 a 5 nos dois lados; os itens 1 e 2 e a barra seguem comparados.

## Composição a preservar

Barra lateral clara com marca no topo, busca, navegação com ícones de traço e indicador de seleção; estado do coletor e usuário na base. Cabeçalho com título/contexto e controles de densidade, tema e alertas. Conteúdo com filtros, ação primária teal, cartões e tabelas de densidade operacional.

Raios originais: 10 px e 14 px; controles de 36 px; padding de conteúdo 20 px; gap 16 px; padding de linha 12 px. Compacto: controles 32 px, conteúdo 14 px, gap 10 px, linha 7 px. Móvel: conteúdo 14 px e gap 12 px, cabeçalho reduzido e navegação inferior. A moldura de telefone do modo demonstrativo não é requisito de produção.

O dashboard possui cinco indicadores, gráfico de backups, distribuição de saúde, conformidade por site, fila, fabricantes, alertas, divergências e atividade. A tabela de dispositivos preserva busca, filtros, seleção, badges, ações, paginação e uso de monoespaçada em identificadores.

## Inventário de telas e escopo funcional

| Área visual | Elementos observados no HTML | Relação com a entrega |
|---|---|---|
| Login | Marca, painel escuro animado, formulário | Identidade confirmada; autenticação real por especificar |
| Visão geral | Indicadores, gráficos, fila, alertas e atividade | Proposta de tela inicial |
| Dispositivos | Lista, detalhe, configuração, histórico, informações, comparação e terminal | Backup/histórico no núcleo; terminal WEB confirmado na primeira versão em DEC-022 |
| Topologia | Visão de conexões | Confirmada na primeira versão em DEC-022; fontes de relações e contratos ainda a especificar |
| Conformidade | Políticas, evidências e assistente de três etapas | DEC-019 confirma correções manuais e automáticas; interface deverá representar as permissões e os fluxos definidos |
| Credenciais | Cadastro e referências de acesso | Contrato offline ainda pendente |
| Agendamentos | Trabalhos e execução | Deve representar agenda central e continuidade local |
| Ferramentas | Scanner, portas e sub-redes | Descoberta de ativos confirmada em DEC-022; escopo detalhado das ferramentas ainda a especificar. Não autoriza varredura real nesta preparação |
| Alertas / usuários / configurações | Administração e estados demonstrativos | Regras e permissões por especificar |
| Changelog e bugtracker | Elementos auxiliares | Não pressupõem serviços externos contratados |

Contadores, datas, percentuais, ativos, usuários e versão `v0.0.8` são dados de demonstração. Não devem virar dados de produção ou alegação de maturidade do software.

Integração Git opcional por organização foi aprovada em DEC-037; texto e estados devem distinguir backup central confirmado de exportação e respeitar retenção configurável, sem transformar “Manter tudo (Git)” em obrigação de retenção ilimitada. DEC-038 aprova Telnet legado, desligado por padrão e habilitado explicitamente por organização e ativo; o controle não concede permissão de escrita. Contratos de Git/Telnet continuam em PEN-012. Correções automáticas foram aprovadas em DEC-019 e seu texto deverá refletir regras/permissões previamente definidas, com execução auditável. A identidade visual permanece preservada; outras funções demonstradas ainda dependem de decisões próprias.

## Evidência renderizada

Capturas feitas em 07/10/2026 com Edge existente, por Playwright, servindo somente os arquivos locais de referência. Nenhum erro JavaScript de página foi observado nas telas capturadas.

- [Dashboard claro — desktop 1440 × 1000](../referencias/capturas/dashboard-desktop.png).
- [Dashboard escuro — desktop](../referencias/capturas/dashboard-escuro.png).
- [Dispositivos — desktop](../referencias/capturas/dispositivos-desktop.png).
- [Dashboard — viewport móvel 390 × 844](../referencias/capturas/dashboard-mobile-viewport.png).
- [Relatório da inspeção](../referencias/capturas/inspecao.json).

Após estabilização do layout móvel, viewport e largura do documento mediram 390 px: não foi confirmado transbordamento horizontal nessa medição. A primeira captura de página inteira teve largura transitória maior durante a troca de viewport; não deve ser usada como prova de defeito persistente. Capturas de página inteira podem representar barras fixas no meio da imagem; comparar também o viewport.

Esta inspeção cobre as telas listadas, não todas as interações nem uma auditoria completa de acessibilidade. Links escuros, contraste de controles, foco, teclado, zoom, estados vazios/erro e movimentos devem ser verificados ao portar a interface. Ajustes que afetem a referência aprovada devem ser apresentados ao responsável.

## Aplicação ao desenvolvimento

Reutilizar FlyonUI onde seu comportamento corresponda ao contrato, com tokens Tarantula; o runtime `support.js`/React/Babel permanece apenas na referência. Em Inertia, verificar inicialização e descarte dos componentes após navegações. Diff de configuração precisa de motor textual e renderer próprios para esse tipo de dado; o componente visual de comparação do FlyonUI não resolve esse contrato.

Para cada tela implementada: usar o mesmo viewport, fontes e tema; comparar hierarquia, marca, alinhamento, espaçamento e estados; testar teclado e responsividade; anexar evidência da implementação. Dados atrasados, agente offline e falha de coleta precisam ser distinguíveis sem depender só de cor. Fidelidade de implementação só poderá ser declarada depois dessa comparação.
