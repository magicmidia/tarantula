# Design system

<!-- impeccable:design-schema 1 -->

## Visual authority

`docs/referencias/mockups/Tarantula App.dc.html` é a referência visual aprovada para a WEB. Preserve marca, composição, cores, fontes, densidade e comportamento representados; este registro documenta a fonte, não autoriza redesenho. A tela é um mockup e não comprova implementação nem interações de produto.

## Brand mark

Use o símbolo SVG Tarântula do mockup: dois octógonos concêntricos, oito pernas radiais com nós e nó central. Preserve proporções, traço e contraste com o tema. Não substituir por ícone genérico, emoji ou fonte de ícones.

## Typography

- Interface e texto: Manrope, pesos 500, 600, 700 e 800.
- Código, identificadores, versões e dados técnicos: JetBrains Mono, pesos 400, 500 e 600.
- A referência importa ambas do Google Fonts com `display=swap`; não introduzir outras fontes. A estratégia de hospedagem local para produto fica para implementação própria.

## Color tokens

| Token | Escuro | Claro | Uso |
|---|---|---|---|
| Background | `#0C1412` | `#F7F8F6` | Fundo da aplicação |
| Surface | `#132019` | `#FFFFFF` | Superfícies e painéis |
| Foreground | `#EEF3F0` | `#15201D` | Texto principal |
| Muted | `#8FA39C` | `#5F6E69` | Texto secundário e metadados |
| Border | `#21332D` | `#E1E6E3` | Divisórias e contornos |
| Primary | `#2DC5B2` | `#0E9F8E` | Ação e destaque primário |
| Primary hover | `#45D4C1` | `#0B8577` | Estado hover primário |
| Secondary surface | `#1E2A26` | `#EEF1EE` | Superfície secundária |
| Accent surface | `#0E554E` | `#EEF8F5` | Destaque discreto |
| Accent foreground | `#AFE1D7` | `#0C6B61` | Texto sobre destaque |
| Success | `#4CCB93` | `#2FB37A` | Estado bem-sucedido |
| Warning | `#F2B75A` | `#D98F22` | Atenção |
| Error | `#F26B6B` | `#DC4A4A` | Falha |
| Info | `#5FB3EA` | `#3B9FE0` | Informação |

Use os fundos de estado e os contrastes definidos no mockup; não comunicar estado somente pela cor.

## Layout and components

- Aplicação densa de operação: navegação persistente, contexto da organização, conteúdo principal legível e dados técnicos alinhados.
- Use os raios e espaçamentos da referência (`10px` e `14px` nos tokens de raio; valores menores são específicos aos controles e linhas).
- Monospace identifica dados técnicos, não é decoração. Reservar sombras leves para hierarquia de superfície.
- Replicar claro/escuro, navegação e responsividade a partir do mockup, preservando semântica, teclado, foco visível e estados vazios, carregando e erro.

## Implementation boundary

HTML, dados e atributos de interação do mockup são evidência visual. Não copiar `support.js` nem o runtime React/Babel da demonstração para a aplicação. Reimplementar comportamento com Laravel/Inertia/Vue/FlyonUI conforme as decisões aprovadas.
