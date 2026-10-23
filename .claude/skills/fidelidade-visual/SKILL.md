---
name: fidelidade-visual
description: Procedimento para implementar e conferir telas da WEB pixel perfect contra o mockup aprovado (Tarantula App.dc.html). Use ao criar, alterar ou revisar qualquer tela Vue/Inertia/FlyonUI do Tarântula.
---
# Fidelidade visual

Autoridade: `docs/referencias/mockups/Tarantula App.dc.html`. Tokens e marca já extraídos: `docs/design/assets/tokens.json`, `marca-*.svg`. Mapa de telas e medidas: `docs/design/REFERENCIA-VISUAL.md`; regras: `DESIGN.md`. Não redesenhar, não trocar fontes (Manrope / JetBrains Mono), não copiar `support.js` nem o runtime React/Babel; dados do mockup (contadores, `v0.0.8`, usuários) são demonstração e nunca entram como dados reais.

1. **Localizar a tela** no mockup e listar seus estados: claro/escuro, confortável/compacto, desktop (1440×1000) e móvel (390×844, navegação inferior), hover/foco/seleção, vazio/carregando/erro.
2. **Implementar** em Vue + FlyonUI + Tailwind 4 com os tokens (`tokens.json`), raios 10/14 px, controles 36/32 px, texto base 13/12 px, espaçamentos 20/16/12 px. Marca = SVG do mockup. Semântica HTML, foco visível, teclado, estado nunca só por cor. Skills: `impeccable`, `design-taste-frontend` (sem impor React/landing).
3. **Capturar a referência**: servir `docs/referencias/mockups` em loopback (como `docs/desenvolvimento/capturar-mockup.cjs`, ajustando o `require` do Playwright para o de `Tarantula-WEB/node_modules`); exige rede para as fontes — confirme `document.fonts.check` antes de capturar, senão a comparação é inválida.
4. **Capturar a implementação** com os mesmos viewport, tema, densidade e conteúdo fixo (fixture sanitizada equivalente ao do mockup; mascarar apenas dados dinâmicos).
5. **Comparar** com Playwright (`toHaveScreenshot`, tolerância declarada no teste) e conferir `getComputedStyle` de cor, família, tamanho, raio, altura e padding contra `tokens.json`. Registrar diferenças restantes (antialiasing de fonte é a única aceita sem correção).
6. **Concluir** só com comparação renderizada anexada ao relato: capturas lado a lado, lista de diferenças, estados cobertos e os não cobertos. “Build verde” ou “segui o mockup” não é prova de fidelidade (AGENTS.md). Revisão final do Sênior e `impeccable` crítica/polish.
