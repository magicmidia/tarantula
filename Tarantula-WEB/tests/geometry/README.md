# Auditoria de geometria e estilo mockup × WEB (F5)

Complementa o gate de pixels (`tests/visual`, DEC-099). Aquele compara capturas e mascara o conteúdo das telas; este mede, em pares de componentes equivalentes, `getBoundingClientRect` e `getComputedStyle` no mockup (`docs/referencias/mockups/Tarantula App.dc.html`) e na WEB, **sem exigir dados idênticos**. Ferramenta de teste; não é código de produto. Não altera `playwright.config.ts` nem `tests/visual/**` (só os importa: servidor estático do mockup, tema/densidade, navegação por tela, estabilização).

## Arquivos

| Arquivo | Papel |
|---|---|
| `pairs.ts` | Tabela declarativa: para cada par, seletor no mockup (caminho estrutural `P(…)`, o mockup só tem estilos inline), seletor na WEB (classes/IDs), grupos de propriedades, estados (hover/foco) e **justificativas** de diferenças aceitas. `SEM_EQUIVALENTE` registra o que não tem par e por quê |
| `measure.ts` | Resolução de seletores e leitura de estilos dentro da página; comparação (px ±0,5; `line-height`/`letter-spacing`/`opacity` ±0,01; fonte, cor, borda, sombra exatas); cor normalizada (rgb/hex/`color-mix` resolvido pelo navegador) |
| `session.ts` | Abre mockup e WEB na mesma variante (reutiliza o harness visual) |
| `audit.spec.ts` | Projeto `audit`: 5 telas × 1440×1000/390×844 × claro/escuro × confortável/compacto = 40 variantes |
| `control.spec.ts` | Projeto `control`: par igual passa, par com 1 px/outra cor/outro peso falha exatamente nessas propriedades |
| `dump.spec.ts` | Projeto `dump`: árvore medida (geometria + estilo) de uma tela, para escrever seletores |
| `report.ts` | Relatório JSON (`__generated__/report/geometry.json`) e tabela no stdout |

## Como ler o resultado

- **igual**: todas as propriedades medidas coincidem. **justificado**: diverge só onde o par declara motivo (decisão DEC-xxx ou razão escrita). **diverge**: diferença sem justificativa (achado; corrigir ou justificar). **ausente**: o seletor não achou o elemento (erro do instrumento; reprova o teste).
- Estados: só entram propriedades que mudaram em relação ao repouso em algum dos lados.
- Diferença só de pilha de reserva da fonte (`Manrope, sans-serif` × `Manrope, system-ui, sans-serif`) é listada à parte: o mockup mistura as duas pilhas; a família principal é a mesma.

## Adicionar ou corrigir um par

1. `DUMP_SCREEN=<tela> DUMP_VP=<viewport> npx playwright test -c playwright.geometry.config.ts --project=dump` e abra `__generated__/dump/*.txt`: cada linha tem o caminho (`[>2>1>1]`) usado em `P(2, 1, 1)`.
2. Acrescente o par em `pairs.ts`; no móvel, se a estrutura do mockup mudar, use `mockupMobile`. Justificar exige decisão ou motivo verdadeiro; não use justificativa para esconder um defeito.

## Limites (o que a auditoria não prova)

- Posição relativa e ritmo vertical **entre** componentes (só tamanhos e espaçamentos internos de cada par); alinhamento e quebra de linha com texto diferente.
- Larguras intermediárias (só 1440 e 390), comportamento responsivo entre elas, rolagem, sticky, animações.
- Estados além de hover e foco (pressionado, desabilitado, carregando, erro); modais e menus abertos.
- O que o par não seleciona: um elemento sem par não é medido. A paginação por cursor só é medida com um elemento inserido com as classes de produção (o laboratório tem 8 dispositivos por organização).
- Conteúdo do laboratório: números e textos são sintéticos; o que depende deles (alturas de listas, quebras) não é comparado.
