# T6 — Prova de compatibilidade WEB no Windows

**Resultado revalidado em 19/10/2026: parcial; microprova cross-page aprovada em revisão independente SOL/high.** A microprova executou a jornada E2E e comparou capturas no Edge headless; o recibo T2 registra os comandos, códigos de saída e hashes, incluindo as fontes entregues pelo build. A inspeção independente encontrou e levou à correção da retenção potencial de gatilhos substituídos e da divergência de tema após navegação. A segunda página Inertia agora é exercitada nos dois sentidos, com e sem o overlay aberto, pelo shell Blade persistente. A revisão SOL/high confirmou os percursos e recalculou os 17 hashes. Esta aplicação descartável em `Tarantula-WEB/provas/compatibilidade-windows/` não é a WEB do produto nem comprova operação administrativa ou compatibilidade de produção.

## Escopo e comportamento observado

- Laravel 13 expõe `GET /probe` com o view model `organizationLabel` e `state` (`ready` ou `unavailable`). A página Inertia/Vue usa o SVG da marca e os tokens de tema compartilhados.
- O modal FlyonUI vive no shell Blade, fora da raiz substituída pelo Inertia. Um listener delegado abre e fecha a instância por APIs públicas; o gatilho não usa `data-overlay`, evitando que FlyonUI retenha referências a botões remontados. Os links GET de estado usam `preserve-state`, mantendo estáveis o gatilho e o estado local do tema nesta página.
- `GET /probe/status` renderiza um componente Inertia distinto, com retorno a `/probe`; ambas as rotas usam o mesmo shell Blade e overlay persistente. O E2E cruza as páginas nos dois sentidos com modal aberto e fechado, incluindo o link exato `Abrir status com detalhes abertos` do shell, tema escuro ativo, identidade do modal estável, gatilho atual com `aria-expanded`, modal visível, `body` com overflow oculto, backdrop único, foco dentro do modal durante a navegação e retorno do foco ao gatilho após fechar. Em cada ciclo, confirma quatro eventos `open`, quatro `close` e uma resposta GET por clique, sem duplicação nos trajetos.
- O E2E também verifica estado, alerta legível, fontes carregadas, overflow do body, tema e capturas claro/escuro. São propriedades observáveis; não há medição de heap nem acesso a campos privados.
- Não há autenticação, cadastro, descoberta de ativos ou acesso a equipamentos.

**Limitação técnica ainda aberta:** a versão instalada do FlyonUI 2.4.1 não oferece, pela API pública examinada, comprovação de remoção de referências do `HSAccessibilityObserver` em teardown/recriação. O teste mantém a instância de overlay no shell, atravessa componentes Inertia distintos e não usa os gatilhos internos do FlyonUI; confirma identidade e comportamento observável, mas não mede GC/heap nem garante que o observador interno libere referências. Não foram usados campos privados ou patches de dependência.

## Ambiente e diagnóstico do bloqueio anterior

Foram usados os executáveis existentes no Laragon: PHP **8.4.20**, Composer **2.10.0** e Node **24.15.0**. Não houve instalação global, virtual host novo ou alteração de ACL/firewall. Locks da prova registram Laravel Framework **13.36.0**, `inertiajs/inertia-laravel` **3.0.0**, PHPUnit **12.5.39**, `@inertiajs/vue3` **3.9.1**, Vue **3.5.44**, FlyonUI **2.4.1**, Vite **7.3.7**, Tailwind CSS **4.3.3**, TypeScript **5.9.3**, Playwright **1.64.1**, `@vitejs/plugin-vue` **6.0.10** e `laravel-vite-plugin` **2.1.0**.

O timeout anterior em `127.0.0.1:4175` veio da política de rede do sandbox: até um cliente Node conectando ao servidor TCP criado no mesmo processo recebeu `EACCES`; a mesma prova fora do sandbox retornou `ok`. Um processo PHP antigo desta própria T6 ocupava a porta 4175; sua linha de comando foi confirmada antes de encerrar somente o PID 57940. A suíte Playwright executada fora do sandbox iniciou e encerrou seu servidor temporário. Em 19/10, PHPUnit no sandbox recusou o bootstrap porque o PHP reportou `is_readable() = false` até para arquivos existentes no workspace; `require` direto do autoload funcionou, e a suíte passou fora do sandbox. Nenhuma ACL ou configuração do sistema foi alterada para a reexecução. Outros processos PHP não foram alterados.

O alerta ausente tinha uma causa independente: o HTML continha `<p role="alert">`, mas o CSS gerado por FlyonUI incluía `.error-message { display: none }`, nome usado pela prova. Renomear a classe local para `.probe-error-message` tornou o aviso visível no carregamento inicial e após a navegação Inertia. A asserção inicial foi mantida no E2E para detectar regressão desse conflito.

## Verificação

Antes da implementação, `ProbeTest` falhou com 404 e o E2E falhou por ausência do estado/elemento esperado, como registrado na execução inicial. Após as correções de 15/10/2026:

| Verificação | Resultado |
|---|---|
| `php.exe artisan test` | 5 testes, 35 assertions, exit 0. |
| `npm.cmd run typecheck` | `vue-tsc --noEmit`, exit 0. |
| `npm.cmd run build` | Vite compilou 571 módulos, exit 0. |
| `npm.cmd run test:e2e` | 4 testes passaram no Edge headless, exit 0. Incluem navegação entre duas páginas Inertia, ciclo interativo, fontes carregadas, tema persistente, identidade do modal, foco, backdrop/eventos únicos, capturas claro/escuro e renderização da referência. |
| Recibo e validador T2 `.local/homologacao/t6/t6-windows-report.json` | O recibo contém quatro comandos, logs/códigos de saída e 17 artefatos hasheados, entre eles as duas fontes compiladas. T2 valida estrutura e contenção de caminhos, não executa nem atesta comandos; a revisão SOL/high confirmou os 17 hashes e os logs atuais. |
| `impeccable.cmd detect --json` após a alteração | Exit 0, JSON `[]`. |

Uma revisão independente inicial encontrou um caminho de retenção em `updateToggles()` e tema inconsistente após navegação. A correção removeu o rebinding e preservou estado; a extensão E2E comprova identidade estável do modal, gatilhos atuais e coerência de tema ao transitar entre componentes distintos. O revisor SOL/high apontou que o trajeto Probe→Status com modal aberto não clicava o link próprio do modal; o teste agora navega pelo link `Abrir status com detalhes abertos` e verifica modal visível, foco, gatilho, overflow, backdrop e contadores após essa navegação. O ciclo do observador permanece uma limitação declarada; isso não constitui teste de carga, memória/GC ou compatibilidade entre versões do FlyonUI.

## Comparação visual limitada

O teste `probe-visual.spec.ts` gerou capturas em `test-results/visual/` (diretório ignorado pelo Git): `desktop-light.png` e `desktop-dark.png` em **1440×900**, `mobile-light.png` e `mobile-dark.png` em **390×844**, além de `reference-mockup-desktop.png` em **1440×1200**. A captura da referência usa viewport **1440×900** com `fullPage: true`; por isso a imagem cobre também a altura restante da página. A referência foi renderizada a partir de `docs/referencias/mockups/Tarantula App.dc.html`; o `support.js` permaneceu somente no mockup e não foi copiado à prova. O teste confirmou alerta visível, alternância de tema e ausência de overflow horizontal nessas larguras.

A inspeção das cinco capturas confirma o símbolo da marca, cores, fundos/superfícies e fontes Manrope/JetBrains Mono na região da microtela. Os arquivos TTF oficiais estão empacotados no build e seus hashes constam no recibo; os arquivos OFL correspondentes estão ao lado das fontes no código-fonte, mas não fazem parte do build Vite. A composição do mockup completo contém sidebar, cartões, gráficos e navegação que não pertencem à microtela; as capturas não demonstram fidelidade do dashboard completo. Os viewports são emulados no Edge headless, não dispositivos móveis físicos.

## Limites de entrega

O `.gitignore` local exclui `vendor/`, `node_modules/`, `public/build/`, `.env`, `.phpunit.result.cache`, `test-results/` e `playwright-report/`, além de chaves e runtime Laravel. Não há credenciais incluídas. A prova valida integração e fluxo mínimos no Laragon/Edge; não valida a WEB do produto, teardown/acessibilidade completa do observer, plataformas da matriz DEC-040 ou fidelidade do dashboard inteiro.
