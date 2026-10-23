import { defineConfig } from '@playwright/test';

// Auditoria de geometria e estilo mockup × WEB por componente (DEC-099, tarefa F5). Ferramenta de teste.
// Complementa o gate de pixels (playwright.config.ts): mede getBoundingClientRect e getComputedStyle de pares de
// elementos equivalentes, inclusive no conteúdo que a captura de pixels mascara. Uso: tests/geometry/README.md.
// Navegador: Microsoft Edge instalado (channel 'msedge'); nenhum navegador é baixado.
export default defineConfig({
  testDir: './tests/geometry',
  outputDir: './tests/geometry/__generated__/test-results',
  workers: 4,
  fullyParallel: true,
  retries: 0,
  timeout: 120_000,
  reporter: [['list']],
  globalSetup: './tests/geometry/global-setup.ts',
  globalTeardown: './tests/geometry/global-teardown.ts',
  use: {
    channel: 'msedge',
    headless: true,
    colorScheme: 'light',
    locale: 'pt-BR',
    timezoneId: 'America/Sao_Paulo',
    reducedMotion: 'reduce',
    deviceScaleFactor: 1,
  },
  projects: [
    // Auditoria completa: 5 telas × 2 viewports × claro/escuro × confortável/compacto. Exige WEB em BASE_URL e WEB_STORAGE_STATE.
    { name: 'audit', testMatch: 'audit.spec.ts' },
    // Controle do próprio instrumento: par igual passa, par diferente falha.
    { name: 'control', testMatch: 'control.spec.ts' },
    // Despejo da árvore medida (mockup e WEB) para escrever/ajustar seletores de pairs.ts.
    { name: 'dump', testMatch: 'dump.spec.ts' },
  ],
});
