import os from 'node:os';
import path from 'node:path';
import { defineConfig } from '@playwright/test';

// Guardas E2E da 07-T13: "sem Em breve / sem dado fictício" e acessibilidade final. Ferramenta de teste; não é configuração de produto.
// Uso (em Tarantula-WEB, com `npm run build` feito):  npx playwright test -c tests/e2e/playwright.config.ts
//  - Sem E2E_BASE_URL: sobe um SERVER falso (fake-server.mjs) e a WEB (php -S) em loopback, e entra como "admin" e "leitor".
//  - Com E2E_BASE_URL (laboratório com o SERVER real): usa a WEB em E2E_BASE_URL e as sessões E2E_STATE_ADMIN / E2E_STATE_LEITOR
//    (storageState do Playwright). Nada é gravado fora do diretório temporário.
// Navegador: Microsoft Edge já instalado (channel 'msedge'); nenhum navegador é baixado.
export const WEB_PORT = Number(process.env.E2E_WEB_PORT ?? 18310);
export const SERVER_PORT = Number(process.env.E2E_SERVER_PORT ?? 18311);
// Proxy reverso de mesma origem do terminal (07-T17): `/api/v1/terminal/ws` vai ao SERVER falso, o resto à WEB. Só o `terminal.spec.ts` o usa.
export const PROXY_PORT = Number(process.env.E2E_PROXY_PORT ?? 18312);
export const PROXY_URL = process.env.E2E_PROXY_URL ?? `http://127.0.0.1:${PROXY_PORT}`;
export const EXTERNAL = Boolean(process.env.E2E_BASE_URL);
export const BASE_URL = process.env.E2E_BASE_URL ?? `http://127.0.0.1:${WEB_PORT}`;
const TMP = path.join(os.tmpdir(), 'tarantula-e2e');
export const STATE_ADMIN = process.env.E2E_STATE_ADMIN ?? path.join(TMP, 'state-admin.json');
export const STATE_LEITOR = process.env.E2E_STATE_LEITOR ?? path.join(TMP, 'state-leitor.json');

export default defineConfig({
  testDir: '.',
  testMatch: ['no-placeholders.spec.ts', 'a11y-*.spec.ts', 'busca-global.spec.ts', 'menu-papel.spec.ts', 'terminal.spec.ts', 'prova-fresca.spec.ts'],
  outputDir: path.join(TMP, 'results'),
  globalSetup: EXTERNAL ? undefined : './global-setup.ts',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 180_000,
  reporter: [['list']],
  use: {
    baseURL: BASE_URL,
    channel: 'msedge',
    headless: true,
    colorScheme: 'light',
    locale: 'pt-BR',
    timezoneId: 'America/Sao_Paulo',
    reducedMotion: 'reduce',
    deviceScaleFactor: 1,
    viewport: { width: 1440, height: 1000 },
  },
  webServer: EXTERNAL ? undefined : [
    { command: 'node tests/e2e/fake-server.mjs', url: `http://127.0.0.1:${SERVER_PORT}/api/v1/instance`, reuseExistingServer: false, timeout: 30_000, cwd: '../..' },
    {
      // Servidor embutido do PHP com o roteador do Laravel (serve os ativos de public/build). Sessão e cache em arquivo: não exige banco.
      command: `php -S 127.0.0.1:${WEB_PORT} -t . ../vendor/laravel/framework/src/Illuminate/Foundation/resources/server.php`,
      url: `http://127.0.0.1:${WEB_PORT}/login`,
      reuseExistingServer: false,
      timeout: 60_000,
      stdout: 'ignore',
      stderr: 'ignore', // o log de acesso do php -S é ruído; falha de subida aparece como timeout do webServer
      cwd: '../../public', // o roteador do Laravel (server.php) procura index.php no diretório corrente, como `artisan serve`
      env: {
        APP_ENV: 'local', APP_DEBUG: 'false', APP_URL: `http://127.0.0.1:${WEB_PORT}`,
        APP_KEY: process.env.APP_KEY ?? `base64:${Buffer.alloc(32, 'e2e').toString('base64')}`,
        TARANTULA_SERVER_URL: `http://127.0.0.1:${SERVER_PORT}`,
        SESSION_DRIVER: 'file', CACHE_STORE: 'file', LOGIN_THROTTLE_PER_USER: '1000', LOGIN_THROTTLE_PER_IP: '1000',
      },
    },
    // 07-T17: a mesma origem que o navegador vê em produção (TLS à frente, nginx na WEB e no SERVER): WebSocket ao SERVER, o resto à WEB.
    { command: 'node tests/e2e/support/reverse-proxy.mjs', url: `${PROXY_URL}/login`, reuseExistingServer: false, timeout: 30_000, cwd: '../..' },
  ],
});
