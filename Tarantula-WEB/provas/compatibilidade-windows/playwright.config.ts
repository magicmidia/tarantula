import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: false,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:4175',
    ...devices['Desktop Edge'],
    channel: 'msedge',
    headless: true,
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
  },
  webServer: {
    command: 'C:\\laragon\\bin\\php\\php-8.4-Win32-vs17-x64\\php.exe artisan serve --host=127.0.0.1 --port=4175',
    url: 'http://127.0.0.1:4175/',
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
