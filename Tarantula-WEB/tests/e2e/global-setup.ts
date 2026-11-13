// Entra como "admin" (administrador global) e "leitor" no SERVER falso e grava as sessões (storageState) no diretório temporário.
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { chromium } from '@playwright/test';
import { BASE_URL, STATE_ADMIN, STATE_LEITOR } from './playwright.config';

async function login(username: string, state: string): Promise<void> {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  try {
    const page = await browser.newPage();
    await page.goto(`${BASE_URL}/login`);
    await page.locator('#username').fill(username);
    await page.locator('#password').fill('senha-de-ensaio');
    await page.locator('#totp').fill('123456');
    await page.getByRole('button', { name: 'Entrar' }).click();
    await page.waitForURL(`${BASE_URL}/`, { timeout: 30_000 });
    mkdirSync(path.dirname(state), { recursive: true });
    await page.context().storageState({ path: state });
  } finally {
    await browser.close();
  }
}

export default async function globalSetup(): Promise<void> {
  await login('admin', STATE_ADMIN);
  await login('leitor', STATE_LEITOR);
}
