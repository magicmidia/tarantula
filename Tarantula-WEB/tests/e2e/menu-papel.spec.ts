// ROLE: o menu mostra só o que o papel alcança (o SERVER informa `capabilities` por organização); a rota digitada continua com o SERVER.
// O SERVER falso entrega a lista de cada perfil (dado de ensaio, não a regra); controle positivo: o administrador vê os mesmos itens.
import { expect, test } from '@playwright/test';
import { STATE_ADMIN, STATE_LEITOR } from './playwright.config';

const ORG = '/organizations/org-e2e';
const MAIN_NAV = (page: import('@playwright/test').Page) => page.getByRole('navigation', { name: 'Principal' });
const SETTINGS_NAV = (page: import('@playwright/test').Page) => page.getByRole('navigation', { name: 'Seções de configurações' });

test.describe('administrador global (controle positivo)', () => {
  test.use({ storageState: STATE_ADMIN });

  test('vê Credenciais e as seções de administração', async ({ page }) => {
    await page.goto(`${ORG}/service-accounts`);

    await expect(MAIN_NAV(page).getByRole('link', { name: 'Credenciais' })).toBeVisible();
    for (const name of ['Contas de serviço', 'Exportação Git', 'Entrega de credenciais', 'Terminal', 'Atividade', 'Agentes', 'Manutenção']) {
      await expect(SETTINGS_NAV(page).getByRole('link', { name }), name).toBeVisible();
    }
  });
});

test.describe('leitor', () => {
  test.use({ storageState: STATE_LEITOR });

  test('não vê Credenciais nem as seções de administração, mas vê as que todo membro vê', async ({ page }) => {
    await page.goto(`${ORG}/sites`);

    await expect(MAIN_NAV(page).getByRole('link', { name: 'Dispositivos' })).toBeVisible();
    await expect(MAIN_NAV(page).getByRole('link', { name: 'Credenciais' })).toHaveCount(0);
    await expect(SETTINGS_NAV(page).getByRole('link', { name: 'Sites' })).toBeVisible();
    for (const name of ['Contas de serviço', 'Exportação Git', 'Entrega de credenciais', 'Terminal', 'Atividade', 'Agentes', 'Manutenção']) {
      await expect(SETTINGS_NAV(page).getByText(name, { exact: true }), name).toHaveCount(0);
    }
  });

  test('a rota digitada da manutenção continua com o SERVER: a tela diz que falta permissão, sem dado', async ({ page }) => {
    const response = await page.goto('/settings/maintenance');

    expect(response?.status()).toBeLessThan(500);
    await expect(page.getByText('Sem permissão para ver a manutenção')).toBeVisible();
    await expect(page.getByRole('button', { name: /Liberar a cerca/ })).toHaveCount(0);
  });

  test('a rota digitada continua recusada pelo SERVER (a tela diz que falta permissão, não some)', async ({ page }) => {
    const response = await page.goto(`${ORG}/service-accounts`);

    expect(response?.status()).toBeLessThan(500);
    await expect(page.getByText('Sem permissão para ver as contas de serviço')).toBeVisible();
  });
});
