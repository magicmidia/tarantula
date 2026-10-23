// Navegação da WEB para a comparação com o mockup (DEC-099). Ferramenta de teste.
// Contrato que a WEB precisa cumprir (documentado em README.md):
//  - cada tela tem um elemento raiz com data-screen-label igual ao label do mockup;
//  - a navegação (nav) expõe itens com os mesmos textos do mockup (ver screens.ts).
import type { Page } from '@playwright/test';
import { DESKTOP, isMobile, WEB_MOBILE_BOTTOM_NAV, type ScreenDef, type Viewport } from './screens';

export const WEB_START_PATH = process.env.WEB_START_PATH ?? '/';
export const WEB_LOGIN_PATH = '/login';
/** Seletor da organização ativa na barra superior (AppLayout.vue). */
export const ORG_SELECT = '#organizacao-ativa';
const ALL_ORGANIZATIONS_LABEL = 'Todas as organizações';

/**
 * Escolhe a organização de referência no seletor da barra (DEC-092): a primeira opção que não seja
 * "Todas as organizações". A escolha é gravada na sessão do servidor (por isso as telas autenticadas a
 * fazem todas, para que o estado seja o mesmo em todas as variantes, inclusive com workers em paralelo).
 * Devolve o rótulo escolhido, para o relatório.
 */
export async function selectReferenceOrganization(page: Page): Promise<string> {
  const select = page.locator(ORG_SELECT);
  await select.waitFor({ state: 'attached', timeout: 15_000 });
  if (await select.isDisabled()) {
    throw new Error('Seletor de organização desabilitado: a sessão não tem organizações visíveis (verifique o laboratório).');
  }
  const options = await select.evaluate((el) =>
    [...(el as HTMLSelectElement).options].map((o) => ({ value: o.value, label: (o.textContent ?? '').trim() })),
  );
  const reference = options.find((o) => o.label !== ALL_ORGANIZATIONS_LABEL);
  if (!reference) throw new Error(`Nenhuma organização de referência no seletor (${options.map((o) => o.label).join(', ')}).`);
  if ((await select.inputValue()) !== reference.value) {
    // A troca é um visit do Inertia; a resposta com active_organization indica que a sessão já foi gravada.
    await Promise.all([
      page.waitForResponse((r) => r.url().includes('active_organization=')),
      select.selectOption(reference.value),
    ]);
    await page.waitForFunction((v) => (document.getElementById('organizacao-ativa') as HTMLSelectElement | null)?.value === v, reference.value, {
      timeout: 15_000,
    });
  }
  return reference.label;
}

/**
 * Abre a tela da WEB e devolve o rótulo da organização de referência escolhida (null no Login).
 * Telas autenticadas escolhem a organização de referência antes de navegar (DEC-092; ver selectReferenceOrganization).
 */
export async function openWebScreen(page: Page, baseUrl: string, screen: ScreenDef, vp: Viewport): Promise<string | null> {
  // DEC-103: no móvel, a WEB abre as telas pela própria barra inferior (WEB_MOBILE_BOTTOM_NAV), em 390×844.
  // Só um item fora dessa barra seria aberto pela barra lateral em 1440×1000 e redimensionado depois (hoje não há).
  const viaDesktop = !screen.login && isMobile(vp) && !WEB_MOBILE_BOTTOM_NAV.includes(screen.navLabel ?? '');
  let organizacao: string | null = null;
  if (screen.login) {
    await page.goto(new URL(WEB_LOGIN_PATH, baseUrl).toString());
  } else {
    await page.setViewportSize(viaDesktop ? DESKTOP : vp);
    await page.goto(new URL(WEB_START_PATH, baseUrl).toString());
    if (page.url().includes(WEB_LOGIN_PATH)) {
      throw new Error(`Sessão ausente ou expirada (WEB redirecionou para ${page.url()}); gere novamente WEB_STORAGE_STATE.`);
    }
    organizacao = await selectReferenceOrganization(page);
    // Espera o item (a WEB monta a navegação depois do carregamento; uma contagem imediata dá falso negativo).
    const link = page.getByRole('navigation').getByRole('link', { name: screen.navLabel, exact: true }).filter({ visible: true }).first();
    await link.waitFor({ state: 'visible', timeout: 15_000 }).catch(() => {
      throw new Error(
        `Item de navegação "${screen.navLabel}" não visível no viewport ${viaDesktop ? DESKTOP.name : vp.name} (${page.url()}). ` +
          'A WEB deve expor o item com esse texto na navegação (README.md, contrato).',
      );
    });
    await link.click();
    if (viaDesktop) {
      await page.setViewportSize(vp);
      await page.waitForFunction((w) => window.innerWidth === w, vp.width);
    }
  }
  await page
    .locator(`[data-screen-label="${screen.label}"]`)
    .first()
    .waitFor({ state: 'visible', timeout: 15_000 })
    .catch(() => {
      throw new Error(
        `Elemento [data-screen-label="${screen.label}"] não apareceu em ${page.url()}. ` +
          'A tela da WEB deve declarar esse data-screen-label (README.md, contrato).',
      );
    });
  return organizacao;
}
