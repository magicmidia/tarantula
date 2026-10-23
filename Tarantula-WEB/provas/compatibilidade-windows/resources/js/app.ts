import { createApp, h, type DefineComponent } from 'vue';
import { createInertiaApp, router } from '@inertiajs/vue3';
import { HSOverlay } from 'flyonui/flyonui';
import { applyTheme } from './theme';

applyTheme('light');

function initializeFlyonUi(): void {
  HSOverlay.autoInit();
}

function setProbeOverlayExpanded(expanded: boolean): void {
  document.querySelector<HTMLButtonElement>('[data-probe-overlay-open="#probe-details"]')
    ?.setAttribute('aria-expanded', String(expanded));
}

const probeOverlay = document.getElementById('probe-details');
probeOverlay?.addEventListener('open.overlay', () => setProbeOverlayExpanded(true));
probeOverlay?.addEventListener('close.overlay', () => {
  setProbeOverlayExpanded(false);
  document.querySelector<HTMLButtonElement>('[data-probe-overlay-open="#probe-details"]')?.focus();
});

router.on('navigate', () => requestAnimationFrame(() => {
  setProbeOverlayExpanded(Boolean(probeOverlay?.classList.contains('opened')));
}));

document.addEventListener('click', (event) => {
  const target = event.target;
  if (!(target instanceof Element)) return;

  const openButton = target.closest<HTMLButtonElement>('[data-probe-overlay-open]');
  if (openButton) {
    const selector = openButton.dataset.probeOverlayOpen;
    if (selector) {
      openButton.setAttribute('aria-expanded', 'true');
      HSOverlay.open(selector);
    }
    return;
  }

  const closeButton = target.closest<HTMLElement>('[data-probe-overlay-close]');
  if (closeButton) {
    const selector = closeButton.dataset.probeOverlayClose;
    if (selector) {
      HSOverlay.close(selector);
      setProbeOverlayExpanded(false);
    }
    return;
  }

  const link = target.closest<HTMLAnchorElement>('a[data-probe-inertia]');
  if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;

  event.preventDefault();
  router.visit(link.href, { preserveScroll: true, preserveState: true });
});

createInertiaApp({
  title: (title) => title ? `${title} — Tarantula` : 'Tarantula',
  resolve: async (name) => {
    const pages = import.meta.glob<{ default: DefineComponent }>('./Pages/**/*.vue');
    const page = pages[`./${name}.vue`];
    if (!page) throw new Error(`Página Inertia não encontrada: ${name}`);
    return (await page()).default;
  },
  setup({ el, App, props, plugin }) {
    createApp({ render: () => h(App, props) }).use(plugin).mount(el);
    requestAnimationFrame(initializeFlyonUi);
  },
});

