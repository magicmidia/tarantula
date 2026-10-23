import { createApp, h, type DefineComponent } from 'vue';
import { createInertiaApp } from '@inertiajs/vue3';

createInertiaApp({
  title: (title) => title || 'Tarantula — Network Config Manager',
  resolve: async (name) => {
    const pages = import.meta.glob<{ default: DefineComponent }>('./Pages/**/*.vue');
    const page = pages[`./Pages/${name}.vue`];
    if (!page) throw new Error(`Página Inertia não encontrada: ${name}`);
    return (await page()).default;
  },
  setup({ el, App, props, plugin }) {
    createApp({ render: () => h(App, props) }).use(plugin).mount(el);
  },
});
