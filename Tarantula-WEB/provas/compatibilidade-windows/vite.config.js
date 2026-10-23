import tailwindcss from '@tailwindcss/vite';
import vue from '@vitejs/plugin-vue';
import laravel from 'laravel-vite-plugin';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const sharedDesignAssets = fileURLToPath(new URL('../../../docs/design/assets', import.meta.url));

export default defineConfig({
  plugins: [
    laravel({ input: ['resources/css/app.css', 'resources/js/app.ts'], refresh: true }),
    vue(),
    tailwindcss(),
  ],
  server: {
    fs: { allow: [sharedDesignAssets] },
  },
});
