<script setup lang="ts">
import { ref } from 'vue';
import { Link } from '@inertiajs/vue3';
import brandUrl from '../../../../../../docs/design/assets/marca-app.svg?url';
import { applyTheme } from '../theme';

const theme = ref<'light' | 'dark'>(document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light');

function toggleTheme(): void {
  theme.value = theme.value === 'light' ? 'dark' : 'light';
  applyTheme(theme.value);
}
</script>

<template>
  <main class="shell">
    <div class="workspace">
      <header class="topbar">
        <div class="brand" aria-label="Tarantula Network Config Manager">
          <img :src="brandUrl" alt="" width="30" height="30">
          <div>
            <h1 class="brand-name">Tarantula</h1>
            <span class="brand-subtitle">Network Config Manager</span>
          </div>
        </div>
        <div class="top-actions">
          <button class="theme-button" type="button" :aria-pressed="theme === 'dark'" @click="toggleTheme">
            {{ theme === 'light' ? 'Tema escuro' : 'Tema claro' }}
          </button>
        </div>
      </header>

      <section class="content" aria-labelledby="page-title">
        <p class="eyebrow">Segunda página Inertia</p>
        <h2 id="page-title">Status de coleta</h2>
        <article class="probe-card">
          <div class="card-heading">
            <div>
              <p class="eyebrow">Agente de laboratório</p>
              <p class="org-label">Estado recebido do servidor</p>
            </div>
            <span class="state" role="status" data-state="ready">Pronto</span>
          </div>
          <div class="detail-row">
            <span class="technical">Status.vue · mesmo shell Blade</span>
            <button class="detail-button" type="button" data-probe-overlay-open="#probe-details" aria-haspopup="dialog" aria-expanded="false" aria-controls="probe-details">
              Abrir detalhes da prova
            </button>
          </div>
        </article>
        <nav class="navigation" aria-label="Navegação do status">
          <Link class="nav-link" href="/probe?state=ready" preserve-scroll>Voltar à conexão</Link>
        </nav>
      </section>
    </div>
  </main>
</template>
