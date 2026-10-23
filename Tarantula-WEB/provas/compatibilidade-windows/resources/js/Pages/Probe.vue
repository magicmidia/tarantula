<script setup lang="ts">
import { ref } from 'vue';
import { Link } from '@inertiajs/vue3';
import brandUrl from '../../../../../../docs/design/assets/marca-app.svg?url';
import { applyTheme } from '../theme';

type ProbeState = 'ready' | 'unavailable';

const props = defineProps<{ organizationLabel: string; state: ProbeState }>();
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
        <p class="eyebrow">Prova de compatibilidade WEB</p>
        <h2 id="page-title">Conexão do painel</h2>

        <article class="probe-card">
          <div class="card-heading">
            <div>
              <p class="eyebrow">Organização de teste</p>
              <p class="org-label">{{ props.organizationLabel }}</p>
            </div>
            <span class="state" role="status" :data-state="props.state">
              {{ props.state === 'ready' ? 'Pronto' : 'Indisponível' }}
            </span>
          </div>

          <p v-if="props.state === 'unavailable'" class="probe-error-message" role="alert">
            A prova está indisponível no momento.
          </p>

          <div class="detail-row">
            <span class="technical">Inertia · Vue · FlyonUI</span>
            <button class="detail-button" type="button" data-probe-overlay-open="#probe-details" aria-haspopup="dialog" aria-expanded="false" aria-controls="probe-details">
              Abrir detalhes da prova
            </button>
          </div>
        </article>

        <nav class="navigation" aria-label="Navegação da prova">
          <Link class="nav-link" href="/probe?state=unavailable" preserve-scroll preserve-state>Ver estado indisponível</Link>
          <Link class="nav-link" href="/probe?state=ready" preserve-scroll preserve-state>Voltar ao estado pronto</Link>
          <Link class="nav-link" href="/probe/status" preserve-scroll preserve-state>Abrir status da prova</Link>
        </nav>
      </section>
    </div>

  </main>
</template>
