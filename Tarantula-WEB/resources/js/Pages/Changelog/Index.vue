<script setup lang="ts">
import { computed } from 'vue';
import { router, usePage } from '@inertiajs/vue3';
import AppLayout from '../../Components/AppLayout.vue';

// Notas da versão (CHANGELOG embutido no SERVER). Texto puro: nada vindo do SERVER é interpretado como HTML.
type Release = { version: string; date: string | null; sections: { title: string; items: string[] }[] };
defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null;
  serverState: 'ready' | 'unavailable'; version: string | null; releases: Release[];
}>();
const webVersion = computed(() => usePage<{ shell?: { version: string } }>().props.shell?.version ?? null);
</script>

<template>
  <AppLayout title="Changelog" subtitle="Notas da versão" :user="user" :server-state="serverState">
    <div class="screen w3-changelog" data-screen-label="Changelog">
      <div v-if="serverState === 'unavailable' || version === null" class="panel">
        <div class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER</strong>
          <span>As notas da versão vêm do SERVER e não estão disponíveis agora. Nenhuma nota é exibida sem a resposta dele.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
      </div>
      <template v-else>
        <p class="notice" role="status">
          Versão do SERVER em execução: <strong class="mono">{{ version }}</strong><template v-if="webVersion"> · Interface WEB: <strong class="mono">v{{ webVersion }}</strong></template>.
          As notas são as do próprio build; nenhuma atualização externa é consultada.
        </p>
        <div v-if="releases.length === 0" class="panel">
          <div class="state"><strong>Sem notas registradas</strong><span>O SERVER desta versão não trouxe notas de versão.</span></div>
        </div>
        <section v-for="release in releases" :key="release.version" class="panel" :aria-label="`Versão ${release.version}`">
          <div class="panel-head">
            <h2 class="panel-title mono">{{ release.version }}</h2>
            <span v-if="release.date" class="panel-desc">{{ release.date }}</span>
            <span v-if="release.version === version" class="pill" data-tone="ok">Em execução</span>
          </div>
          <div v-for="section in release.sections" :key="section.title" class="w3-notes">
            <h3 class="section-title">{{ section.title }}</h3>
            <ul>
              <li v-for="(item, index) in section.items" :key="index">{{ item }}</li>
            </ul>
          </div>
        </section>
      </template>
    </div>
  </AppLayout>
</template>
