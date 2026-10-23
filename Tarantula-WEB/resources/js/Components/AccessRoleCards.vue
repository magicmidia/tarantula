<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import type { RoleCatalog } from '../lib/accessCatalog';

// Papéis fixos e suas permissões: tudo vem de `GET /roles` (fonte única, DEC-122); a WEB não guarda lista própria.
// counts: id do papel => número; só entra chave cujo dado existe (ausente = sem número, nunca um zero inventado).
defineProps<{ roles: RoleCatalog; counts?: Record<string, number>; countHint?: string }>();
const ACCESS = {
  allowed: { icon: 'M5 12l4 4L19 6', spoken: 'Concede: ', state: 'yes' },
  grant_required: { icon: 'M12 3a4 4 0 00-4 4v3H6v11h12V10h-2V7a4 4 0 00-4-4zM10 10V7a2 2 0 014 0v3', spoken: 'Concede somente com permissão explícita, escopo e validade: ', state: 'pending' },
} as const;
</script>

<template>
  <section aria-label="Papéis fixos da instalação">
    <div v-if="roles.state === 'unavailable'" class="state state-error" role="alert">
      <strong>Não foi possível carregar os papéis.</strong>
      <span>O catálogo de papéis vem do SERVER e não respondeu. Nada foi alterado.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <template v-else>
      <div class="role-grid">
        <article v-for="role in roles.data" :key="role.id" class="role-card">
          <div class="role-head">
            <h3 class="role-name">{{ role.name }}</h3>
            <span v-if="counts?.[role.id] !== undefined" class="role-count" :title="countHint"><span class="sr-only">{{ countHint }}: </span>{{ counts[role.id] }}</span>
          </div>
          <p class="role-desc">{{ role.description }}</p>
          <ul class="role-perms">
            <li v-for="permission in role.permissions" :key="permission.id" :data-state="ACCESS[permission.access].state">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="ACCESS[permission.access].icon" /></svg>
              <span><span class="sr-only">{{ ACCESS[permission.access].spoken }}</span>{{ permission.label }}<span v-if="permission.access === 'grant_required'" class="perm-note"> · com permissão explícita, escopo e validade</span><span v-else-if="permission.audited" class="perm-note"> · com auditoria</span></span>
            </li>
          </ul>
        </article>
      </div>
      <p class="role-footnote">Papéis fixos da v1, lidos do SERVER. O que cada papel pode fazer é decidido por ele a cada operação.</p>
    </template>
  </section>
</template>
