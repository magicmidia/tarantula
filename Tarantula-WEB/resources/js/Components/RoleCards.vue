<script setup lang="ts">
import { ROLE_CARDS, type RoleKey } from '../lib/roles';

// counts: só chaves cujo dado existe; ausente = sem número (nunca zero inventado).
defineProps<{ counts?: Partial<Record<RoleKey, number>>; countHint?: string }>();
const ICON = { yes: 'M5 12l4 4L19 6', no: 'M6 6l12 12M18 6L6 18', pending: 'M6 12h12' };
const SPOKEN = { yes: 'Concede: ', no: 'Não concede: ', pending: 'Ainda não definido: ' };
</script>

<template>
  <section aria-label="Papéis fixos da instalação">
    <div class="role-grid">
      <article v-for="role in ROLE_CARDS" :key="role.key" class="role-card">
        <div class="role-head">
          <h3 class="role-name">{{ role.name }}</h3>
          <span v-if="counts?.[role.key] !== undefined" class="role-count" :title="countHint"><span class="sr-only">{{ countHint }}: </span>{{ counts[role.key] }}</span>
        </div>
        <p class="role-desc">{{ role.description }}</p>
        <ul class="role-perms">
          <li v-for="permission in role.permissions" :key="permission.label" :data-state="permission.state">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="ICON[permission.state]" /></svg>
            <span><span class="sr-only">{{ SPOKEN[permission.state] }}</span>{{ permission.label }}<span v-if="permission.note" class="perm-note"> · {{ permission.note }}</span></span>
          </li>
        </ul>
      </article>
    </div>
    <p class="role-footnote">Papéis fixos da v1. A matriz-base está aprovada; as permissões por recurso e operação ainda estão em definição e o SERVER aplica a autorização final.</p>
  </section>
</template>
