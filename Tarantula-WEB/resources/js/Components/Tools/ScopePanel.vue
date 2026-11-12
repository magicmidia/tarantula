<script setup lang="ts">
import { ref } from 'vue';
import ScopeDialog from './ScopeDialog.vue';
import StatusPill from '../StatusPill.vue';
import { mutate } from '../../lib/json';
import { scopeMethods, toolsBase, type Scope } from '../../lib/tools/api';
import { toolProblemText } from '../../lib/tools/runs';

// Escopos de descoberta (administrador cria, edita e remove; os demais papéis só os veem, e o Operador só os dos sites cobertos pelos seus grants: o SERVER limita a lista).
// Salvar é uma NOVA REVISÃO; remover grava uma revisão "removido" (o histórico permanece). Tudo é decidido pelo SERVER; a recusa aparece com o código.
const props = defineProps<{ organizationId: string; scopes: Scope[]; canManage: boolean; siteNames: Record<string, string> }>();
const emit = defineEmits<{ changed: [] }>();
const editing = ref<Scope | 'new' | null>(null);
const removing = ref<Scope | null>(null);
const busy = ref(false);
const problem = ref<string | null>(null);

async function remove() {
  const scope = removing.value;
  if (!scope) return;
  busy.value = true; problem.value = null;
  const reply = await mutate(`scope-del:${scope.id}`, 'DELETE', `${toolsBase(props.organizationId)}/scopes/${encodeURIComponent(scope.id)}`, { revision: scope.revision });
  busy.value = false;
  if (reply.ok) { removing.value = null; emit('changed'); } else problem.value = toolProblemText(reply);
}
</script>

<template>
  <section class="tool-card tool-flush" aria-labelledby="tool-scopes-title">
    <div class="tool-card-head">
      <h2 id="tool-scopes-title" class="tool-card-title">Escopos de descoberta <span class="tool-muted">· {{ scopes.length }}</span></h2>
      <button v-if="canManage" class="ui-btn ui-btn-primary tool-sm" type="button" @click="editing = 'new'">Novo escopo</button>
    </div>
    <p v-if="problem" class="notice tool-pad" data-tone="err" role="alert">{{ problem }}</p>
    <ul v-if="scopes.length" class="tool-scopelist">
      <li v-for="s in scopes" :key="s.id" class="tool-scope">
        <div class="tool-scope-main">
          <strong class="ellipsis" :title="s.name">{{ s.name }}</strong>
          <span class="tool-sub"><span class="mono">{{ s.allow.slice(0, 2).join(', ') }}{{ s.allow.length > 2 ? ` +${s.allow.length - 2}` : '' }}</span> · {{ s.site_id ? (siteNames[s.site_id] ?? s.site_id) : 'sem site' }}</span>
          <span class="tool-sub">{{ scopeMethods(s).join(' · ') }} · até {{ s.max_hosts }} endereços</span>
        </div>
        <StatusPill :tone="s.state === 'enabled' ? 'ok' : 'neutral'" :label="s.state === 'enabled' ? 'Ligado' : s.state === 'disabled' ? 'Desligado' : 'Removido'" />
        <div v-if="canManage" class="tool-actions">
          <button class="ui-btn ui-btn-outline tool-sm" type="button" @click="editing = s">Editar<span class="sr-only"> {{ s.name }}</span></button>
          <button class="ui-btn ui-btn-outline ui-btn-danger tool-sm" type="button" @click="removing = s; problem = null">Remover…<span class="sr-only"> {{ s.name }}</span></button>
        </div>
      </li>
    </ul>
    <div v-if="removing" class="notice tool-pad" data-tone="warn" role="group" aria-label="Confirmar a remoção do escopo">
      Remover o escopo <strong>{{ removing.name }}</strong>? O AGENT deixa de recebê-lo (as execuções já feitas mantêm o histórico). Não dá para reutilizar o identificador.
      <div class="tool-actions"><button class="ui-btn ui-btn-outline ui-btn-danger" type="button" :disabled="busy" @click="remove">{{ busy ? 'Removendo…' : 'Confirmar remoção' }}</button><button class="ui-btn ui-btn-outline" type="button" @click="removing = null">Cancelar</button></div>
    </div>
    <ScopeDialog v-if="editing" :organization-id="organizationId" :scope="editing === 'new' ? null : editing" @close="editing = null" @saved="editing = null; emit('changed')" />
  </section>
</template>
