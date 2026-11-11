<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { computed, ref, useId } from 'vue';
import OperationConfirm from '../../Components/Assets/OperationConfirm.vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { useAction } from '../../lib/useAction';

type Destination = { id: string; kind: string; host: string; port: number; allow_private: boolean; note: string | null; revision: number; created_at_unix_seconds: number };
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; serverState: 'ready' | 'unavailable';
  state: 'ready' | 'forbidden' | 'unavailable' | 'busy' | 'not_found'; destinations: Destination[]; success?: string | null;
}>();

const id = useId();
const dialog = ref<{ destination: Destination | null } | null>(null);
const form = useForm({ host: '', port: 443, allow_private: false, note: '', revision: 1, destination: '' });
const errors = computed(() => form.errors as Record<string, string>);
function open(destination: Destination | null) {
  form.clearErrors();
  Object.assign(form, destination ? { host: destination.host, port: destination.port, allow_private: destination.allow_private, note: destination.note ?? '', revision: destination.revision } : { host: '', port: 443, allow_private: false, note: '', revision: 1 });
  dialog.value = { destination };
}
function submit() {
  form.clearErrors();
  const edit = dialog.value?.destination;
  const send = form.transform((data) => ({ host: data.host.trim(), port: Number(data.port), allow_private: data.allow_private, note: data.note.trim(), ...(edit ? { revision: data.revision } : {}) }));
  const request = { preserveScroll: true, onSuccess: () => { dialog.value = null; } };
  if (edit) send.put(`/settings/notification-destinations/${encodeURIComponent(edit.id)}`, request); else send.post('/settings/notification-destinations', request);
}

const del = useAction('notification-destination-delete');
const confirming = ref<Destination | null>(null);
const confirmError = computed(() => del.errors.value.destination ?? del.errors.value.revision ?? '');
function confirmNow() { const d = confirming.value; if (d) void del.run('delete', `/settings/notification-destinations/${encodeURIComponent(d.id)}`, { id: d.id, revision: d.revision, confirm: true }, () => { confirming.value = null; }); }
</script>

<template>
  <SettingsLayout active="notification-destinations" subtitle="Destinos de webhook" :user="user" :server-state="serverState">
    <div v-if="state === 'forbidden'" class="panel"><div class="state"><strong>Só o administrador global vê esta lista</strong><span>Os destinos de webhook valem para a instalação inteira, fora de qualquer organização. O SERVER recusou a leitura para a sua conta.</span></div></div>
    <div v-else-if="state !== 'ready'" class="panel"><div class="state state-error" role="alert"><strong>Não foi possível consultar os destinos</strong><span>O SERVER não respondeu ou devolveu uma resposta inesperada. A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>
    <section v-else class="panel" aria-labelledby="dest-title">
      <div class="panel-head ops-head">
        <div><h2 id="dest-title" class="panel-title">Destinos de webhook da instalação</h2><p class="panel-desc">Hosts que um webhook de qualquer organização pode alcançar. A lista é <strong>fechada por padrão</strong>: sem entrada, nenhum webhook sai do SERVER. Aceita nome, <span class="mono">*.sufixo</span> ou IPv4 canônico; nunca localhost, nomes de metadados, IPv6 ou loopback.</p></div>
        <button class="ui-btn ui-btn-primary" type="button" :disabled="destinations.length >= 200" @click="open(null)"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Liberar host</button>
      </div>
      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="destinations.length === 0" class="notice" data-tone="err" role="status"><strong>Nenhum destino permitido: nada será enviado por webhook.</strong> E-mail não depende desta lista.</p>
      <ul v-else class="rule-list">
        <li v-for="d in destinations" :key="d.id" class="rule-row">
          <div class="rule-main"><strong class="mono">{{ d.host }}:{{ d.port }}</strong> <StatusPill v-if="d.allow_private" tone="warn" label="Aceita rede privada" />
            <div class="git-sub">{{ d.note || 'sem observação' }} · liberado em {{ formatUnix(d.created_at_unix_seconds) }}</div></div>
          <div class="v3-actions">
            <button class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="open(d)">Editar</button>
            <button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="del.form.clearErrors(); confirming = d">Remover…</button>
          </div>
        </li>
      </ul>
    </section>

    <ModalDialog v-if="dialog" :title="dialog.destination ? 'Editar destino' : 'Liberar host para webhooks'" :subtitle="dialog.destination ? `${dialog.destination.host}:${dialog.destination.port}` : 'Vale para todas as organizações da instalação.'" @close="dialog = null">
      <form autocomplete="off" @submit.prevent="submit">
        <div class="dlg-body">
          <div class="field wide">
            <label :for="`${id}-host`">Host <span class="req" aria-hidden="true">*</span></label>
            <input :id="`${id}-host`" v-model="form.host" class="ui-input mono" required maxlength="253" autofocus spellcheck="false" placeholder="hooks.exemplo.net ou *.exemplo.net" :aria-invalid="Boolean(errors.host)" :aria-describedby="errors.host ? `${id}-host-error` : undefined">
            <FieldError :id="`${id}-host-error`" :message="errors.host" />
          </div>
          <div class="field">
            <label :for="`${id}-port`">Porta</label>
            <input :id="`${id}-port`" v-model="form.port" class="ui-input mono" type="number" min="1" max="65535" required :aria-invalid="Boolean(errors.port)">
            <FieldError :id="`${id}-port-error`" :message="errors.port" />
          </div>
          <div class="field">
            <label class="switch-row"><span><span class="switch-name">Aceitar rede privada</span><span class="switch-hint">Só para esta entrada. Metadados nunca.</span></span><input v-model="form.allow_private" type="checkbox" role="switch" class="switch-input"><span class="switch-track" aria-hidden="true"></span></label>
          </div>
          <div class="field wide">
            <label :for="`${id}-note`">Observação</label>
            <input :id="`${id}-note`" v-model="form.note" class="ui-input" maxlength="200" :aria-invalid="Boolean(errors.note)">
            <FieldError :id="`${id}-note-error`" :message="errors.note" />
          </div>
          <p v-if="errors.destination" class="notice wide" data-tone="err" role="alert">{{ errors.destination }}</p>
          <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
        </div>
        <div class="dlg-foot"><span></span><div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="dialog = null">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : dialog.destination ? 'Salvar' : 'Liberar host' }}</button>
        </div></div>
      </form>
    </ModalDialog>

    <OperationConfirm v-if="confirming" title="Remover destino" :subtitle="`${confirming.host}:${confirming.port}`" danger :busy="del.form.processing" :error="confirmError" confirm-label="Remover" busy-label="Removendo…" @confirm="confirmNow" @close="confirming = null">
      <p class="wide">Webhooks de qualquer organização para este host deixam de sair (o SERVER confere a lista a cada envio). Os canais continuam existindo e passam a falhar no teste.</p>
    </OperationConfirm>
  </SettingsLayout>
</template>
