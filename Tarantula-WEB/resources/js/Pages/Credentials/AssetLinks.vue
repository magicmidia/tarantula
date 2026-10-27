<script setup lang="ts">
import { computed, nextTick, ref, useId } from 'vue';
import { Link, router, useForm } from '@inertiajs/vue3';
import AppLayout from '../../Components/AppLayout.vue';
import Dropdown from '../../Components/Dropdown.vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { expiryBadge, nextPriority, typeLabel, type AssetCredential, type Credential } from '../../lib/credentials';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { useNavigating } from '../../lib/navigating';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; organizationId: string; assetId: string; state: 'ready' | 'forbidden' | 'unavailable';
  asset: { hostname: string | null; display_name: string | null; gone: boolean } | null; links: AssetCredential[];
  options: Credential[]; optionsState: 'ready' | 'truncated' | 'unavailable'; success?: string | null;
}>();

const id = useId();
const loading = useNavigating();
const now = Math.floor(Date.now() / 1000);
const org = computed(() => encodeURIComponent(props.organizationId));
const base = computed(() => `/organizations/${org.value}/assets/${encodeURIComponent(props.assetId)}/credentials`);
const title = computed(() => props.asset?.hostname || props.assetId);
const MAX_LINKS = 8;

// Perfis que ainda podem ser vinculados: não vinculados e não expirados (o SERVER recusa os demais).
const linkable = computed(() => props.options.filter((option) => option.state === 'active' && !props.links.some((link) => link.credential_id === option.id)));

const linkOpen = ref(false);
const editing = ref<AssetCredential | null>(null);
const removing = ref<AssetCredential | null>(null);

const form = useForm({ credential_id: '', priority: 1, revision: 1, idempotency_key: '' });
const removal = useForm({ revision: 1, idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
const removalErrors = computed(() => removal.errors as Record<string, string>);

function openLink() {
  editing.value = null; form.clearErrors(); form.credential_id = linkable.value[0]?.id ?? ''; form.priority = nextPriority(props.links); linkOpen.value = true;
}
function openEdit(link: AssetCredential, notice?: string) {
  editing.value = link; form.clearErrors(); form.credential_id = link.credential_id; form.priority = link.priority; form.revision = link.revision; linkOpen.value = true;
  if (notice) form.setError('revision', notice);
}
function closeForm() { linkOpen.value = false; editing.value = null; form.clearErrors(); }

async function submit() {
  const link = editing.value;
  const scope = `asset-link:${props.assetId}:${link?.credential_id ?? 'new'}`;
  const content = link ? { priority: Number(form.priority), revision: link.revision } : { credential_id: form.credential_id, priority: Number(form.priority) };
  const key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); closeForm(); },
    onError: (problems: Record<string, string>) => {
      if (!problems.revision || !link) return;
      const fresh = props.links.find((item) => item.credential_id === link.credential_id);
      closeForm();
      if (fresh) nextTick(() => openEdit(fresh, problems.revision));
    },
  };
  const send = form.transform(() => ({ ...content, idempotency_key: key }));
  if (link) send.patch(`${base.value}/${encodeURIComponent(link.credential_id)}`, request);
  else send.post(base.value, request);
}

async function unlink() {
  const target = removing.value;
  if (!target) return;
  const scope = `asset-unlink:${props.assetId}:${target.credential_id}`;
  removal.revision = target.revision;
  removal.idempotency_key = await idempotencyKey(scope, { revision: target.revision });
  removal.delete(`${base.value}/${encodeURIComponent(target.credential_id)}`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); removing.value = null; },
    onError: (problems: Record<string, string>) => {
      const fresh = props.links.find((item) => item.credential_id === target.credential_id);
      if (problems.revision && fresh) removing.value = fresh;
    },
  });
}
</script>

<template>
  <AppLayout title="Credenciais" :subtitle="`Vínculos de ${title}`" :user="user" :server-state="state === 'unavailable' ? 'unavailable' : 'ready'">
    <div class="screen" data-screen-label="Credenciais">
      <nav class="v4-crumbs" aria-label="Navegação"><Link :href="`/organizations/${org}/credentials`">‹ Credenciais</Link></nav>

      <div v-if="state === 'forbidden'" class="panel">
        <div class="state">
          <strong>Sem permissão para ver os vínculos</strong>
          <span>Só administradores da organização e administradores globais veem as credenciais de um dispositivo.</span>
        </div>
      </div>
      <div v-else-if="state === 'unavailable'" class="panel">
        <div class="state state-error" role="alert">
          <strong>Não foi possível consultar os vínculos</strong>
          <span>O SERVER não respondeu. Nada foi alterado.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
      </div>

      <template v-else>
        <div class="v4-head">
          <div>
            <h2 class="panel-title mono">{{ title }}</h2>
            <p class="panel-desc">{{ asset?.display_name }}<template v-if="asset?.gone"> · dispositivo excluído: os vínculos continuam listados para liberar os perfis</template></p>
          </div>
          <button class="ui-btn ui-btn-primary" type="button" :disabled="links.length >= MAX_LINKS || linkable.length === 0" @click="openLink">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Vincular perfil
          </button>
        </div>
        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
        <p v-if="links.length >= MAX_LINKS" class="notice" role="status">O dispositivo já tem o máximo de {{ MAX_LINKS }} perfis vinculados.</p>
        <p v-else-if="optionsState === 'unavailable'" class="notice" data-tone="warn" role="status">Não foi possível carregar a lista de perfis: vincular fica indisponível até o SERVER responder.</p>
        <p v-else-if="linkable.length === 0 && links.length < MAX_LINKS" class="notice" role="status">Não há perfil ativo e ainda não vinculado. Crie um em Credenciais.</p>
        <p v-if="optionsState === 'truncated'" class="notice" role="status">A lista de perfis para vincular mostra só os primeiros 300.</p>

        <div class="list-card" :aria-busy="loading">
          <div v-if="links.length === 0" class="state">
            <strong>Nenhuma credencial vinculada</strong>
            <span>Sem perfil vinculado, o SERVER não tem como autenticar neste dispositivo.</span>
          </div>
          <div v-else class="grid-table v4-link-grid" role="table" aria-label="Credenciais do dispositivo, na ordem de tentativa">
            <div class="row row-head" role="row">
              <span class="c-prio" role="columnheader">Ordem</span><span class="c-name" role="columnheader">Perfil</span><span class="c-type" role="columnheader">Tipo</span>
              <span class="c-valid" role="columnheader">Validade</span><span class="c-menu" role="columnheader"><span class="sr-only">Ações</span></span>
            </div>
            <div v-for="link in links" :key="link.credential_id" class="row" role="row">
              <span class="c-prio mono strong" role="cell">{{ link.priority }}<span class="sr-only">ª tentativa</span></span>
              <span class="c-name strong ellipsis" role="cell" :title="link.name">{{ link.name }}</span>
              <span class="c-type" role="cell">{{ typeLabel(link.type) }}</span>
              <span class="c-valid" role="cell"><StatusPill v-bind="expiryBadge(link, now)" /><span v-if="link.expires_at_unix_seconds !== null" class="v4-sub">{{ formatUnix(link.expires_at_unix_seconds) }}</span></span>
              <span class="c-menu" role="cell">
                <Dropdown :label="`Ações do vínculo ${link.name}`" menu>
                  <template #default="{ close }">
                    <button class="menu-item" type="button" role="menuitem" @click="close(); openEdit(link)">Mudar prioridade</button>
                    <button class="menu-item" type="button" role="menuitem" data-danger @click="close(); removal.clearErrors(); removing = link">Desvincular</button>
                  </template>
                </Dropdown>
              </span>
            </div>
          </div>
          <div v-if="links.length > 0" class="list-foot"><span>{{ links.length }} de {{ MAX_LINKS }} vínculos · 1 é tentado primeiro; prioridades iguais seguem a ordem do vínculo.</span></div>
        </div>
      </template>
    </div>

    <ModalDialog v-if="linkOpen" :title="editing ? 'Mudar prioridade' : 'Vincular perfil'" :subtitle="editing ? editing.name : `Ao dispositivo ${title}`" @close="closeForm">
      <form @submit.prevent="submit">
        <div class="dlg-body">
          <div v-if="!editing" class="field wide">
            <label :for="`${id}-credential`">Perfil de credencial <span class="req" aria-hidden="true">*</span></label>
            <span class="ui-select"><select :id="`${id}-credential`" v-model="form.credential_id" class="ui-input" required :aria-invalid="Boolean(errors.credential_id)" :aria-describedby="errors.credential_id ? `${id}-credential-error` : undefined">
              <option v-for="option in linkable" :key="option.id" :value="option.id">{{ option.name }} · {{ typeLabel(option.type) }}</option>
            </select></span>
            <FieldError :id="`${id}-credential-error`" :message="errors.credential_id" />
          </div>
          <div class="field wide">
            <label :for="`${id}-priority`">Prioridade (1 a 100) <span class="req" aria-hidden="true">*</span></label>
            <input :id="`${id}-priority`" v-model.number="form.priority" class="ui-input mono" type="number" inputmode="numeric" min="1" max="100" required :aria-invalid="Boolean(errors.priority)" :aria-describedby="errors.priority ? `${id}-priority-error` : `${id}-priority-hint`">
            <p :id="`${id}-priority-hint`" class="field-hint">1 é tentada primeiro; prioridades iguais seguem a ordem em que foram vinculadas.</p>
            <FieldError :id="`${id}-priority-error`" :message="errors.priority" />
          </div>
          <p v-if="errors.link" class="notice wide" data-tone="err" role="alert">{{ errors.link }}</p>
          <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeForm">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : editing ? 'Salvar prioridade' : 'Vincular' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="removing" title="Desvincular perfil" :subtitle="removing.name" @close="removing = null">
      <form @submit.prevent="unlink">
        <div class="dlg-body">
          <p class="wide">O perfil deixa de ser tentado neste dispositivo, mas continua existindo. Desvincular o último dispositivo é o que permite excluir o perfil.</p>
          <p v-if="removalErrors.link" class="notice wide" data-tone="err" role="alert">{{ removalErrors.link }}</p>
          <p v-if="removalErrors.revision" class="notice wide" data-tone="err" role="alert">{{ removalErrors.revision }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="removing = null">Cancelar</button>
            <button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="submit" :disabled="removal.processing">{{ removal.processing ? 'Desvinculando…' : 'Desvincular' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>
