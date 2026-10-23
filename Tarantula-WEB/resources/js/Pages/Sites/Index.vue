<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue';
import { Link, router, useForm } from '@inertiajs/vue3';
import Dropdown from '../../Components/Dropdown.vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { sitePayload, type SiteRecord } from '../../lib/siteForm';
import { useNavigating } from '../../lib/navigating';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{
  user: User | null; organizationId: string; sites: SiteRecord[]; nextCursor: string | null; filters: { q: string };
  filterError?: string | null; serverState: 'ready' | 'unavailable'; success?: string | null; canManage: boolean;
}>();

const loading = useNavigating();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/sites`);
const search = ref(props.filters.q);
watch(() => props.filters.q, (value) => { search.value = value; });
const formOpen = ref(false);
const editing = ref<SiteRecord | null>(null);
const deleteTarget = ref<SiteRecord | null>(null);
const NET_PREVIEW = 3;

const form = useForm({ name: '', description: '', cidrs: '', revision: 1, idempotency_key: window.crypto.randomUUID() as string });
const removal = useForm({ revision: 1, idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
const removalErrors = computed(() => removal.errors as Record<string, string>);

function open(site: SiteRecord | null, notice?: string) {
  editing.value = site;
  form.clearErrors();
  form.name = site?.name ?? '';
  form.description = site?.description ?? '';
  form.cidrs = site?.cidrs.join('\n') ?? '';
  form.revision = site?.revision ?? 1;
  form.idempotency_key = window.crypto.randomUUID();
  formOpen.value = true;
  if (notice) form.setError('revision', notice);
}
function closeForm() { formOpen.value = false; editing.value = null; form.clearErrors(); }

async function submit() {
  const payload = sitePayload(form.data());
  // Chave derivada do conteúdo (e da revisão): repetir após resultado incerto reaproveita; alterar gera outra.
  const scope = `site:${editing.value?.id ?? 'new'}`;
  const { idempotency_key: _key, ...content } = payload;
  payload.idempotency_key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); closeForm(); },
    onError: (problems: Record<string, string>) => { if (problems.revision) reopenFresh(problems.revision); },
  };
  if (editing.value) form.transform(() => payload).patch(`${base.value}/${encodeURIComponent(editing.value.id)}`, request);
  else form.transform(() => payload).post(base.value, request);
}

// 412: o site mudou desde a leitura. A resposta do redirecionamento já trouxe a lista atual; reabre com o registro novo.
function reopenFresh(message: string) {
  const id = editing.value?.id;
  const fresh = props.sites.find((site) => site.id === id);
  closeForm();
  if (fresh) nextTick(() => open(fresh, message));
}

async function remove() {
  const target = deleteTarget.value;
  if (!target) return;
  const scope = `site-delete:${target.id}`;
  removal.revision = target.revision;
  removal.idempotency_key = await idempotencyKey(scope, { revision: target.revision });
  removal.delete(`${base.value}/${encodeURIComponent(target.id)}`, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); deleteTarget.value = null; },
    onError: (problems: Record<string, string>) => {
      const fresh = props.sites.find((site) => site.id === target.id);
      if (problems.revision && fresh) deleteTarget.value = fresh;
    },
  });
}
function openDelete(site: SiteRecord) { removal.clearErrors(); deleteTarget.value = site; }

function runSearch() {
  const q = search.value.trim();
  router.get(base.value, q ? { q } : {}, { preserveState: true, preserveScroll: true, replace: true });
}
function pageUrl(cursor?: string): string {
  const query = new URLSearchParams();
  if (cursor) query.set('cursor', cursor);
  if (props.filters.q) query.set('q', props.filters.q);
  const text = query.toString();
  return text ? `${base.value}?${text}` : base.value;
}
const onFirstPage = computed(() => !new URLSearchParams(window.location.search).has('cursor'));
</script>

<template>
  <SettingsLayout active="sites" subtitle="Sites da organização" :user="user" :server-state="serverState">
    <form class="toolbar" role="search" @submit.prevent="runSearch">
      <label class="search">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
        <span class="sr-only">Buscar site</span>
        <input v-model="search" type="search" maxlength="128" placeholder="Buscar site pelo nome">
      </label>
      <span class="spacer"></span>
      <button v-if="serverState === 'ready' && canManage" class="ui-btn ui-btn-primary" type="button" @click="open(null)">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Novo site
      </button>
      <button class="sr-only" type="submit">Buscar</button>
    </form>

    <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
    <p v-if="filterError" class="notice" data-tone="err" role="alert">{{ filterError }}</p>

    <div class="list-card" :aria-busy="loading">
      <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
        <strong>Não foi possível consultar o SERVER.</strong>
        <span>Os sites podem estar desatualizados. Nenhuma alteração será declarada como concluída sem confirmação do SERVER.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
      <div v-else-if="sites.length === 0" class="state">
        <strong>{{ filters.q ? 'Nenhum site corresponde à busca' : 'Nenhum site nesta organização' }}</strong>
        <span>{{ filters.q ? 'Ajuste o texto buscado para ver outros sites.' : canManage ? 'Crie um site com “Novo site” para classificar os dispositivos por local e delimitar permissões de operador.' : 'Só administradores da organização criam sites. Peça a um administrador para cadastrar os locais.' }}</span>
        <Link v-if="filters.q" class="ui-btn ui-btn-outline" :href="base">Limpar busca</Link>
      </div>
      <template v-else>
        <div class="grid-table w2-site-grid" role="table" aria-label="Sites">
          <div class="row row-head" role="row">
            <span class="c-name" role="columnheader">Site</span><span class="c-desc" role="columnheader">Descrição</span><span class="c-nets" role="columnheader">Redes</span><span class="c-menu" role="columnheader"><span class="sr-only">Ações</span></span>
          </div>
          <div v-for="site in sites" :key="site.id" class="row" role="row">
            <span class="c-name strong ellipsis" role="cell">{{ site.name }}</span>
            <span class="c-desc ellipsis" role="cell" :title="site.description ?? undefined">{{ site.description || '—' }}</span>
            <span class="c-nets" role="cell">
              <span v-if="site.cidrs.length === 0" class="w2-muted">Sem redes</span>
              <span v-else class="w2-nets" :title="site.cidrs.join(', ')">
                <span v-for="cidr in site.cidrs.slice(0, NET_PREVIEW)" :key="cidr" class="pill-role mono">{{ cidr }}</span>
                <span v-if="site.cidrs.length > NET_PREVIEW" class="pill-role muted">+{{ site.cidrs.length - NET_PREVIEW }} <span class="sr-only">redes (todas na edição)</span></span>
              </span>
            </span>
            <span class="c-menu" role="cell">
              <Dropdown v-if="canManage" :label="`Ações de ${site.name}`" menu>
                <template #default="{ close }">
                  <button class="menu-item" type="button" role="menuitem" @click="close(); open(site)">Editar site</button>
                  <button class="menu-item" type="button" role="menuitem" data-danger @click="close(); openDelete(site)">Excluir site</button>
                </template>
              </Dropdown>
            </span>
          </div>
        </div>
        <div class="list-foot">
          <span>{{ sites.length }} {{ sites.length === 1 ? 'site' : 'sites' }} nesta página</span>
          <nav class="foot-actions" aria-label="Paginação de sites">
            <Link v-if="!onFirstPage" class="page-btn" :href="pageUrl()">‹ Início</Link>
            <Link v-if="nextCursor" class="page-btn" :href="pageUrl(nextCursor)">Próxima página ›</Link>
          </nav>
        </div>
      </template>
    </div>

    <ModalDialog v-if="formOpen" :title="editing ? 'Editar site' : 'Novo site'" :subtitle="editing ? 'A alteração só vale depois da confirmação do SERVER.' : 'Um site é um local da organização, com as redes que ele usa.'" @close="closeForm">
      <form @submit.prevent="submit">
        <div class="dlg-body">
          <div class="field wide">
            <label for="site-name">Nome <span class="req" aria-hidden="true">*</span></label>
            <input id="site-name" v-model="form.name" class="ui-input" required maxlength="160" autofocus :aria-invalid="Boolean(errors.name)" :aria-describedby="errors.name ? 'site-name-error' : 'site-name-hint'">
            <p id="site-name-hint" class="field-hint">Único na organização; maiúsculas e minúsculas não diferenciam.</p>
            <FieldError id="site-name-error" :message="errors.name" />
          </div>
          <div class="field wide">
            <label for="site-description">Descrição</label>
            <textarea id="site-description" v-model="form.description" class="ui-input" rows="2" maxlength="500" :aria-invalid="Boolean(errors.description)" :aria-describedby="errors.description ? 'site-description-error' : undefined"></textarea>
            <FieldError id="site-description-error" :message="errors.description" />
          </div>
          <div class="field wide">
            <label for="site-cidrs">Redes (CIDR)</label>
            <textarea id="site-cidrs" v-model="form.cidrs" class="ui-input mono" rows="4" spellcheck="false" :aria-invalid="Boolean(errors.cidrs)" :aria-describedby="errors.cidrs ? 'site-cidrs-error site-cidrs-hint' : 'site-cidrs-hint'"></textarea>
            <p id="site-cidrs-hint" class="field-hint">Uma rede por linha, como 192.0.2.0/24 ou 2001:db8::/32. No máximo 32. Vazio remove as redes do site.</p>
            <FieldError id="site-cidrs-error" :message="errors.cidrs" />
          </div>
          <p v-if="errors.site" class="notice wide" data-tone="err" role="alert">{{ errors.site }}</p>
          <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeForm">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : editing ? 'Salvar alterações' : 'Criar site' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="deleteTarget" title="Excluir site" :subtitle="deleteTarget.name" @close="deleteTarget = null">
      <form @submit.prevent="remove">
        <div class="dlg-body">
          <p class="wide">O site só pode ser excluído se nenhum dispositivo o usar (inclusive os excluídos que o SERVER ainda retém) e se nenhuma permissão de operador ativa estiver restrita a ele. Caso contrário, o SERVER recusa e nada muda.</p>
          <p v-if="removalErrors.site" class="notice wide" data-tone="err" role="alert">{{ removalErrors.site }}</p>
          <p v-if="removalErrors.revision" class="notice wide" data-tone="err" role="alert">{{ removalErrors.revision }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="deleteTarget = null">Cancelar</button>
            <button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="submit" :disabled="removal.processing">{{ removal.processing ? 'Excluindo…' : 'Excluir site' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </SettingsLayout>
</template>
