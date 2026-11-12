<script setup lang="ts">
import { computed, ref } from 'vue';
import { useForm } from '@inertiajs/vue3';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { sitePayload } from '../../lib/siteForm';
import { describe, split, summaryText } from '../../lib/subnet';

// Editor de sub-redes (05-T10): cálculo IPv4 NO CLIENTE (nenhuma chamada ao SERVER). Máscara, curinga, rede, broadcast, faixa utilizável e divisão em 2^n sub-redes. Rede não alinhada
// é normalizada para a rede (e avisado). "Criar site com esta rede" (só administrador) abre o formulário de site com a rede preenchida e usa o POST de sites existente.
const props = defineProps<{ organizationId: string; canManage: boolean }>();
const SHOWN = 256;
const cidr = ref('');
const bits = ref(2);
const more = ref(SHOWN);
const copied = ref<string | null>(null);
const siteOpen = ref(false);

const info = computed(() => describe(cidr.value));
const empty = computed(() => cidr.value.trim() === '');
const maxBits = computed(() => (info.value.ok ? Math.min(32 - info.value.prefix, 12) : 0));
const effectiveBits = computed(() => Math.min(Math.max(bits.value, 1), Math.max(maxBits.value, 1)));
const parts = computed(() => { const out = info.value.ok && maxBits.value >= 1 ? split(cidr.value, effectiveBits.value) : null; return Array.isArray(out) ? out : []; });
const rows = computed(() => (info.value.ok ? [
  ['Rede', info.value.cidr], ['Máscara', info.value.mask], ['Curinga', info.value.wildcard], ['Broadcast', info.value.broadcast],
  ['Primeiro utilizável', info.value.first], ['Último utilizável', info.value.last], ['Endereços totais', info.value.total.toLocaleString('pt-BR')], ['Utilizáveis', info.value.usable.toLocaleString('pt-BR')],
] : []));
const hostsEach = computed(() => (parts.value.length ? parts.value[0].usable.toLocaleString('pt-BR') : '—'));

async function copy() {
  if (!info.value.ok) return;
  try { await navigator.clipboard.writeText(summaryText(info.value)); copied.value = 'Resumo copiado.'; } catch { copied.value = 'Não foi possível copiar: selecione o texto da tabela.'; }
  window.setTimeout(() => { copied.value = null; }, 4000);
}

// ---- Criar site com esta rede (POST de sites existente; o SERVER valida nome único e formato)
const form = useForm({ name: '', description: '', cidrs: '', idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
function openSite() {
  if (!info.value.ok) return;
  form.clearErrors(); form.name = ''; form.description = ''; form.cidrs = info.value.cidr; form.idempotency_key = window.crypto.randomUUID(); siteOpen.value = true;
}
async function createSite() {
  const payload = sitePayload(form.data());
  const { idempotency_key: _key, ...content } = payload;
  payload.idempotency_key = await idempotencyKey('site:new', content);
  form.transform(() => payload).post(`/organizations/${encodeURIComponent(props.organizationId)}/sites`, { preserveScroll: true, onSuccess: () => { forgetIdempotencyKey('site:new'); siteOpen.value = false; } });
}
</script>

<template>
  <div class="tool-grid">
    <div class="tool-col">
      <section class="tool-card" aria-labelledby="sn-title">
        <div><h2 id="sn-title" class="tool-title">Editor de sub-redes</h2><p class="tool-sub">Calcule e divida blocos. Os valores atualizam ao digitar; nada é enviado ao SERVER.</p></div>
        <div class="field"><label for="sn-cidr">Rede (CIDR)</label><input id="sn-cidr" v-model="cidr" class="ui-input mono" spellcheck="false" autocomplete="off" :aria-invalid="!empty && !info.ok" aria-describedby="sn-msg" placeholder="a.b.c.d/p">
          <p id="sn-msg" class="field-hint" :class="{ 'field-error': !empty && !info.ok }" :role="!empty && !info.ok ? 'alert' : undefined">{{ empty ? 'Informe uma rede IPv4 no formato a.b.c.d/p.' : !info.ok ? info.error : info.normalized ? `Normalizada para a rede ${info.cidr} (bits de host zerados).` : 'Rede válida.' }}</p></div>
        <div class="field"><label for="sn-split">Dividir em</label>
          <div class="ui-select"><select id="sn-split" v-model.number="bits" class="ui-input" :disabled="!info.ok || maxBits < 1"><option v-for="n in Math.max(maxBits, 1)" :key="n" :value="n">{{ 2 ** n }} sub-redes (+{{ n }} {{ n === 1 ? 'bit' : 'bits' }})</option></select></div>
          <p v-if="info.ok && maxBits < 1" class="field-hint">Um /32 não se divide.</p></div>
        <div class="tool-actions">
          <button class="ui-btn ui-btn-outline tool-grow" type="button" :disabled="!info.ok" @click="copy">Copiar resumo</button>
          <button v-if="canManage" class="ui-btn ui-btn-primary tool-grow" type="button" :disabled="!info.ok" @click="openSite">Criar site com esta rede</button>
        </div>
        <p v-if="copied" class="field-hint" role="status">{{ copied }}</p>
      </section>
      <section v-if="info.ok" class="tool-card tool-kv-card" aria-label="Valores calculados"><dl class="tool-kv">
        <div v-for="[k, v] in rows" :key="k"><dt>{{ k }}</dt><dd class="mono">{{ v }}</dd></div></dl></section>
    </div>

    <section class="tool-card tool-flush tool-results" aria-labelledby="sn-list">
      <div class="tool-card-head"><h2 id="sn-list" class="tool-card-title">Sub-redes <span class="tool-muted">· {{ parts.length }} × /{{ info.ok ? info.prefix + effectiveBits : '—' }}</span></h2><span class="tool-sub">{{ hostsEach }} hosts utilizáveis cada</span></div>
      <div v-if="!info.ok" class="state" role="status"><strong>Informe uma rede válida</strong><span>Use o formato a.b.c.d/p (IPv4).</span></div>
      <div v-else-if="parts.length === 0" class="state" role="status"><strong>Nada para dividir</strong><span>Um /32 é um único endereço.</span></div>
      <div v-else class="tool-table-scroll"><table class="topo-table tool-subnets"><caption class="sr-only">Sub-redes de {{ info.cidr }}</caption>
        <thead><tr><th scope="col">#</th><th scope="col">Rede</th><th scope="col">Primeiro</th><th scope="col" class="tool-desktop">Último</th><th scope="col" class="tool-desktop">Broadcast</th></tr></thead>
        <tbody><tr v-for="p in parts.slice(0, more)" :key="p.cidr"><td class="mono">{{ p.index }}</td><th scope="row" class="mono">{{ p.cidr }}</th><td class="mono">{{ p.first }}</td><td class="mono tool-desktop">{{ p.last }}</td><td class="mono tool-muted tool-desktop">{{ p.broadcast }}</td></tr></tbody></table>
        <div v-if="parts.length > more" class="tool-more"><button class="ui-btn ui-btn-outline" type="button" @click="more += SHOWN">Mostrar mais ({{ parts.length - more }} restantes)</button></div></div>
    </section>

    <ModalDialog v-if="siteOpen" title="Criar site com esta rede" subtitle="Usa o cadastro de sites da organização. O SERVER confere nome único e formato." @close="siteOpen = false">
      <form @submit.prevent="createSite">
        <div class="dlg-body">
          <div class="field wide"><label for="ns-name">Nome do site <span class="req" aria-hidden="true">*</span></label><input id="ns-name" v-model="form.name" class="ui-input" required maxlength="160" autofocus :aria-invalid="Boolean(errors.name)"><FieldError id="ns-name-err" :message="errors.name" /></div>
          <div class="field wide"><label for="ns-desc">Descrição</label><textarea id="ns-desc" v-model="form.description" class="ui-input" rows="2" maxlength="500"></textarea></div>
          <div class="field wide"><label for="ns-cidrs">Redes (CIDR)</label><textarea id="ns-cidrs" v-model="form.cidrs" class="ui-input mono" rows="3" spellcheck="false"></textarea><p class="field-hint">Uma rede por linha; pré-preenchida com a rede calculada.</p><FieldError id="ns-cidrs-err" :message="errors.cidrs" /></div>
          <p v-if="errors.site" class="notice wide" data-tone="err" role="alert">{{ errors.site }}</p>
        </div>
        <div class="dlg-foot"><span></span><div class="dlg-actions"><button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="siteOpen = false">Cancelar</button><button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Criando…' : 'Criar site' }}</button></div></div>
      </form>
    </ModalDialog>
  </div>
</template>
