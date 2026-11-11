<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed, reactive, watch } from 'vue';
import AlertsLayout from '../../Components/AlertsLayout.vue';
import { SEVERITIES, settingChanges, typeLabel, unavailableText, UNITS, type AlertSetting, type Caps } from '../../lib/alerts';
import { useAction } from '../../lib/useAction';

const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; serverState: 'ready' | 'unavailable'; organizationId: string; caps: Caps;
  state: 'ready' | 'forbidden' | 'not_found' | 'busy' | 'unavailable'; settings: AlertSetting[]; revision: number | null; success?: string | null;
}>();

const save = useAction('alert-settings');
const draft = reactive<Record<string, { enabled: boolean; threshold: string }>>({});
// Dados novos do SERVER (depois de salvar ou de um 412) substituem o rascunho: nunca se edita em cima de uma revisão antiga.
watch(() => [props.settings, props.revision], () => {
  for (const key of Object.keys(draft)) delete draft[key];
  for (const s of props.settings) draft[s.type] = { enabled: s.enabled, threshold: s.threshold === null ? '' : String(s.threshold) };
}, { immediate: true });

const changes = computed(() => settingChanges(props.settings, draft));
const pageError = computed(() => save.errors.value.settings ?? save.errors.value.revision ?? '');
const available = computed(() => props.settings.filter((s) => s.availability === 'available'));
const unavailable = computed(() => props.settings.filter((s) => s.availability === 'unavailable'));
function submit() {
  void save.run('put', `/organizations/${encodeURIComponent(props.organizationId)}/alerts/settings`, { revision: props.revision, changes: changes.value });
}
</script>

<template>
  <AlertsLayout active="settings" :organization-id="organizationId" :caps="caps" :user="user" :server-state="serverState">
    <div v-if="state === 'forbidden'" class="w4-card"><div class="state" role="status"><strong>Sem permissão para configurar os alertas</strong><span>Só administradores da organização veem e mudam os tipos e limiares. Operadores e leitores consultam os alertas, mas não a configuração.</span></div></div>
    <div v-else-if="state !== 'ready'" class="w4-card"><div class="state state-error" role="alert"><strong>Não foi possível consultar a configuração</strong><span>O SERVER não respondeu ou devolveu uma resposta inesperada. Nada foi alterado.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>
    <template v-else>
      <section class="panel" aria-labelledby="settings-title">
        <div class="panel-head ops-head">
          <div>
            <h2 id="settings-title" class="panel-title">Tipos e limiares</h2>
            <p class="panel-desc">Os valores padrão são provisórios (não medem capacidade) e cada limiar fica entre o mínimo e o máximo do tipo. Um tipo desligado não levanta alertas novos e os abertos fecham na próxima leitura. Tipos com ★ são de segurança e nunca se desligam.</p>
          </div>
          <button class="ui-btn ui-btn-primary" type="button" :disabled="changes.length === 0 || save.form.processing" @click="submit">{{ save.form.processing ? 'Salvando…' : changes.length ? `Salvar ${changes.length} ${changes.length === 1 ? 'alteração' : 'alterações'}` : 'Salvar alterações' }}</button>
        </div>
        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
        <p v-if="pageError" class="notice" data-tone="err" role="alert">{{ pageError }}</p>

        <div class="grid-table alert-settings-grid" role="table" aria-label="Tipos de alerta">
          <div class="row row-head" role="row"><span role="columnheader">Tipo</span><span role="columnheader">Severidade</span><span role="columnheader">Resolução</span><span role="columnheader">Ligado</span><span role="columnheader">Limiar</span></div>
          <div v-for="s in available" :key="s.type" class="row" role="row">
            <span role="cell"><strong>{{ typeLabel(s.type) }}</strong><span v-if="s.never_disabled" class="alert-star" title="Tipo de segurança: nunca se desliga" aria-label="tipo de segurança, nunca se desliga"> ★</span><span class="v4-sub mono">{{ s.type }}</span></span>
            <span role="cell"><span class="alert-sev" :data-tone="SEVERITIES[s.severity]?.tone ?? 'neutral'">{{ SEVERITIES[s.severity]?.label ?? s.severity }}</span></span>
            <span role="cell">{{ s.resolution === 'manual' ? 'À mão' : 'Sozinho' }}</span>
            <span role="cell">
              <label class="alert-switch"><input v-model="draft[s.type].enabled" type="checkbox" role="switch" class="switch-input" :disabled="s.never_disabled" :aria-label="`${typeLabel(s.type)} ligado`"><span class="switch-track" aria-hidden="true"></span><span>{{ s.never_disabled ? 'sempre' : draft[s.type].enabled ? 'sim' : 'não' }}</span></label>
            </span>
            <span role="cell">
              <template v-if="s.unit">
                <span class="alert-threshold"><input v-model="draft[s.type].threshold" class="ui-input mono" type="number" :min="s.min_threshold ?? undefined" :max="s.max_threshold ?? undefined" step="1" inputmode="numeric" :aria-label="`Limiar de ${typeLabel(s.type)} em ${UNITS[s.unit] ?? s.unit}`"> <span>{{ UNITS[s.unit] ?? s.unit }}</span></span>
                <span class="v4-sub">entre {{ s.min_threshold }} e {{ s.max_threshold }} · padrão {{ s.default_threshold }}</span>
              </template>
              <template v-else>—</template>
            </span>
          </div>
        </div>
      </section>

      <section v-if="unavailable.length" class="panel" aria-labelledby="unavailable-title">
        <div class="panel-head ops-head"><div><h2 id="unavailable-title" class="panel-title">Sem fonte no SERVER hoje</h2><p class="panel-desc">Estes tipos existem no catálogo, mas o SERVER ainda não tem o sinal que os alimenta: <strong>não levantam nada</strong>. A ausência de alerta deles não quer dizer que está tudo bem.</p></div></div>
        <ul class="alert-unavailable">
          <li v-for="s in unavailable" :key="s.type"><span class="pill" data-tone="neutral">Indisponível</span> <strong>{{ typeLabel(s.type) }}</strong><span v-if="s.never_disabled" class="alert-star"> ★</span> <span class="v4-sub">{{ unavailableText(s.unavailable_reason) }}</span></li>
        </ul>
      </section>
    </template>
  </AlertsLayout>
</template>
