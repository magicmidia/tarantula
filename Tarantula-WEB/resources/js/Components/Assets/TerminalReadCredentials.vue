<script setup lang="ts">
import OperationConfirm from './OperationConfirm.vue';
import ReauthInput from '../ReauthInput.vue';
import PanelState from './PanelState.vue';
import FieldError from '../FieldError.vue';
import StatusPill from '../StatusPill.vue';
import { computed, ref } from 'vue';
import type { Failure } from '../../lib/compliance';
import { callJson, mutate } from '../../lib/json';
import { reauthBody, reauthIssue, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';
import {
  adminFieldError, adminProblemText, blockedReason, DECLARATION_LABEL, DECLARATION_NOTICE, declarationMayBeStale, declaredAtText, KIND_LABEL,
  type Candidates, type ReadCredential, type ReadCredentialsProp,
} from '../../lib/terminal/admin';

// Declaração da credencial SOMENTE-LEITURA do terminal (05-T7 H1, 05-T9): o administrador declara que o usuário do equipamento só tem privilégio de
// leitura; o SERVER NÃO consegue verificá-lo, e a tela diz "declarada", nunca "verificada". Declarar exige o código do autenticador (só no corpo
// do pedido, limpo ao enviar). A declaração fica presa ao perfil: se o perfil mudar (usuário, segredo, nome, descrição ou validade), ela deixa de
// valer e é preciso declarar de novo. Quem pode e o que é válido (até 2 perfis, tipos SSH/Telnet, disjuntos da coleta) é decisão do SERVER; a
// lista de perfis oferecida aqui é só cortesia. Só administradores veem este painel (o SERVER responde 403 aos demais).
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; readCredentials: ReadCredentialsProp; readReason: string | null | undefined }>();
const emit = defineEmits<{ changed: [] }>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent(props.assetId)}/terminal-credentials`);
const stale = computed(() => declarationMayBeStale(props.readCredentials, props.readReason));

const open = ref(false);
const loading = ref(false);
const candidates = ref<Candidates | null>(null);
const loadFailure = ref<Failure | null>(null);
const selected = ref<string[]>([]);
const declare = ref(false);
const factorOn = useFactorOn();
const totp = ref('');
const busy = ref(false);
const failure = ref<Failure | null>(null);
const localError = ref<string | null>(null);
const done = ref<string | null>(null);

const problem = computed(() => localError.value ?? (failure.value ? adminProblemText(failure.value) : null));
const totpError = computed(() => (failure.value ? adminFieldError(factorOn.value ? 'totp_code' : 'current_password', failure.value) : null));
const listError = computed(() => (failure.value ? adminFieldError('credential_ids', failure.value) : null));
const selectedNames = computed(() => (candidates.value?.profiles ?? []).filter((p) => selected.value.includes(p.id)).map((p) => p.name));
// Nenhum perfil marcado SÓ é "remover" quando já há declaração; sem declaração é apenas "escolha um perfil".
const removing = computed(() => selected.value.length === 0 && props.readCredentials.data.length > 0);

async function openDialog() {
  failure.value = null;
  localError.value = null;
  done.value = null;
  declare.value = false;
  totp.value = '';
  selected.value = props.readCredentials.data.map((c) => c.credential_id);
  candidates.value = null;
  loadFailure.value = null;
  open.value = true;
  loading.value = true;
  const reply = await callJson<Candidates>('GET', `${base.value}/candidates`);
  loading.value = false;
  if (reply.ok) candidates.value = reply.data; else loadFailure.value = reply;
}

function toggle(id: string, on: boolean) {
  selected.value = on ? [...selected.value, id] : selected.value.filter((x) => x !== id);
}

async function submit() {
  if (busy.value) return;
  if (selected.value.length === 0 && !removing.value) { localError.value = 'Marque ao menos um perfil (no máximo 2).'; return; }
  if (!declare.value) { localError.value = 'Marque a declaração para continuar.'; return; }
  if (!reauthValid(factorOn.value, totp.value)) { localError.value = reauthIssue(factorOn.value); return; }
  const revision = props.readCredentials.revision;
  if (revision === null) { localError.value = 'A revisão atual não está disponível: feche e reabra o painel.'; return; }
  localError.value = null;
  failure.value = null;
  busy.value = true;
  // O TOTP sai do campo ANTES do envio: o corpo só vive durante a chamada.
  const code = totp.value;
  totp.value = '';
  const reply = await mutate<unknown>(`terminal-credentials:${props.assetId}`, 'PUT', base.value, { credential_ids: selected.value, declaration: true, ...reauthBody(factorOn.value, code), revision });
  busy.value = false;
  if (reply.ok) {
    open.value = false;
    done.value = removing.value ? 'A declaração foi removida: o terminal deste dispositivo fica indisponível até uma nova declaração.' : 'Credencial de leitura declarada e auditada.';
    emit('changed');
    return;
  }
  failure.value = reply;
  // Revisão antiga (o perfil ou a lista mudou desde a leitura): relê a aba e fecha; nada foi sobrescrito.
  if (reply.state === 'refused' && reply.status === 412) { open.value = false; emit('changed'); }
}

function close() { open.value = false; totp.value = ''; failure.value = null; localError.value = null; }
const sorted = computed(() => [...props.readCredentials.data].sort((a: ReadCredential, b: ReadCredential) => a.priority - b.priority));
</script>

<template>
  <section v-if="readCredentials.state !== 'forbidden'" class="panel" aria-labelledby="t9-cred-title">
    <div class="panel-head">
      <div>
        <h3 id="t9-cred-title" class="section-title">Credencial de leitura do terminal</h3>
        <p class="panel-desc">{{ DECLARATION_NOTICE }}</p>
      </div>
      <button v-if="readCredentials.state === 'ready'" class="ui-btn ui-btn-outline" type="button" @click="openDialog">Declarar credencial…</button>
    </div>

    <PanelState v-if="readCredentials.state !== 'ready'" :state="readCredentials.state" what="as credenciais de leitura do terminal" />
    <template v-else>
      <p v-if="done" class="notice" data-tone="ok" role="status">{{ done }}</p>
      <p v-if="stale" class="notice" data-tone="warn" role="status">O SERVER diz que não há credencial de leitura utilizável, embora haja declarações abaixo: <strong>a declaração pode ter vencido</strong> porque o perfil mudou (usuário, segredo, nome, descrição ou validade) depois de declarado. Declare de novo, com o código do autenticador.</p>
      <div v-if="sorted.length === 0" class="state" role="status">
        <strong>Nenhuma credencial de leitura declarada</strong>
        <span>Sem ela o terminal deste dispositivo fica indisponível: esta versão é somente leitura e não há escrita para cair. Declare um perfil cujo usuário, no equipamento, só tenha privilégio de leitura.</span>
      </div>
      <ul v-else class="v3-list" aria-label="Credenciais de leitura declaradas">
        <li v-for="c in sorted" :key="c.credential_id" class="v3-item">
          <div class="v3-item-head">
            <div class="v3-item-title"><strong class="o5-data">{{ c.name }}</strong><span class="w4-note">{{ KIND_LABEL[c.kind] }} · prioridade {{ c.priority }}</span></div>
            <StatusPill tone="info" :label="DECLARATION_LABEL" />
          </div>
          <span class="w4-note">Declarada por <span class="mono o5-data" :title="c.declared_by">{{ c.declared_by }}</span> em <time :datetime="new Date(c.declared_at_unix_seconds * 1000).toISOString()">{{ declaredAtText(c.declared_at_unix_seconds) }}</time>.</span>
        </li>
      </ul>
      <p class="field-hint">Se o perfil mudar (usuário, segredo, nome, descrição ou validade), a declaração deixa de valer e precisa ser refeita com o código do autenticador. Desvincular encerra as sessões abertas que a usam.</p>
    </template>

    <OperationConfirm v-if="open" :title="removing ? 'Remover a credencial de leitura' : 'Declarar a credencial de leitura'" :subtitle="hostname" :confirm-label="removing ? 'Confirmar a remoção' : 'Declarar e gravar'" busy-label="Gravando…"
      :busy="busy" :danger="removing" :error="problem ?? undefined" @confirm="submit" @close="close">
      <p class="notice wide" data-tone="warn" role="note"><strong>Leitura declarada pelo administrador:</strong> o SERVER não verifica o privilégio no equipamento. Se o usuário escolhido puder alterar a configuração, o terminal “de leitura” também poderá.</p>
      <p v-if="loading" class="w4-note wide" role="status">Carregando os perfis de credencial…</p>
      <p v-else-if="loadFailure" class="notice wide" data-tone="err" role="alert">Não foi possível carregar os perfis de credencial. {{ adminProblemText(loadFailure) }}</p>
      <template v-else-if="candidates">
        <fieldset class="t9-profiles wide" aria-describedby="t9-cred-list-error">
          <legend>Perfis (no máximo 2)</legend>
          <p v-if="candidates.profiles.length === 0" class="w4-note">Nenhum perfil SSH ou Telnet disponível. Crie um perfil dedicado, com um usuário só de leitura, em Credenciais.</p>
          <label v-for="p in candidates.profiles" :key="p.id" class="t9-profile" :data-blocked="blockedReason(p, selected) && !selected.includes(p.id) ? '' : undefined">
            <input type="checkbox" :checked="selected.includes(p.id)" :disabled="blockedReason(p, selected) !== null && !selected.includes(p.id)" @change="toggle(p.id, ($event.target as HTMLInputElement).checked)">
            <span><strong class="o5-data">{{ p.name }}</strong> <span class="w4-note">{{ KIND_LABEL[p.type] }}<template v-if="p.username"> · usuário <span class="mono o5-data">{{ p.username }}</span></template></span>
              <span v-if="blockedReason(p, selected)" class="w4-note t9-profile-why">{{ blockedReason(p, selected) }}</span></span>
          </label>
          <p v-if="candidates.truncated" class="w4-note">Há mais perfis do que a lista mostra; refine em Credenciais.</p>
          <p class="w4-note">A marca de "já usado" cobre só este dispositivo: o SERVER recusa também um perfil usado em coleta/escrita de <strong>qualquer</strong> dispositivo da organização (<code>credential_not_disjoint</code>). Use um perfil dedicado de leitura.</p>
          <p v-if="!candidates.links_known" class="w4-note">Não foi possível conferir quais perfis já servem à coleta deste dispositivo: o SERVER recusará um perfil compartilhado (<code>credential_not_disjoint</code>).</p>
        </fieldset>
        <FieldError id="t9-cred-list-error" :message="listError ?? undefined" />
        <p v-if="removing" class="notice wide" data-tone="warn" role="status">Nenhum perfil marcado: a declaração será <strong>removida</strong>, o terminal deste dispositivo fica indisponível e as sessões abertas que a usam são encerradas.</p>
        <p v-else-if="selected.length > 0" class="w4-note wide">Declarar: {{ selectedNames.join(', ') }}. Substitui a lista atual.</p>
        <p v-else class="w4-note wide">Marque o perfil cujo usuário, no equipamento, só tem privilégio de leitura.</p>
        <label class="check wide"><input v-model="declare" type="checkbox"> {{ removing ? 'Confirmo a remoção da credencial de leitura deste dispositivo.' : 'Declaro que o usuário do equipamento de cada perfil marcado só tem o privilégio de leitura.' }}</label>
        <div class="field wide">
          <label for="t9-cred-totp">{{ factorOn ? 'Código do autenticador (6 dígitos)' : reauthLabel(factorOn) }}</label>
          <ReauthInput id="t9-cred-totp" v-model="totp" :factor-on="factorOn" :aria-invalid="totpError ? 'true' : undefined" aria-describedby="t9-cred-totp-error" />
          <FieldError id="t9-cred-totp-error" :message="totpError ?? undefined" />
        </div>
      </template>
    </OperationConfirm>
  </section>
</template>
