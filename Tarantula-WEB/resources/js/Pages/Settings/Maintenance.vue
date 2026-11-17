<script setup lang="ts">
import { router, useForm } from '@inertiajs/vue3';
import { computed, ref, useId } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import ReauthInput from '../../Components/ReauthInput.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { when } from '../../lib/configView';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { jobCount, noteHasControl, releaseReady, REVOKED_LABELS, toggleReady, toggleWord, type HoldState, type MaintenanceState, type Panel } from '../../lib/maintenance';
import { reauthBody, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';

// Configurações > Manutenção (07-T17, DEC-138; ligar e desligar: 07-T18). Só mostra e envia: quem decide (administrador global, prova da
// pessoa, mudança pendente, revisão) é o SERVER.
// Criar e restaurar pacotes de backup não existem na API; aqui há só a orientação, sem botão que finja fazê-los.
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null;
  serverState: 'ready' | 'unavailable';
  maintenance: Panel<MaintenanceState>;
  hold: Panel<HoldState>;
  success?: string | null;
}>();

const id = useId();
const pending = computed(() => props.hold.data?.summary?.changes_to_cancel ?? 0);
const forbidden = computed(() => props.maintenance.state === 'forbidden' && props.hold.state === 'forbidden');
const refresh = () => router.reload({ only: ['maintenance', 'hold', 'success'] });

const open = ref(false);
const form = useForm({ confirmation: '', note: '', totp_code: '', idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
const noteError = computed(() => (noteHasControl(form.note) ? 'A observação é de uma linha só, sem quebras de linha nem caracteres de controle.' : errors.value.note));
const ready = computed(() => releaseReady(form.confirmation, form.note, form.totp_code) && pending.value === 0 && !form.processing);

function openDialog() { form.reset(); form.clearErrors(); open.value = true; }

// Ligar/desligar o modo manutenção (07-T18): a palavra da direção e a prova da pessoa (código com o fator ligado, senha atual com ele desligado).
const factorOn = useFactorOn();
const toggleOpen = ref(false);
const target = computed(() => !props.maintenance.data?.enabled);
const word = computed(() => toggleWord(target.value));
const toggleForm = useForm({ confirmation: '', proof: '', idempotency_key: '' });
const toggleErrors = computed(() => toggleForm.errors as Record<string, string>);
const proofError = computed(() => toggleErrors.value.totp_code ?? toggleErrors.value.current_password);
const toggleOk = computed(() => toggleReady(target.value, toggleForm.confirmation, reauthValid(factorOn.value, toggleForm.proof)) && !toggleForm.processing);

function openToggle() { toggleForm.reset(); toggleForm.clearErrors(); toggleOpen.value = true; }
async function submitToggle() {
  const revision = props.maintenance.data?.revision ?? 0;
  // A chave segue a direção e a revisão: repetir depois de um resultado incerto devolve a resposta guardada em vez de alterar duas vezes,
  // e a prova (de uso único, se código) pode ser a próxima.
  const key = await idempotencyKey('maintenance-toggle', { enabled: target.value, revision });
  toggleForm.transform((data) => ({
    enabled: target.value, revision, confirmation: data.confirmation, idempotency_key: key, ...reauthBody(factorOn.value, data.proof),
  })).post('/settings/maintenance/toggle', {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey('maintenance-toggle'); toggleOpen.value = false; toggleForm.reset(); },
    onFinish: () => { toggleForm.proof = ''; }, // a prova nunca fica no formulário depois de enviada
  });
}
async function submit() {
  // A chave segue só a observação: repetir depois de um resultado incerto devolve a resposta guardada em vez de liberar duas vezes,
  // e o código (de uso único) pode ser o próximo.
  const key = await idempotencyKey('restore-release', { note: form.note.trim() });
  form.transform((data) => ({ ...data, note: data.note.trim(), idempotency_key: key })).post('/settings/maintenance/restore-hold/release', {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey('restore-release'); open.value = false; form.reset(); },
    onFinish: () => { form.totp_code = ''; }, // o código nunca fica no formulário depois de enviado
  });
}
</script>

<template>
  <SettingsLayout active="maintenance" subtitle="Modo manutenção e cerca de restauração" :user="user" :server-state="serverState">
    <div v-if="forbidden" class="panel">
      <div class="state">
        <strong>Sem permissão para ver a manutenção</strong>
        <span>Somente administradores globais consultam o modo manutenção e a cerca de restauração. O SERVER recusou a leitura para a sua conta.</span>
      </div>
    </div>

    <template v-else>
      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

      <section class="panel" aria-labelledby="maint-title">
        <div class="panel-head">
          <div>
            <h2 id="maint-title" class="panel-title">Modo manutenção</h2>
            <p class="panel-desc">Enquanto ligado, o SERVER recusa toda escrita; leituras continuam.</p>
          </div>
          <button class="ui-btn ui-btn-outline" type="button" @click="refresh">Atualizar estado</button>
        </div>
        <div v-if="maintenance.state !== 'ready' || !maintenance.data" class="state state-error" role="alert">
          <strong>Não foi possível consultar o modo manutenção</strong>
          <span>O SERVER não respondeu como esperado{{ maintenance.state === 'forbidden' ? ' (sem permissão)' : '' }}. Nada foi alterado.</span>
        </div>
        <template v-else>
          <p class="notice" :data-tone="maintenance.data.enabled ? 'warn' : 'ok'" role="status">
            <StatusPill :tone="maintenance.data.enabled ? 'warn' : 'ok'" :label="maintenance.data.enabled ? 'Ligado' : 'Desligado'" />
            {{ maintenance.data.enabled
              ? ' Escritas bloqueadas com 503 e Retry-After. Só entrar, sair e desligar a manutenção passam; o trabalho que o SERVER já aceitou não é cancelado. A liberação da cerca abaixo também é escrita: desligue a manutenção antes.'
              : ' Escritas liberadas.' }}
          </p>
          <dl class="v4-stats">
            <div><dt>Nova tentativa em</dt><dd class="mono">{{ maintenance.data.retry_after_seconds }} s</dd></div>
            <div><dt>Piso do protocolo do AGENT</dt><dd class="mono">{{ maintenance.data.min_agent_protocol_minor === 0 ? 'Sem piso' : maintenance.data.min_agent_protocol_minor }}</dd></div>
            <div><dt>Protocolo máximo deste SERVER</dt><dd class="mono">{{ maintenance.data.server_protocol_minor }}</dd></div>
            <div><dt>Revisão</dt><dd class="mono">{{ maintenance.data.revision }}</dd></div>
          </dl>
          <p class="field-hint">Atualizado em {{ when(maintenance.data.updated_at_unix_seconds) }}<template v-if="maintenance.data.updated_by"> por <span class="mono">{{ maintenance.data.updated_by }}</span></template>.
            A nova tentativa e o piso do protocolo do AGENT mudam pela CLI (<span class="mono">tarantula maintenance set --if-match {{ maintenance.data.revision }} --set retry_after_seconds=60</span>).</p>
          <div class="panel-actions">
            <p class="field-hint">Exige a palavra {{ word }} e {{ factorOn ? 'um código TOTP novo' : 'a sua senha atual' }}.</p>
            <button class="ui-btn ui-btn-lg" :class="target ? 'ui-btn-outline ui-btn-danger' : 'ui-btn-primary'" type="button" @click="openToggle">{{ target ? 'Ligar o modo manutenção…' : 'Desligar o modo manutenção…' }}</button>
          </div>
        </template>
      </section>

      <section class="panel" aria-labelledby="hold-title">
        <div class="panel-head">
          <div>
            <h2 id="hold-title" class="panel-title">Cerca de restauração</h2>
            <p class="panel-desc">Um banco restaurado de um pacote de backup só serve esta API até um administrador global liberá-lo.</p>
          </div>
          <button class="ui-btn ui-btn-outline" type="button" @click="refresh">Atualizar estado</button>
        </div>

        <div v-if="hold.state !== 'ready' || !hold.data" class="state state-error" role="alert">
          <strong>Não foi possível consultar a cerca de restauração</strong>
          <span>O SERVER não respondeu como esperado{{ hold.state === 'forbidden' ? ' (sem permissão)' : '' }}. Nada foi liberado.</span>
        </div>

        <template v-else-if="hold.data.state === 'held'">
          <p class="notice" data-tone="warn" role="status">
            <StatusPill tone="warn" label="Retida" />
            <template v-if="hold.data.backup_id">Este banco foi restaurado do pacote <span class="mono">{{ hold.data.backup_id }}</span><template v-if="hold.data.held_at_unix_seconds"> em {{ when(hold.data.held_at_unix_seconds) }}</template>.</template>
            <template v-else>A tabela da cerca está vazia ou a restauração ficou incompleta; o pacote é desconhecido.</template>
            O SERVER atende só esta API: sem canal dos AGENTs, broker, notificações, agendas, execução de mudanças e supervisão de tarefas.
          </p>
          <template v-if="hold.data.summary">
            <dl class="v4-stats">
              <div><dt>Mudanças a cancelar</dt><dd class="mono">{{ hold.data.summary.changes_to_cancel }}</dd></div>
              <div><dt>Saídas pendentes</dt><dd class="mono">{{ hold.data.summary.outbox_pending }}</dd></div>
              <div><dt>Último recibo de AGENT</dt><dd class="mono">{{ when(hold.data.summary.last_receipt_at) }}</dd></div>
              <div><dt>Última atividade auditada</dt><dd class="mono">{{ when(hold.data.summary.last_audit_at) }}</dd></div>
            </dl>
            <p v-if="Object.keys(hold.data.summary.jobs).length > 0" class="field-hint">Tarefas por estado: <template v-for="(count, state) in hold.data.summary.jobs" :key="state"><span class="mono">{{ state }} {{ count }}</span>{{ ' ' }}</template></p>
          </template>
          <p v-if="pending > 0" class="notice" data-tone="err" role="alert">Há {{ jobCount(pending, 'mudança', 'mudanças') }} que o SERVER ainda poderia entregar a um AGENT. A liberação é recusada enquanto existirem: cancele-as pela API, que continua no ar, e atualize o estado.</p>
          <ul class="v4-rules" aria-label="O que conferir antes de liberar">
            <li>Antes de liberar, confira o que a restauração <strong>não revoga</strong>: usuários e organizações suspensos depois do backup, vínculos e papéis revogados, senhas e TOTP trocados, certificados de AGENT revogados e convites de inscrição voltam como o backup os tinha.</li>
            <li>Liberar é <strong>irreversível</strong>: só uma nova restauração retém o banco de novo. A restauração já revogou as sessões e as credenciais do backup; a liberação mantém a sua. Só se a tabela da cerca estava vazia ela revoga todas as sessões, inclusive a sua. Ela <strong>não</strong> liga o canal dos AGENTs: isso exige reiniciar o SERVER.</li>
          </ul>
          <div class="panel-actions">
            <p class="field-hint">Exige uma observação para a auditoria, a palavra LIBERAR e um código TOTP novo da sua conta.</p>
            <button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="button" :disabled="pending > 0" @click="openDialog">Liberar a cerca…</button>
          </div>
        </template>

        <template v-else>
          <p v-if="!hold.data.backup_id" class="notice" role="status"><StatusPill tone="ok" label="Liberada" /> Este banco nunca foi restaurado de um pacote: não há cerca a liberar.</p>
          <template v-else>
            <p class="notice" data-tone="ok" role="status">
              <StatusPill tone="ok" label="Liberada" />
              Pacote <span class="mono">{{ hold.data.backup_id }}</span><template v-if="hold.data.released_at_unix_seconds"> liberado em {{ when(hold.data.released_at_unix_seconds) }}</template><template v-if="hold.data.released_by"> por <span class="mono">{{ hold.data.released_by }}</span></template>.
            </p>
            <p v-if="hold.data.restart_required" class="notice" data-tone="warn" role="alert"><strong>Reinicie o SERVER.</strong> A cerca está liberada no banco, mas este processo subiu retido e continua sem canal dos AGENTs, broker, agendas e execução de mudanças até reiniciar.</p>
            <dl v-if="hold.data.summary" class="v4-stats">
              <template v-for="item in REVOKED_LABELS" :key="item.key">
                <div v-if="hold.data.summary[item.key] !== null"><dt>{{ item.label }}</dt><dd class="mono">{{ hold.data.summary[item.key] }}</dd></div>
              </template>
            </dl>
          </template>
        </template>
      </section>

      <section class="panel" aria-labelledby="backup-title">
        <div>
          <h2 id="backup-title" class="panel-title">Backup e restauração</h2>
          <p class="panel-desc">Não há criar nem restaurar pacote nesta tela nem na API.</p>
        </div>
        <p class="notice" role="note">Essas operações precisam do papel privilegiado do banco, de <span class="mono">pg_dump</span>/<span class="mono">pg_restore</span> e do diretório de artefatos, que o serviço nunca recebe. Rode-as no console do host do SERVER, com <span class="mono">tarantula-server backup</span> (<span class="mono">create</span>, <span class="mono">verify</span>, <span class="mono">restore</span>, <span class="mono">check</span>); o procedimento está em <span class="mono">docs/operacao/backup-restauracao.md</span>. Depois de restaurar, volte aqui para conferir e liberar a cerca.</p>
      </section>
    </template>

    <ModalDialog v-if="toggleOpen" :title="target ? 'Ligar o modo manutenção' : 'Desligar o modo manutenção'" :subtitle="target ? 'O SERVER recusa toda escrita até você desligá-lo.' : 'As escritas voltam a ser aceitas.'" @close="toggleOpen = false">
      <form @submit.prevent="submitToggle">
        <div class="dlg-body">
          <p class="wide">{{ target
            ? 'Ligado, o SERVER responde 503 com Retry-After a toda requisição que não seja leitura. Só entrar, sair e desligar a manutenção passam; o trabalho que o SERVER já aceitou não é cancelado.'
            : 'Desligado, o SERVER volta a aceitar escritas. A mudança fica na auditoria com a sua conta.' }}</p>
          <div class="field">
            <label :for="`${id}-tword`">Digite {{ word }} para confirmar</label>
            <input :id="`${id}-tword`" v-model="toggleForm.confirmation" class="ui-input mono" autocomplete="off" autocapitalize="characters" spellcheck="false" required :aria-invalid="Boolean(toggleErrors.confirmation)" :aria-describedby="toggleErrors.confirmation ? `${id}-tword-error` : undefined">
            <FieldError :id="`${id}-tword-error`" :message="toggleErrors.confirmation" />
          </div>
          <div class="field">
            <label :for="`${id}-tproof`">{{ reauthLabel(factorOn, 'Código TOTP') }}</label>
            <ReauthInput :id="`${id}-tproof`" v-model="toggleForm.proof" :factor-on="factorOn" required :aria-invalid="Boolean(proofError)" :aria-describedby="proofError ? `${id}-tproof-error` : `${id}-tproof-hint`" />
            <p :id="`${id}-tproof-hint`" class="field-hint">{{ factorOn ? 'Um código novo: o SERVER o consome ao alterar.' : 'Com o segundo fator desligado a prova é a senha atual da sua conta.' }}</p>
            <FieldError :id="`${id}-tproof-error`" :message="proofError" />
          </div>
          <p v-if="toggleErrors.toggle" class="notice wide" data-tone="err" role="alert">{{ toggleErrors.toggle }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="toggleOpen = false">Cancelar</button>
            <button class="ui-btn ui-btn-lg" :class="target ? 'ui-btn-outline ui-btn-danger' : 'ui-btn-primary'" type="submit" :disabled="!toggleOk">{{ toggleForm.processing ? 'Alterando…' : target ? 'Ligar a manutenção' : 'Desligar a manutenção' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>

    <ModalDialog v-if="open" title="Liberar a cerca de restauração" subtitle="A liberação é irreversível." @close="open = false">
      <form @submit.prevent="submit">
        <div class="dlg-body">
          <p class="wide">Você vai liberar o banco restaurado<template v-if="hold.data?.backup_id"> do pacote <span class="mono">{{ hold.data.backup_id }}</span></template>. A liberação fica na auditoria com a sua observação e mantém a sua sessão; só se a tabela da cerca estava vazia ela revoga todas as sessões, inclusive a sua.</p>
          <div class="field wide">
            <label :for="`${id}-note`">Observação para a auditoria</label>
            <textarea :id="`${id}-note`" v-model="form.note" class="ui-input" rows="3" maxlength="500" required :aria-invalid="Boolean(noteError)" :aria-describedby="noteError ? `${id}-note-error` : `${id}-note-hint`"></textarea>
            <p :id="`${id}-note-hint`" class="field-hint">Uma linha, até 500 caracteres, sem quebras de linha. Diga o que você conferiu (por exemplo, o checklist de restauração e as mudanças canceladas).</p>
            <FieldError :id="`${id}-note-error`" :message="noteError" />
          </div>
          <div class="field">
            <label :for="`${id}-confirm`">Digite LIBERAR para confirmar</label>
            <input :id="`${id}-confirm`" v-model="form.confirmation" class="ui-input mono" autocomplete="off" autocapitalize="characters" spellcheck="false" required :aria-invalid="Boolean(errors.confirmation)" :aria-describedby="errors.confirmation ? `${id}-confirm-error` : undefined">
            <FieldError :id="`${id}-confirm-error`" :message="errors.confirmation" />
          </div>
          <div class="field">
            <label :for="`${id}-totp`">Código TOTP</label>
            <input :id="`${id}-totp`" v-model="form.totp_code" class="ui-input mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required :aria-invalid="Boolean(errors.totp_code)" :aria-describedby="errors.totp_code ? `${id}-totp-error` : `${id}-totp-hint`">
            <p :id="`${id}-totp-hint`" class="field-hint">Um código novo: o SERVER o consome ao liberar.</p>
            <FieldError :id="`${id}-totp-error`" :message="errors.totp_code" />
          </div>
          <p v-if="errors.release" class="notice wide" data-tone="err" role="alert">{{ errors.release }}</p>
        </div>
        <div class="dlg-foot">
          <span></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="open = false">Cancelar</button>
            <button class="ui-btn ui-btn-outline ui-btn-danger ui-btn-lg" type="submit" :disabled="!ready">{{ form.processing ? 'Liberando…' : 'Liberar a cerca' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </SettingsLayout>
</template>
