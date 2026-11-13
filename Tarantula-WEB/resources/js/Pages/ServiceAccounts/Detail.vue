<script setup lang="ts">
import { computed } from 'vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { permissionLabel, roleName, type RoleCatalog } from '../../lib/accessCatalog';
import { ACCOUNT_STATE, TOKEN_STATE, type Account, type Page, type ServiceToken } from '../../lib/serviceAccounts';

// Uma conta: metadados, escopos e tokens (só metadados: o valor de um token nunca é listado). As ações abrem os diálogos do pai.
const props = defineProps<{ account: Account; tokens: Page<ServiceToken>; roles: RoleCatalog }>();
const emit = defineEmits<{ action: [kind: 'issue' | 'adopt' | 'narrow' | 'revoke-account' | 'revoke-token', token?: ServiceToken] }>();
const live = computed(() => props.account.state !== 'revoked');
const when = (seconds: number | null) => (seconds === null ? '—' : formatUnix(seconds));
</script>

<template>
  <section class="panel" aria-labelledby="sa-detail-title">
    <div class="panel-actions">
      <div>
        <h2 id="sa-detail-title" class="panel-title">{{ account.name }} <StatusPill v-bind="ACCOUNT_STATE[account.state]" /></h2>
        <p class="panel-desc">{{ account.description || 'Sem descrição.' }}</p>
      </div>
      <div v-if="live" class="toolbar">
        <button class="ui-btn ui-btn-primary" type="button" @click="emit('action', 'issue')">Emitir token</button>
        <button class="ui-btn ui-btn-outline" type="button" @click="emit('action', 'narrow')">Reduzir escopos</button>
        <button class="ui-btn ui-btn-outline" type="button" @click="emit('action', 'adopt')">Adotar</button>
        <button class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="emit('action', 'revoke-account')">Revogar conta</button>
      </div>
    </div>

    <p v-if="account.state === 'dormant'" class="notice" data-tone="warn" role="status">O dono da conta não administra mais a organização: todos os tokens são recusados até o mesmo dono voltar ou outra pessoa administradora adotar a conta (isso revoga os tokens atuais).</p>
    <p v-else-if="account.state === 'revoked'" class="notice" data-tone="err" role="status">Conta revogada em {{ when(account.revoked_at_unix_seconds) }}. A revogação é definitiva e todos os tokens dela foram revogados.</p>

    <dl class="w2-dl">
      <div><dt>Papel</dt><dd>{{ roleName(roles.data, account.role) }}</dd></div>
      <div><dt>Dono</dt><dd>{{ account.owner.username ?? account.owner.id }}</dd></div>
      <div><dt>Tokens ativos</dt><dd>{{ account.active_tokens }}</dd></div>
      <div><dt>Criada</dt><dd>{{ when(account.created_at_unix_seconds) }}</dd></div>
      <div class="wide">
        <dt>Escopos ({{ account.scopes.length }})</dt>
        <dd><template v-for="scope in account.scopes" :key="scope"><span class="pill" data-tone="neutral" :title="scope">{{ permissionLabel(roles.data, scope) }}</span>{{ ' ' }}</template></dd>
      </div>
    </dl>

    <div>
      <h3 class="panel-title">Tokens</h3>
      <p class="panel-desc">Só metadados. O valor aparece uma única vez, na emissão: se for perdido, revogue o token e emita outro.</p>
    </div>
    <div v-if="tokens.state !== 'ready'" class="state state-error" role="alert">
      <strong>{{ tokens.state === 'forbidden' ? 'Sem permissão para ver os tokens' : 'Não foi possível consultar os tokens' }}</strong>
      <span>{{ tokens.state === 'forbidden' ? 'O SERVER não liberou esta lista para a sua conta.' : 'O SERVER não respondeu. Nada foi alterado.' }}</span>
    </div>
    <div v-else-if="tokens.data.length === 0" class="state">
      <strong>Nenhum token emitido</strong>
      <span>{{ live ? 'Use “Emitir token” para gerar o primeiro. O valor aparece uma única vez.' : 'Esta conta foi revogada sem tokens.' }}</span>
    </div>
    <div v-else class="grid-table grant-grid" role="table" aria-label="Tokens da conta">
      <div class="row row-head" role="row">
        <span role="columnheader">Token</span><span role="columnheader">Estado</span><span role="columnheader">Criado</span><span role="columnheader">Expira · último uso</span><span role="columnheader"><span class="sr-only">Ações</span></span>
      </div>
      <div v-for="token in tokens.data" :key="token.id" class="row" role="row">
        <span role="cell"><span class="mono">…{{ token.hint }}</span><span class="field-hint">{{ ' · ' }}{{ token.label || 'Sem rótulo' }}</span></span>
        <span role="cell"><StatusPill v-bind="TOKEN_STATE[token.state]" /></span>
        <span role="cell"><span class="only-mobile">Criado </span>{{ when(token.created_at_unix_seconds) }}</span>
        <span role="cell"><span class="only-mobile">Expira </span>{{ when(token.expires_at_unix_seconds) }}<span class="field-hint"> · {{ token.last_used_at_unix_seconds === null ? 'nunca usado' : when(token.last_used_at_unix_seconds) }}</span></span>
        <span class="c-action" role="cell"><button v-if="token.state === 'active'" class="ui-btn ui-btn-outline ui-btn-danger" type="button" @click="emit('action', 'revoke-token', token)">Revogar</button></span>
      </div>
    </div>
    <p v-if="tokens.state === 'ready' && tokens.nextCursor" class="field-hint">Há mais tokens antigos; esta tela mostra os 50 mais recentes.</p>
  </section>
</template>
