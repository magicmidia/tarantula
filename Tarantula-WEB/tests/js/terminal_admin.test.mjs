// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T7/T9 (WEB-T9b): telas de administração do terminal. Provas: o que a mudança LIGA (TOTP e confirmação), só o que mudou vai ao SERVER, os textos
// fixos da declaração ("leitura declarada pelo administrador"), cada erro do SERVER com seu texto, o bloqueio de perfis, e a varredura do código atrás
// de TOTP guardado, HTML dinâmico e leitura/escrita fora do contrato.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  adminFieldError, adminProblemText, blockedReason, DECLARATION_LABEL, DECLARATION_NOTICE, declarationMayBeStale, declaredAtText, durationText, secondsError, settingsBody, totpValid, turnsOn,
} from '../../resources/js/lib/terminal/admin.ts';

const read = (path) => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');
const off = { telnet_enabled: false, recording_enabled: false, idle_seconds: 600, max_seconds: 14400, revision: 3, recording_available: true };

// ---------------------------------------------------------------- o que a mudança liga

test('só LIGAR exige confirmação e TOTP: desligar e mudar prazo não; ligar os dois lista os dois', () => {
  assert.deepEqual(turnsOn(off, { telnet_enabled: true, recording_enabled: false }), ['telnet']);
  assert.deepEqual(turnsOn(off, { telnet_enabled: false, recording_enabled: true }), ['recording']);
  assert.deepEqual(turnsOn(off, { telnet_enabled: true, recording_enabled: true }), ['telnet', 'recording']);
  const on = { ...off, telnet_enabled: true, recording_enabled: true };
  assert.deepEqual(turnsOn(on, { telnet_enabled: false, recording_enabled: false }), [], 'desligar não pede TOTP');
  assert.deepEqual(turnsOn(on, { telnet_enabled: true, recording_enabled: true }), [], 'continuar ligado não é ligar de novo');
});

test('só o que mudou vai ao SERVER, e o TOTP só quando algo liga', () => {
  assert.deepEqual(settingsBody(off, { telnet_enabled: true, recording_enabled: false, idle_seconds: 600, max_seconds: 14400 }, '123456'), { telnet_enabled: true, totp_code: '123456' });
  assert.deepEqual(settingsBody(off, { telnet_enabled: false, recording_enabled: false, idle_seconds: 300, max_seconds: 14400 }, '123456'), { idle_seconds: 300 }, 'prazo menor: sem TOTP');
  const on = { ...off, telnet_enabled: true };
  assert.deepEqual(settingsBody(on, { telnet_enabled: false, recording_enabled: false, idle_seconds: 600, max_seconds: 14400 }, '123456'), { telnet_enabled: false }, 'desligar: sem TOTP');
  assert.deepEqual(settingsBody(off, { telnet_enabled: false, recording_enabled: false, idle_seconds: 600, max_seconds: 14400 }, '123456'), {}, 'nada mudou: nada a enviar');
});

test('prazos em minutos: dentro dos limites do SERVER passa (nos extremos também), fora ou fracionário não', () => {
  assert.equal(secondsError('x', 1, { min: 60, max: 600 }), null);
  assert.equal(secondsError('x', 10, { min: 60, max: 600 }), null);
  assert.match(secondsError('Inatividade', 0, { min: 60, max: 600 }), /de 1 a 10 minutos/);
  assert.match(secondsError('Inatividade', 11, { min: 60, max: 600 }), /de 1 a 10 minutos/);
  assert.equal(secondsError('Duração', 240, { min: 300, max: 14400 }), null);
  assert.match(secondsError('Duração', 241, { min: 300, max: 14400 }), /5 a 240/);
  assert.match(secondsError('x', 2.5, { min: 60, max: 600 }), /inteiro/);
  assert.match(secondsError('x', Number.NaN, { min: 60, max: 600 }), /inteiro/);
  assert.equal(durationText(600), '10 min');
  assert.equal(durationText(14400), '4 h');
});

test('TOTP: exatamente 6 dígitos', () => {
  for (const ok of ['000000', '482915']) assert.equal(totpValid(ok), true, ok);
  for (const bad of ['', '12345', '1234567', '12ab56', ' 12345', '12345 ']) assert.equal(totpValid(bad), false, JSON.stringify(bad));
});

// ---------------------------------------------------------------- textos fixos e erros

test('o rótulo e o aviso da declaração dizem "declarada pelo administrador" e que o SERVER NÃO verifica (nunca "verificada")', () => {
  assert.equal(DECLARATION_LABEL, 'leitura declarada pelo administrador');
  assert.match(DECLARATION_NOTICE, /Leitura declarada pelo administrador: o SERVER não verifica o privilégio no equipamento/);
  assert.doesNotMatch(`${DECLARATION_LABEL} ${DECLARATION_NOTICE}`, /verificad[ao] (como|que)|somente leitura verificada/i);
});

test('cada erro do SERVER da administração do terminal tem texto próprio e nunca devolve "não foi feito" quando é incerto', () => {
  const refused = (code, status = 409) => ({ ok: false, state: 'refused', status, code });
  assert.match(adminProblemText(refused('credential_not_disjoint')), /já é usado em coleta\/escrita de algum ativo da organização/);
  assert.match(adminProblemText(refused('credential_not_disjoint')), /Crie um perfil dedicado de leitura/);
  assert.match(adminProblemText(refused('credential_not_disjoint')), /Nada foi declarado/);
  for (const code of ['terminal_no_read_credential', 'no_read_credential']) assert.match(adminProblemText(refused(code)), /perfil mudou/);
  assert.match(adminProblemText(refused('recording_unavailable', 503)), /não tem a chave de gravação/);
  assert.match(adminProblemText(refused('reauthentication_failed', 403)), /código do autenticador não foi aceito/);
  assert.match(adminProblemText(refused('reauthentication_locked', 429)), /bloqueada/);
  assert.match(adminProblemText({ ok: false, state: 'refused', status: 412, code: null }), /Outra pessoa alterou/);
  assert.match(adminProblemText({ ok: false, state: 'uncertain' }), /pode ter aplicado/);
  assert.doesNotMatch(adminProblemText({ ok: false, state: 'uncertain' }), /não foi (feito|alterado)/i);
  // Controle: um código que não é do terminal cai no texto comum, com o próprio código visível.
  assert.match(adminProblemText({ ok: false, state: 'refused', status: 409, code: 'algo_novo' }), /algo_novo/);
});

test('erro de campo do 400: prazo, TOTP e lista de perfis têm texto; campo sem erro dá null', () => {
  const failure = (errors) => ({ ok: false, state: 'refused', status: 400, code: 'invalid_request', errors });
  assert.match(adminFieldError('idle_seconds', failure({ idle_seconds: 'out_of_range' })), /só pode ser reduzido/);
  assert.match(adminFieldError('totp_code', failure({ totp_code: 'invalid_format' })), /6 dígitos/);
  assert.match(adminFieldError('credential_ids', failure({ credential_ids: 'not_allowed' })), /não serve como credencial de leitura/);
  assert.equal(adminFieldError('totp_code', failure({ idle_seconds: 'out_of_range' })), null);
  assert.equal(adminFieldError('totp_code', { ok: false, state: 'uncertain' }), null);
});

test('"a declaração pode ter vencido" só quando há declarações E o SERVER diz que não há leitura utilizável (nunca como fato)', () => {
  const ready = (n) => ({ state: 'ready', data: Array.from({ length: n }, (_, i) => ({ credential_id: `c${i}` })), revision: 2 });
  assert.equal(declarationMayBeStale(ready(1), 'no_read_credential'), true);
  assert.equal(declarationMayBeStale(ready(0), 'no_read_credential'), false, 'sem declarações é só "não há credencial"');
  assert.equal(declarationMayBeStale(ready(1), null), false, 'a leitura está disponível: nada vencido');
  assert.equal(declarationMayBeStale(ready(1), 'agent_offline'), false);
  assert.equal(declarationMayBeStale({ state: 'forbidden', data: [], revision: null }, 'no_read_credential'), false);
});

test('perfis: no máximo 2, nunca o da coleta do ativo nem o vencido; o que já está marcado pode ser desmarcado', () => {
  const p = (id, over = {}) => ({ id, name: id, type: 'ssh_password', username: 'u', expired: false, in_collection: false, ...over });
  assert.equal(blockedReason(p('a'), []), null);
  assert.match(blockedReason(p('a', { in_collection: true }), []), /coleta\/escrita deste dispositivo.*mesmo perfil nas duas listas/);
  assert.equal(blockedReason(p('a', { in_collection: null }), []), null, 'coleta desconhecida: o SERVER decide');
  assert.match(blockedReason(p('a', { expired: true }), []), /vencido/);
  assert.match(blockedReason(p('c'), ['a', 'b']), /No máximo 2/);
  assert.equal(blockedReason(p('a'), ['a', 'b']), null, 'um dos dois marcados continua desmarcável');
});

test('a data da declaração é mostrada no fuso local, curta', () => {
  assert.match(declaredAtText(1760000000, 'pt-BR'), /\d{2}\/\d{2}\/\d{4}/);
});

// ---------------------------------------------------------------- varredura do código das telas

const SCREENS = ['resources/js/Pages/Settings/Terminal.vue', 'resources/js/Components/Assets/TerminalReadCredentials.vue'];

test('o TOTP nunca vai a URL, armazenamento ou log, é limpo do campo ANTES do envio, e as telas não têm HTML dinâmico', () => {
  for (const file of SCREENS) {
    const source = read(file);
    assert.doesNotMatch(source, /localStorage|sessionStorage|indexedDB|document\.cookie|console\./, `${file}: armazenamento ou log`);
    assert.doesNotMatch(source, /v-html|innerHTML|insertAdjacentHTML/, `${file}: HTML dinâmico`);
    assert.doesNotMatch(source, /totp[^\n]*(encodeURIComponent|query\(|URLSearchParams|\?totp)/i, `${file}: TOTP em URL`);
    assert.match(source, /const code = totp\.value;\s*\n\s*totp\.value = '';/, `${file}: o campo precisa ser limpo antes do envio`);
    assert.match(source, /<ReauthInput /, `${file}: o campo da prova é o componente que serve ao código e à senha`);
    assert.match(source, /mutate</, `${file}: a mutação usa a chave de idempotência derivada do conteúdo`);
  }
});

test('o painel de leitura só diz "declarada", nunca "verificada", e some quando o SERVER nega (papel é UX, a decisão é do SERVER)', () => {
  const panel = read('resources/js/Components/Assets/TerminalReadCredentials.vue');
  assert.match(panel, /v-if="readCredentials\.state !== 'forbidden'"/);
  assert.match(panel, /DECLARATION_NOTICE/);
  assert.doesNotMatch(panel, /somente leitura verificada|leitura verificada/i);
  assert.match(panel, /declaration: true/);
  assert.match(panel, /precisa ser refeita com o código do autenticador|declare de novo/i, 'mudou o perfil: redeclarar com TOTP');
  assert.match(panel, /credential_not_disjoint/);
  const tab = read('resources/js/Components/Assets/AssetTerminalTab.vue');
  assert.match(tab, /<TerminalReadCredentials /);
  assert.doesNotMatch(tab, /ainda não existe na WEB/);
});

test('Configurações: o Telnet e a gravação começam desligados no texto, ligar confirma com o risco e o TOTP, e a seção "Terminal" está no menu', () => {
  const page = read('resources/js/Pages/Settings/Terminal.vue');
  assert.match(page, /Telnet e gravação vêm <strong>desligados<\/strong>/);
  assert.match(page, /Telnet não cifra\./);
  assert.match(page, /não é sanitizada/);
  assert.match(page, /\(turningOn\.value\.length > 0\) confirming\.value = true/);
  assert.match(page, /de 1 a 10 minutos|IDLE_RANGE/);
  // O AGENT recusa o Telnet no terminal: só dá para DESLIGAR quem já está ligado (ligar é impossível), com a dica.
  assert.match(page, /v-model="form\.telnet"[^>]*:disabled="!current\.telnet_enabled">/);
  assert.match(page, /Terminal por Telnet não disponível nesta versão/);
  const layout = read('resources/js/Components/SettingsLayout.vue');
  assert.match(layout, /key: 'terminal', label: 'Terminal'/);
  assert.match(layout, /\/settings\/terminal/);
});

test('DEC-139: sem segundo fator a prova do terminal é a senha atual, nunca o código, e só quando algo liga', () => {
  const next = { telnet_enabled: true, recording_enabled: false, idle_seconds: 600, max_seconds: 14400 };
  assert.deepEqual(settingsBody(off, next, 'minha senha', false), { telnet_enabled: true, current_password: 'minha senha' });
  assert.deepEqual(settingsBody(off, { ...next, telnet_enabled: false }, 'minha senha', false), {}, 'nada liga: nenhuma prova vai');
  assert.deepEqual(settingsBody(off, next, '123456'), { telnet_enabled: true, totp_code: '123456' }, 'controle: com o fator ligado continua o código');
  assert.match(adminFieldError('current_password', { ok: false, state: 'refused', status: 400, code: 'invalid_request', errors: { current_password: 'required' } }), /senha/);
});

// DEC-139 (07-T19b): toda tela de reconfirmação sensível pergunta a prova que serve à conta: o código com o fator ligado, a senha atual com ele desligado.
const REAUTH_SCREENS = [
  'resources/js/Components/Compliance/ChangeFlow.vue', 'resources/js/Components/Compliance/ChangeTracker.vue', 'resources/js/Pages/Compliance/Changes.vue',
  'resources/js/Components/Compliance/AutomationPanel.vue', 'resources/js/Pages/Settings/Terminal.vue', 'resources/js/Components/Assets/TerminalReadCredentials.vue',
];

test('as seis telas de reconfirmação oferecem o campo da prova pelo componente comum e levam o corpo certo', () => {
  for (const file of REAUTH_SCREENS) {
    const source = read(file);
    assert.match(source, /<ReauthInput /, file + ': sem o campo da prova (codigo ou senha atual)');
    assert.match(source, /useFactorOn\(\)/, file + ': nao sabe qual prova perguntar');
    assert.doesNotMatch(source, /v-model="(totp|code)" class="ui-input mono"/, file + ": campo de codigo solto, sem a senha para a conta sem fator");
  }
  const field = read('resources/js/Components/ReauthInput.vue');
  assert.match(field, /autocomplete="one-time-code"/);
  assert.match(field, /type="password" autocomplete="current-password"/);
  assert.doesNotMatch(read('resources/js/lib/json.ts') + field, /localStorage|sessionStorage|console\./);
  // A senha nunca entra na impressão digital da chave de idempotência.
  assert.match(read('resources/js/lib/json.ts'), /const \{ current_password: _password, \.\.\.content \} = body;\s*\n\s*const key = await idempotencyKey\(scope, content\);/);
});
