// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts.)
// W3-T20: exportação Git e finalidade do perfil de credencial. Só a lógica de apresentação que as telas usam para decidir (o SERVER
// decide cada regra de verdade; estes testes quebram se a tela passar a decidir errado ou a esconder uma falha).
import assert from 'node:assert/strict';
import test from 'node:test';
import { gitProfilesFor, purposeOf, typesFor } from '../../resources/js/lib/credentials.ts';
import { changedFields, createBody, errorMessage, lagText, runSummary, shortCommit, testSummary, urlScheme } from '../../resources/js/lib/gitExport.ts';

const DEST = {
  id: 'd1', name: 'configs', enabled: true, url: 'ssh://git@git.example.net/netops/configs.git', branch: 'main', base_dir: '', author_name: 'Tarântula',
  author_email: 'a@example.net', revision: 3, credential_id: 'cred-g', ssh_host_key: null, ssh_host_key_fingerprint: 'SHA256:x', export_since_unix_seconds: 1, status: {},
};
const draft = (over = {}) => ({ name: 'configs', url: DEST.url, branch: 'main', base_dir: '', author_name: 'Tarântula', author_email: 'a@example.net', credential_id: 'cred-g', ssh_host_key: '', ...over });

test('o esquema da URL só reconhece ssh e https; o resto fica sem esquema', () => {
  assert.equal(urlScheme('ssh://git@h/r.git'), 'ssh');
  assert.equal(urlScheme('  HTTPS://h/r.git'), 'https');
  for (const url of ['http://h/r', 'git://h/r', 'git@h:r.git', 'file:///x', '']) assert.equal(urlScheme(url), '');
});

test('editar envia só o que mudou, aparado; sem mudança não envia nada', () => {
  assert.deepEqual(changedFields(DEST, draft()), {});
  assert.deepEqual(changedFields(DEST, draft({ branch: ' release ', author_name: 'Outro' })), { branch: 'release', author_name: 'Outro' });
});

test('diretório-base vazio é a raiz e conta como mudança; a credencial só vai se trocou', () => {
  assert.deepEqual(changedFields({ ...DEST, base_dir: 'cfg' }, draft({ base_dir: '' })), { base_dir: '' });
  assert.deepEqual(changedFields(DEST, draft({ credential_id: 'cred-h' })), { credential_id: 'cred-h' });
  assert.deepEqual(changedFields(DEST, draft({ credential_id: '' })), {}); // sem escolha não se apaga a credencial
});

test('a chave do host só vai quando digitada de novo e só para ssh://', () => {
  assert.deepEqual(changedFields(DEST, draft({ ssh_host_key: ' ssh-ed25519 AAAA ' })), { ssh_host_key: 'ssh-ed25519 AAAA' });
  assert.deepEqual(changedFields(DEST, draft()), {}); // a chave atual nunca é reenviada
  assert.deepEqual(changedFields(DEST, draft({ url: 'https://h/r.git', ssh_host_key: 'ssh-ed25519 AAAA' })), { url: 'https://h/r.git' });
});

test('a criação leva todos os campos aparados e a chave do host só em ssh://', () => {
  const ssh = createBody(draft({ name: ' repo ', ssh_host_key: ' ssh-ed25519 AAAA ' }));
  assert.deepEqual(Object.keys(ssh).sort(), ['author_email', 'author_name', 'base_dir', 'branch', 'credential_id', 'name', 'ssh_host_key', 'url']);
  assert.equal(ssh.name, 'repo');
  assert.equal(ssh.ssh_host_key, 'ssh-ed25519 AAAA');
  const https = createBody(draft({ url: 'https://h/r.git', ssh_host_key: 'ssh-ed25519 AAAA' }));
  assert.equal('ssh_host_key' in https, false);
});

test('um código desconhecido nunca some: aparece com o código; sem código diz que não há', () => {
  assert.match(errorMessage('diverged'), /reescrito/);
  assert.match(errorMessage('codigo_novo'), /codigo_novo/);
  assert.match(errorMessage(null), /Sem código/);
});

test('execução que falhou nunca se apresenta como sucesso e a divergência é dita', () => {
  const failed = runSummary({ destination_id: 'd', result: 'failed', queued: 1, exported: 0, unchanged: 0, refused: 0, error_code: 'diverged', diverged: true });
  assert.equal(failed.tone, 'err');
  assert.match(failed.text, /falhou/);
  assert.match(failed.text, /divergência/);
  assert.equal(runSummary({ destination_id: 'd', result: 'done', queued: 2, exported: 2, unchanged: 0, refused: 0, error_code: null, diverged: false }).tone, 'ok');
  assert.equal(runSummary({ destination_id: 'd', result: 'done', queued: 2, exported: 1, unchanged: 0, refused: 1, error_code: null, diverged: false }).tone, 'warn');
  assert.equal(runSummary({ destination_id: 'd', result: 'idle', queued: 0, exported: 0, unchanged: 0, refused: 0, error_code: null, diverged: false }).tone, 'neutral');
});

test('o teste de conexão diferencia falha, ramo ausente e sucesso', () => {
  assert.equal(testSummary({ destination_id: 'd', ok: false, error_code: 'remote_unreachable', branch_exists: null }).tone, 'err');
  assert.equal(testSummary({ destination_id: 'd', ok: true, error_code: null, branch_exists: false }).tone, 'warn');
  assert.equal(testSummary({ destination_id: 'd', ok: true, error_code: null, branch_exists: true }).tone, 'ok');
});

test('atraso e commit curtos, sem inventar valor', () => {
  assert.equal(lagText(null), 'nada aguardando');
  assert.equal(lagText(90), '90 s');
  assert.equal(lagText(3600), '60 min');
  assert.equal(lagText(3 * 3600), '3 h');
  assert.equal(lagText(3 * 86400), '3 dias');
  assert.equal(shortCommit('a1b2c3d4e5f60718'), 'a1b2c3d4e5');
  assert.equal(shortCommit(null), '—');
});

// ---------------------------------------------------------------- finalidade do perfil

test('a finalidade sem valor (SERVER antigo) vale como de dispositivo', () => {
  assert.equal(purposeOf({}), 'asset');
  assert.equal(purposeOf({ purpose: 'asset' }), 'asset');
  assert.equal(purposeOf({ purpose: 'git_export' }), 'git_export');
});

test('os tipos de um perfil de exportação Git são só chave SSH, token e usuário e senha', () => {
  assert.deepEqual(typesFor('git_export'), ['ssh_key', 'https_token', 'https_basic']);
  assert.equal(typesFor('asset').length, 7);
  assert.ok(typesFor('asset').includes('snmp_v3'));
});

test('o destino só oferece perfis de exportação Git ativos e do tipo que serve ao endereço', () => {
  const list = [
    { id: 'k', type: 'ssh_key', purpose: 'git_export', state: 'active' },
    { id: 't', type: 'https_token', purpose: 'git_export', state: 'active' },
    { id: 'b', type: 'https_basic', purpose: 'git_export', state: 'active' },
    { id: 'old', type: 'ssh_key', purpose: 'git_export', state: 'expired' },
    { id: 'dev', type: 'ssh_key', purpose: 'asset', state: 'active' },
    { id: 'semfinalidade', type: 'ssh_key', state: 'active' },
  ];
  assert.deepEqual(gitProfilesFor(list, 'ssh').map((p) => p.id), ['k']);
  assert.deepEqual(gitProfilesFor(list, 'https').map((p) => p.id), ['t', 'b']);
  assert.deepEqual(gitProfilesFor(list, '').map((p) => p.id), ['k', 't', 'b']);
});
