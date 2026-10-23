// Executa com: node --test tests/js   (Node 24 remove os tipos do .ts; sem dependências nem navegador.)
import assert from 'node:assert/strict';
import test from 'node:test';
import { assignableRoles, grantableCapabilities, permissionLabel, roleName } from '../../resources/js/lib/accessCatalog.ts';
import { isChangeable, proposedValidUntil, scopeLabel, scopeSummary } from '../../resources/js/lib/accessGrants.ts';
import { formatDuration, formatUnix, fromLocalInput, toLocalInput } from '../../resources/js/lib/accessTime.ts';

const roles = [
  { id: 'r-global', name: 'Global X', description: '', scope: 'installation', assignable: false, permissions: [
    { id: 'cap.a', label: 'Capacidade A', access: 'allowed', audited: true },
    { id: 'cap.run', label: 'Executar Y', access: 'allowed', audited: true },
  ] },
  { id: 'r-op', name: 'Operador X', description: '', scope: 'organization', assignable: true, permissions: [
    { id: 'cap.run', label: 'Executar Y', access: 'grant_required', audited: false },
    { id: 'cap.term', label: 'Terminal Z', access: 'grant_required', audited: false },
  ] },
  { id: 'r-read', name: 'Leitor X', description: '', scope: 'organization', assignable: true, permissions: [
    { id: 'cap.a', label: 'Capacidade A', access: 'allowed', audited: false },
  ] },
];

test('papéis, atribuíveis e rótulos vêm do catálogo; id desconhecido aparece como veio', () => {
  assert.equal(roleName(roles, 'r-op'), 'Operador X');
  assert.equal(roleName(roles, 'desconhecido'), 'desconhecido');
  assert.deepEqual(assignableRoles(roles).map((role) => role.id), ['r-op', 'r-read']);
  assert.equal(permissionLabel(roles, 'cap.term'), 'Terminal Z');
  assert.equal(permissionLabel(roles, 'cap.zzz'), 'cap.zzz');
});

test('capacidades concedíveis: só as que exigem concessão, sem repetir', () => {
  assert.deepEqual(grantableCapabilities(roles).map((permission) => permission.id), ['cap.run', 'cap.term']);
  assert.deepEqual(grantableCapabilities([]), []);
});

test('validade proposta nunca passa do teto efetivo; sem limite não há proposta', () => {
  const limit = { capability: 'cap.run', installation_max_seconds: 7776000, organization_max_seconds: 3600, effective_max_seconds: 3600, default_seconds: 2592000 };
  assert.equal(proposedValidUntil(limit, 1000), 1000 + 3600);
  assert.equal(proposedValidUntil({ ...limit, effective_max_seconds: 7776000, default_seconds: 28800 }, 1000), 1000 + 28800);
  assert.equal(proposedValidUntil(undefined, 1000), null);
});

test('só concessão agendada ou ativa pode ser ajustada ou revogada', () => {
  assert.deepEqual(['scheduled', 'active', 'expired', 'revoked'].map((state) => isChangeable({ state })), [true, true, false, false]);
});

test('escopo usa o nome quando a lista o traz e o id quando não', () => {
  const sites = [{ id: 's1', name: 'Matriz' }];
  assert.equal(scopeLabel({ kind: 'organization' }, sites, []), 'Toda a organização');
  assert.equal(scopeLabel({ kind: 'site', site_id: 's1' }, sites, []), 'Site Matriz');
  assert.equal(scopeLabel({ kind: 'site', site_id: 's9' }, sites, []), 'Site s9');
  assert.equal(scopeLabel({ kind: 'tag', tag: 'lab' }, sites, []), 'Tag lab');
  assert.equal(scopeLabel({ kind: 'asset', asset_id: 'a1' }, sites, [{ id: 'a1', name: 'sw-lab' }]), 'Ativo sw-lab');
  assert.equal(scopeLabel({ kind: 'asset', asset_id: 'a2' }, sites, []), 'Ativo a2');
});

test('escopo resumido não inventa nome de site nem de ativo', () => {
  assert.equal(scopeSummary({ kind: 'organization' }), 'Toda a organização');
  assert.equal(scopeSummary({ kind: 'site', site_id: 's1' }), 'Um site da organização');
  assert.equal(scopeSummary({ kind: 'tag', tag: 'lab' }), 'Tag lab');
  assert.equal(scopeSummary({ kind: 'asset', asset_id: 'a1' }), 'Um ativo da organização');
});

test('duração usa a maior unidade exata', () => {
  assert.equal(formatDuration(7776000), '90 dias');
  assert.equal(formatDuration(86400), '1 dia');
  assert.equal(formatDuration(28800), '8 horas');
  assert.equal(formatDuration(5400), '90 minutos');
  assert.equal(formatDuration(75), '75 s');
});

test('campo de data local converte para segundos Unix e volta; texto inválido é null', () => {
  const seconds = 1_800_000_000;
  assert.equal(fromLocalInput(toLocalInput(seconds)), seconds - (seconds % 60));
  assert.equal(fromLocalInput(''), null);
  assert.equal(fromLocalInput('amanhã'), null);
});

test('data ausente usa o texto de quem chama, nunca uma data inventada', () => {
  assert.equal(formatUnix(null, 'Nunca'), 'Nunca');
  assert.equal(formatUnix(undefined), '—');
  assert.match(formatUnix(1_800_000_000), /\d/);
});
