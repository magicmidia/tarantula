// Executa com: node --test tests/js
// 05-T10: editor de sub-redes. Vetores conhecidos (RFC 4632 para CIDR; RFC 3021 para /31), normalização, divisão e entradas inválidas tratadas.
import assert from 'node:assert/strict';
import test from 'node:test';
import { MAX_LISTED, describe, split, summaryText } from '../../resources/js/lib/subnet.ts';

const ok = (text) => { const r = describe(text); assert.equal(r.ok, true, text); return r; };

test('RFC 4632: vetores de /0, /8, /16, /24, /30', () => {
  const zero = ok('0.0.0.0/0');
  assert.deepEqual([zero.mask, zero.wildcard, zero.network, zero.broadcast, zero.total, zero.usable], ['0.0.0.0', '255.255.255.255', '0.0.0.0', '255.255.255.255', 4294967296, 4294967294]);
  const eight = ok('10.0.0.0/8');
  assert.deepEqual([eight.mask, eight.broadcast, eight.first, eight.last, eight.usable], ['255.0.0.0', '10.255.255.255', '10.0.0.1', '10.255.255.254', 16777214]);
  const sixteen = ok('172.16.0.0/16');
  assert.deepEqual([sixteen.mask, sixteen.wildcard, sixteen.broadcast, sixteen.usable], ['255.255.0.0', '0.0.255.255', '172.16.255.255', 65534]);
  const c = ok('192.168.1.0/24');
  assert.deepEqual([c.mask, c.wildcard, c.first, c.last, c.broadcast, c.total, c.usable], ['255.255.255.0', '0.0.0.255', '192.168.1.1', '192.168.1.254', '192.168.1.255', 256, 254]);
  const thirty = ok('10.0.0.4/30');
  assert.deepEqual([thirty.first, thirty.last, thirty.broadcast, thirty.usable, thirty.mask], ['10.0.0.5', '10.0.0.6', '10.0.0.7', 2, '255.255.255.252']);
});

test('RFC 3021: /31 tem dois endereços utilizáveis; /32 tem um', () => {
  const p2p = ok('10.0.0.2/31');
  assert.deepEqual([p2p.usable, p2p.first, p2p.last, p2p.network, p2p.broadcast], [2, '10.0.0.2', '10.0.0.3', '10.0.0.2', '10.0.0.3']);
  const host = ok('10.0.0.9/32');
  assert.deepEqual([host.usable, host.first, host.last, host.total, host.mask], [1, '10.0.0.9', '10.0.0.9', 1, '255.255.255.255']);
});

test('rede não alinhada é normalizada para a rede (e marcada)', () => {
  const r = ok('10.20.3.7/24');
  assert.equal(r.network, '10.20.3.0');
  assert.equal(r.cidr, '10.20.3.0/24');
  assert.equal(r.normalized, true);
  assert.equal(ok('10.20.3.0/24').normalized, false);
});

test('aritmética sem sinal: endereços acima de 127.x.x.x não viram negativos', () => {
  const r = ok('200.100.50.25/20');
  assert.deepEqual([r.network, r.broadcast, r.mask], ['200.100.48.0', '200.100.63.255', '255.255.240.0']);
  assert.equal(ok('255.255.255.255/32').network, '255.255.255.255');
  assert.equal(ok('128.0.0.0/1').broadcast, '255.255.255.255');
});

test('divisão: +1, +2 e +3 bits cobrem a rede inteira, sem sobreposição, em ordem', () => {
  for (const bits of [1, 2, 3]) {
    const parts = split('10.20.3.0/24', bits);
    assert.equal(parts.length, 2 ** bits);
    assert.equal(parts[0].network, '10.20.3.0');
    assert.equal(parts.at(-1).broadcast, '10.20.3.255');
    parts.slice(1).forEach((p, i) => assert.equal(Number(p.network.split('.')[3]), Number(parts[i].broadcast.split('.')[3]) + 1, 'contíguas'));
    assert.ok(parts.every((p) => p.cidr.endsWith(`/${24 + bits}`)));
  }
  assert.deepEqual(split('10.20.3.0/24', 1).map((p) => p.cidr), ['10.20.3.0/25', '10.20.3.128/25']);
});

test('divisão: limite em /32 e acima do teto da lista', () => {
  assert.equal(split('10.0.0.0/30', 2).length, 4);
  assert.deepEqual(split('10.0.0.0/30', 3), { ok: false, error: 'Não dá para dividir 10.0.0.0/30 em +3 bits: o prefixo passaria de /32.' });
  assert.equal(split('10.0.0.0/32', 1).ok, false);
  assert.equal(split('10.0.0.0/24', 0).ok, false);
  assert.equal(split('10.0.0.0/24', 1.5).ok, false);
  const huge = split('0.0.0.0/0', 20);
  assert.equal(huge.ok, false);
  assert.ok(2 ** 12 === MAX_LISTED && split('0.0.0.0/0', 12).length === MAX_LISTED);
});

test('divisão de rede não alinhada parte da rede normalizada', () => {
  assert.equal(split('10.20.3.7/24', 1)[0].cidr, '10.20.3.0/25');
});

test('entradas inválidas: erro tratado, nunca exceção', () => {
  for (const bad of ['256.0.0.0/8', '10.0.0.0/33', '10.0.0.0', '', '   ', 'texto', '10.0.0/24', '10.0.0.0.0/24', '10.0.0.-1/8', '1e1.0.0.0/8', '10.0.0.0/-1', '10.0.0.0/ 8', '010.0.0.0/8', '0x0a.0.0.0/8', '10.0.0.0/08x', '2001:db8::/32', '::1/128', '10.0.0.0//8']) {
    const r = describe(bad);
    assert.equal(r.ok, false, `deveria recusar: ${JSON.stringify(bad)}`);
    assert.equal(typeof r.error, 'string');
    assert.equal(split(bad, 1).ok, false);
  }
  assert.match(describe('2001:db8::/32').error, /IPv6/);
});

test('resumo copiável traz rede, máscara e faixa utilizável', () => {
  const text = summaryText(ok('10.20.3.0/24'));
  for (const piece of ['10.20.3.0/24', '255.255.255.0', '0.0.0.255', '10.20.3.1', '10.20.3.254', '10.20.3.255', '254']) assert.ok(text.includes(piece), piece);
});
