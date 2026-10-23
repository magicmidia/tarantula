// Controle do próprio instrumento (F5): par igual passa, par intencionalmente diferente falha. Não toca mockup nem WEB.
import { expect, test } from '@playwright/test';
import { compareValue, compareValues, measureAll, type Group } from './measure';

const ALL: Group[] = ['box', 'padding', 'margin', 'gap', 'border', 'font', 'text', 'color', 'bg', 'shadow', 'opacity', 'layout'];

const BASE = `
  <style>
    .a, .b { box-sizing: content-box; width: 120px; height: 30px; padding: 5px 10px; border: 1px solid #e1e6e3; border-radius: 10px;
      background: #eef8f5; color: #0c6b61; font: 600 12px Arial, sans-serif; letter-spacing: .04em; box-shadow: 0 1px 2px rgba(21,32,29,.06); display: flex; gap: 6px; }
    .eq .b { color: rgb(12, 107, 97); background: color-mix(in srgb, #eef8f5 100%, transparent); }
  </style>`;

test.describe('compareValue', () => {
  test('medidas: ±0,5 px passa, 0,6 px falha', () => {
    expect(compareValue('width', '100', '100.5').equal).toBe(true);
    expect(compareValue('width', '100', '100.6').equal).toBe(false);
    expect(compareValue('padding', '9 12 9 12', '9 12 9 12.4').equal).toBe(true);
    expect(compareValue('padding', '9 12 9 12', '9 13 9 12').diff).toBe('Δ1px');
  });
  test('fonte e cor: igualdade exata', () => {
    expect(compareValue('font-size', '13px', '13px').equal).toBe(true);
    expect(compareValue('font-size', '13px', '13.2px').equal).toBe(false);
    expect(compareValue('font-weight', '600', '700').equal).toBe(false);
    expect(compareValue('color', '#0e9f8e', '#0e9f8f').equal).toBe(false);
  });
  test('pilha de reserva da fonte é separada da troca de família', () => {
    expect(compareValue('font-family', 'Manrope, sans-serif', 'Manrope, system-ui, sans-serif').diff).toBe('reserva');
    expect(compareValue('font-family', 'Manrope, sans-serif', '"JetBrains Mono", monospace').diff).toBe('texto');
  });
  test('line-height "normal" não é igual a px', () => {
    expect(compareValue('line-height', 'normal', '18').equal).toBe(false);
    expect(compareValue('line-height', '19.5', '19.5').equal).toBe(true);
  });
});

test.describe('medição no navegador', () => {
  test('par igual (cor em rgb/hex/color-mix) passa em todas as propriedades', async ({ page }) => {
    await page.setContent(`${BASE}<div data-screen-label="T" class="eq"><div class="a">x</div><div class="b">x</div></div>`);
    const m = await measureAll(page, 'T', [{ id: 'a', sel: '.a', groups: ALL }, { id: 'b', sel: '.b', groups: ALL }]);
    const results = compareValues(m.a.values, m.b.values);
    expect(results.filter((r) => !r.equal)).toEqual([]);
    expect(results.length).toBeGreaterThan(20);
  });

  test('par com 1 px de padding, outra cor e outro peso falha exatamente nessas propriedades', async ({ page }) => {
    await page.setContent(`${BASE}<style>.b { padding-left: 11px; color: #0c6b62; font-weight: 700; }</style>
      <div data-screen-label="T"><div class="a">x</div><div class="b">x</div></div>`);
    const m = await measureAll(page, 'T', [{ id: 'a', sel: '.a', groups: ALL }, { id: 'b', sel: '.b', groups: ALL }]);
    const failed = compareValues(m.a.values, m.b.values).filter((r) => !r.equal).map((r) => r.prop).sort();
    expect(failed).toEqual(['color', 'font-weight', 'padding', 'width'].sort());
  });

  test('seletor por texto próprio, ancestral e pseudo-elemento', async ({ page }) => {
    await page.setContent(`<style>.p::before { content: ""; display: block; width: 6px; height: 6px; border-radius: 50%; background: #2fb37a; }</style>
      <div data-screen-label="T"><section><span>um</span><span class="p">dois</span></section></div>`);
    const m = await measureAll(page, 'T', [
      { id: 'own', sel: { css: 'span', own: 'dois' }, groups: ['font'] },
      { id: 'up', sel: { css: 'span', own: 'um', up: 1 }, groups: ['layout'] },
      { id: 'dot', sel: { css: '.p', pseudo: '::before' }, groups: ['box', 'bg', 'border'] },
      { id: 'none', sel: { css: 'span', own: 'inexistente' }, groups: ['box'] },
    ]);
    expect(m.own.found && m.up.found && m.dot.found).toBe(true);
    expect(m.up.values.display).toBe('block'); // <section>
    expect(m.dot.values).toMatchObject({ width: '6', height: '6', 'background-color': '#2fb37a', 'border-radius': '50% 50% 50% 50%' });
    expect(m.none.found).toBe(false);
  });
});
