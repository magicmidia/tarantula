// Auditoria de geometria e estilo mockup × WEB por componente (F5). Ferramenta de teste; não é código de produto.
// Um teste por variante (tela × viewport × tema × densidade). Divergência não reprova o teste (é achado do relatório);
// reprovam: seletor que não resolve em um dos lados e, com GEOMETRY_FAIL_ON_DIFF=1, divergência não justificada.
import fs from 'node:fs';
import path from 'node:path';
import type { Page } from '@playwright/test';
import { compareValue, GROUP_PROPS, measureAll, measureMarked, type Group, type MeasureRequest, type PropResult, type Values } from './measure';
import { PAIRS, type Pair, type State } from './pairs';
import type { PairRecord, VariantRecord } from './types';
import { RESULT_DIR } from './paths';
import { expect, openBoth, test, VARIANTS } from './session';

/** Grupos medidos em cada estado. Só entram no resultado as propriedades que mudaram em relação ao repouso. */
const STATE_GROUPS: Record<State, Group[]> = {
  hover: ['color', 'bg', 'border', 'shadow', 'opacity'],
  focus: ['color', 'bg', 'border', 'shadow', 'outline'],
};

async function enterState(page: Page, id: string, state: State): Promise<boolean> {
  const target = page.locator(`[data-geo-ids~="${id}"]`).first();
  try {
    if (state === 'hover') {
      await target.hover({ timeout: 4000 });
    } else {
      // Uma tecla antes do foco: o navegador só aplica :focus-visible a foco por script depois de interação por teclado.
      await page.keyboard.press('Shift');
      // Foco: o próprio elemento se for focalizável; senão o primeiro descendente focalizável (ex.: caixa de busca).
      const ok = await target.evaluate((el) => {
        const sel = 'input,select,textarea,button,a[href],[tabindex]';
        const focusable = el.matches(sel) ? el : el.querySelector(sel);
        if (!(focusable instanceof HTMLElement)) return false;
        focusable.focus({ preventScroll: false });
        return document.activeElement === focusable;
      }, undefined, { timeout: 4000 });
      if (!ok) return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function leaveState(page: Page): Promise<void> {
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await page.mouse.move(0, 0);
}

/** Diferença de pilha de reserva da fonte: o mockup mistura 'Manrope, sans-serif' (shorthand `font:`) e 'Manrope, system-ui, sans-serif' (herdada). */
const FALLBACK_REASON = 'DEC-096: fonte local (Manrope/JetBrains Mono); o mockup mistura pilhas de reserva entre elementos (shorthand font: × herdada) e a WEB usa uma só; mesma família principal, sem efeito visual com a fonte carregada';

/** Grupos medidos em repouso: os do par mais os que os estados alteram (para saber se o estado mudou o valor). */
function measuredGroups(pair: Pair): Group[] {
  return [...new Set([...pair.groups, ...(pair.states ?? []).flatMap((s) => STATE_GROUPS[s])])];
}

function justification(pair: Pair, prop: string, result: PropResult): string | undefined {
  if (result.prop === 'font-family' && result.diff === 'reserva') return FALLBACK_REASON;
  return pair.justify?.[prop];
}

test.describe('auditoria de geometria e estilo', () => {
  for (const variant of VARIANTS) {
    test(variant.name.replace(/\.png$/, ''), async ({ browser, mockupUrl }) => {
      const pairs = PAIRS.filter((p) => p.screen === variant.screen.slug && (!p.viewports || p.viewports.includes(variant.viewport.name as never)));
      const opened = await openBoth(browser, mockupUrl, variant);
      const records: PairRecord[] = [];
      try {
        const label = variant.screen.label;
        const mobile = variant.viewport.width < 768;
        for (const pair of pairs) await pair.prepareWeb?.(opened.web);
        for (const pair of pairs) {
          if (!pair.ensureWeb) continue;
          const { parent, html } = pair.ensureWeb;
          await opened.web.evaluate(({ parent: sel, html: markup, probe }) => {
            if (!document.querySelector(probe)) document.querySelector(sel)?.insertAdjacentHTML('beforeend', markup);
          }, { parent, html, probe: typeof pair.web === 'string' ? pair.web : pair.web.css });
        }
        const reqs = (side: 'mockup' | 'web'): MeasureRequest[] =>
          pairs.map((p) => ({ id: p.id, sel: side === 'web' ? p.web : mobile && p.mockupMobile ? p.mockupMobile : p.mockup, groups: measuredGroups(p) }));
        const [m, w] = await Promise.all([measureAll(opened.mockup, label, reqs('mockup')), measureAll(opened.web, label, reqs('web'))]);

        for (const pair of pairs) {
          const mm = m[pair.id];
          const ww = w[pair.id];
          const record: PairRecord = { id: pair.id, componente: pair.component, nota: pair.note, status: 'igual', props: [] };
          if (!mm.found || !ww.found) {
            record.status = 'ausente';
            record.ausente = !mm.found && !ww.found ? 'ambos' : !mm.found ? 'mockup' : 'web';
            records.push(record);
            continue;
          }
          const rest: Record<string, [string, string]> = {};
          const compared = new Set(pair.groups.flatMap((g) => GROUP_PROPS[g].map((x) => x.prop)));
          for (const prop of Object.keys(mm.values)) {
            rest[prop] = [mm.values[prop], ww.values[prop] ?? ''];
            if (!compared.has(prop)) continue; // medida só para saber se o estado a muda
            const result = compareValue(prop, mm.values[prop], ww.values[prop] ?? '(ausente)');
            record.props.push({ ...result, justificativa: result.equal ? undefined : justification(pair, prop, result) });
          }

          for (const state of pair.states ?? []) {
            const groups = STATE_GROUPS[state];
            const got: Record<'mockup' | 'web', Values | null> = { mockup: null, web: null };
            for (const [side, page] of [['mockup', opened.mockup], ['web', opened.web]] as const) {
              if (await enterState(page, pair.id, state)) got[side] = (await measureMarked(page, pair.id, groups)).values;
              await leaveState(page);
            }
            if (!got.mockup || !got.web) {
              (record.estadosIndisponiveis ??= []).push(`${state}: ${!got.mockup ? 'mockup' : ''}${!got.mockup && !got.web ? ' e ' : ''}${!got.web ? 'WEB' : ''} sem como entrar no estado`);
              continue;
            }
            for (const prop of Object.keys(got.mockup)) {
              const before = rest[prop];
              const mv = got.mockup[prop];
              const wv = got.web[prop] ?? '';
              const changed = !before || before[0] !== mv || before[1] !== wv;
              if (!changed) continue; // sem mudança em nenhum lado: já coberto pela comparação em repouso
              const name = `${prop}:${state}`;
              const result = compareValue(name, mv, wv);
              record.props.push({ ...result, justificativa: result.equal ? undefined : justification(pair, name, result) });
            }
          }

          const diffs = record.props.filter((x) => !x.equal);
          record.status = diffs.length === 0 ? 'igual' : diffs.every((x) => x.justificativa) ? 'justificado' : 'diverge';
          records.push(record);
        }
      } finally {
        await opened.close();
      }

      const out: VariantRecord = {
        tela: variant.screen.slug,
        viewport: variant.viewport.name,
        tema: variant.theme.slug,
        densidade: variant.density.slug,
        organizacao: opened.organizacao,
        pares: records,
      };
      fs.mkdirSync(RESULT_DIR, { recursive: true });
      fs.writeFileSync(path.join(RESULT_DIR, variant.name.replace(/\.png$/, '.json')), JSON.stringify(out, null, 2), 'utf8');

      const ausentes = records.filter((r) => r.status === 'ausente');
      expect(ausentes.map((r) => `${r.id} (${r.ausente})`), 'seletor não resolvido: o par não foi medido').toEqual([]);
      if (process.env.GEOMETRY_FAIL_ON_DIFF === '1') {
        expect(records.filter((r) => r.status === 'diverge').map((r) => r.id), 'divergências sem justificativa').toEqual([]);
      }
    });
  }
});
