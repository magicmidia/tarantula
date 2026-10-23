// Relatório da comparação WEB × mockup (DEC-099). Ferramenta de teste; não é código de produto.
// Playwright reinicia o worker após falhas; por isso as linhas são gravadas em disco (JSON Lines) e o
// relatório final é montado no globalTeardown (global-teardown.ts), não em afterAll.
import fs from 'node:fs';
import path from 'node:path';
import { MAX_DIFF_RATIO, REPORT_DIR, type FontReport } from './common';
import { DYNAMIC_MASKS } from '../../playwright.config';

export const ROWS_FILE = path.join(REPORT_DIR, 'compare-rows.jsonl');
export const REPORT_FILE = path.join(REPORT_DIR, 'compare.json');

export interface Row {
  kind: 'row';
  tela: string;
  viewport: string;
  tema: string;
  densidade: string;
  arquivo: string;
  /** rótulo da organização de referência escolhida no seletor da barra (DEC-092); null no Login */
  organizacaoReferencia: string | null;
  /** 'erro': a comparação não chegou ao gate (ex.: data-screen-label ausente); 'ignorada': tela sem implementação na WEB */
  status: 'pass' | 'fail' | 'erro' | 'ignorada';
  pixelsDiferentes: number | null;
  totalPixels: number | null;
  percentualDiferente: number | null;
  observacao: string | null;
  diffArquivo: string | null;
  webArquivo: string | null;
  fontes: FontReport[] | null;
}

export interface PrepError {
  kind: 'prep';
  mensagem: string;
}

export function appendRecord(record: Row | PrepError): void {
  fs.mkdirSync(REPORT_DIR, { recursive: true });
  fs.appendFileSync(ROWS_FILE, JSON.stringify(record) + '\n', 'utf8');
}

export function resetRecords(): void {
  fs.mkdirSync(REPORT_DIR, { recursive: true });
  fs.rmSync(ROWS_FILE, { force: true });
}

function readRecords(): Array<Row | PrepError> {
  if (!fs.existsSync(ROWS_FILE)) return [];
  return fs
    .readFileSync(ROWS_FILE, 'utf8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line) as Row | PrepError);
}

function printTable(rows: Row[]): void {
  const header = ['Tela', 'Viewport', 'Tema', 'Densidade', 'Status', 'Pixels dif.', '% dif.', 'Observação'];
  const body = rows.map((r) => [
    r.tela,
    r.viewport,
    r.tema,
    r.densidade,
    r.status,
    r.pixelsDiferentes === null ? '-' : String(r.pixelsDiferentes),
    r.percentualDiferente === null ? '-' : `${r.percentualDiferente.toFixed(4)}%`,
    (r.observacao ?? '').slice(0, 90),
  ]);
  const widths = header.map((h, i) => Math.max(h.length, ...body.map((row) => row[i].length)));
  const line = (cells: string[]) => cells.map((c, i) => c.padEnd(widths[i])).join('  ');
  console.log(`\nComparação WEB × mockup (limite ${(MAX_DIFF_RATIO * 100).toFixed(1)}% dos pixels)`);
  console.log(line(header));
  console.log(line(widths.map((w) => '-'.repeat(w))));
  for (const row of body) console.log(line(row));
}

/** Monta compare.json a partir das linhas gravadas nesta execução e imprime a tabela. */
export function writeCompareReport(): void {
  const records = readRecords();
  if (records.length === 0 && !fs.existsSync(ROWS_FILE)) return;
  // Workers paralelos gravam na ordem de término; ordena para o relatório ficar estável.
  const rows = records
    .filter((r): r is Row => r.kind === 'row')
    .sort((a, b) => a.arquivo.localeCompare(b.arquivo));
  const prep = records.find((r): r is PrepError => r.kind === 'prep');
  const report = {
    generatedAt: new Date().toISOString(),
    baseUrl: process.env.BASE_URL ?? 'http://127.0.0.1:8000',
    erroPreparacao: prep?.mensagem ?? null,
    limiteProporcao: MAX_DIFF_RATIO,
    mascaras: DYNAMIC_MASKS,
    resumo: {
      total: rows.length,
      aprovadas: rows.filter((r) => r.status === 'pass').length,
      reprovadas: rows.filter((r) => r.status === 'fail').length,
      erros: rows.filter((r) => r.status === 'erro').length,
      ignoradas: rows.filter((r) => r.status === 'ignorada').length,
    },
    resultados: rows,
  };
  fs.writeFileSync(REPORT_FILE, JSON.stringify(report, null, 2), 'utf8');
  if (prep) console.log(`\nComparação não executada: ${prep.mensagem}`);
  printTable(rows);
  console.log(`\nRelatório: ${REPORT_FILE}`);
}
