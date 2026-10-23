// Importação de dispositivos por CSV (01R-T8/T11): só apresentação e conveniência do cliente. O formato, os limites, a decisão de cada
// linha (criar, atualizar, sem mudança, rejeitar) e a chave de idempotência aceita são do SERVER. Funções puras (o teste Node as
// executa). Só sintaxe apagável (Node 24 remove os tipos).
import type { Tone } from './labels';

export const IMPORT_MAX_BYTES = 2 * 1024 * 1024;

export type ImportRow = { line: number; hostname: string; action: 'create' | 'update' | 'unchanged' | 'reject'; errors: Record<string, string> };
export type ImportResult =
  | { kind: 'dry-run'; total: number; create: number; update: number; unchanged: number; reject: number; rows: ImportRow[]; rowsTruncated: boolean }
  | { kind: 'commit'; total: number; created: number; updated: number; unchanged: number }
  | { kind: 'rejected'; total: number; reject: number; rows: ImportRow[]; rowsTruncated: boolean };

export const ROW_ACTIONS: Record<string, { label: string; tone: Tone }> = {
  create: { label: 'Criar', tone: 'ok' },
  update: { label: 'Atualizar', tone: 'info' },
  unchanged: { label: 'Sem mudança', tone: 'neutral' },
  reject: { label: 'Rejeitada', tone: 'err' },
};

// Códigos curtos do SERVER por coluna (os mesmos de POST /assets, mais os da importação). Código novo aparece com o código.
const ROW_ERRORS: Record<string, string> = {
  required: 'Campo obrigatório.', too_long: 'Valor longo demais.', too_many: 'Itens demais.', too_large: 'Valor grande demais.',
  invalid_format: 'Formato inválido.', invalid_value: 'Valor inválido.', invalid_ip: 'Endereço IP inválido.', duplicate: 'Valor repetido.',
  duplicate_in_file: 'Hostname repetido no arquivo: as duas linhas são rejeitadas.',
  unknown_site: 'O site não existe nesta organização (a importação não cria sites; use o nome exato).',
  wrong_column_count: 'A linha tem um número de células diferente do cabeçalho.',
  reclassify_forbidden: 'Mudar tags ou site de um dispositivo já cadastrado exige administrador da organização.',
};

export function rowErrorText(code: string): string {
  return ROW_ERRORS[code] ?? `Valor recusado pelo SERVER (${code}).`;
}

/** Problemas de uma linha como `coluna` + texto, na ordem em que o SERVER os enviou. */
export function rowProblems(row: ImportRow): { field: string; text: string }[] {
  return Object.entries(row.errors).map(([field, code]) => ({ field, text: rowErrorText(code) }));
}

/** Conveniência: o SERVER recusa acima de 2 MiB (413); avisar antes poupa o envio. */
export function tooLarge(bytes: number): boolean {
  return bytes > IMPORT_MAX_BYTES;
}

async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Impressão digital do ARQUIVO (tamanho e SHA-256 dos bytes): é o conteúdo de que a Idempotency-Key deriva, junto com o modo.
 * O mesmo arquivo no mesmo modo repete a chave (repetir depois de um resultado incerto não duplica); outro arquivo gera outra.
 */
export async function fileFingerprint(file: { size: number; arrayBuffer(): Promise<ArrayBuffer> }): Promise<{ size: number; sha256: string }> {
  return { size: file.size, sha256: await sha256Hex(await file.arrayBuffer()) };
}

/** Pode confirmar? Só com a simulação do MESMO arquivo, sem linha rejeitada e com algo a gravar. */
export function canCommit(report: ImportResult | null, simulatedFor: string | null, current: string | null): boolean {
  return report?.kind === 'dry-run' && report.reject === 0 && report.create + report.update > 0 && simulatedFor !== null && simulatedFor === current;
}
