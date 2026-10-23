// Datas e durações das telas de acesso (sessões, último acesso, validade de permissões). O SERVER envia segundos Unix;
// aqui só se apresenta e se converte o que a pessoa digita. Quem decide prazo e teto é sempre o SERVER.

/** Data e hora locais curtas; `null` = o SERVER não registrou (o texto vem de quem chama). */
export function formatUnix(seconds: number | null | undefined, fallback = '—'): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return fallback;
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(seconds * 1000));
}

const pad = (value: number) => String(value).padStart(2, '0');

/** Valor de `<input type="datetime-local">` (hora local, sem segundos) para um instante em segundos Unix. */
export function toLocalInput(seconds: number): string {
  const date = new Date(seconds * 1000);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Inverso de {@link toLocalInput}: segundos Unix inteiros, ou `null` se o texto não é uma data. */
export function fromLocalInput(value: string): number | null {
  const time = new Date(value).getTime();
  return Number.isNaN(time) ? null : Math.floor(time / 1000);
}

/** "90 dias", "8 horas", "45 minutos": a maior unidade que divide o valor sem resto. */
export function formatDuration(seconds: number): string {
  const units: [number, string, string][] = [[86400, 'dia', 'dias'], [3600, 'hora', 'horas'], [60, 'minuto', 'minutos']];
  for (const [size, one, many] of units) {
    if (seconds >= size && seconds % size === 0) {
      const count = seconds / size;
      return `${count} ${count === 1 ? one : many}`;
    }
  }
  return `${seconds} s`;
}
