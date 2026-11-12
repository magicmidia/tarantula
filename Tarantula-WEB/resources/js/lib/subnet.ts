// Editor de sub-redes (05-T10): cálculo IPv4 no CLIENTE, sem chamar o SERVER (só "Criar site com esta rede" chama o POST de sites existente).
// Aritmética em inteiros sem sinal de 32 bits (`>>> 0`). CIDR conforme RFC 4632; /31 com dois endereços utilizáveis (RFC 3021); /32 com um.
// Entrada inválida vira mensagem, nunca exceção. Sem IPv6 (o mockup não o tem). Só sintaxe apagável de tipos (roda no Node).
export type Described = {
  ok: true; prefix: number; network: string; broadcast: string; mask: string; wildcard: string; first: string; last: string;
  total: number; usable: number; normalized: boolean; cidr: string;
};
export type Failure = { ok: false; error: string };
export type Subnet = { index: number; cidr: string; network: string; first: string; last: string; broadcast: string; usable: number };

/** Quantas sub-redes a lista mostra no máximo (2^bits): acima disso a divisão não é listada. */
export const MAX_LISTED = 4096;

const OCTET = /^(0|[1-9]\d{0,2})$/;

function parseAddress(text: string): number | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!OCTET.test(part) || Number(part) > 255) return null;
    value = value * 256 + Number(part);
  }
  return value >>> 0;
}

export const formatAddress = (value: number): string => [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.');
const maskOf = (prefix: number): number => (prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0);

export function describe(input: string): Described | Failure {
  const text = input.trim();
  if (text === '') return { ok: false, error: 'Informe uma rede no formato a.b.c.d/p.' };
  if (text.includes(':')) return { ok: false, error: 'IPv6 não é suportado: informe uma rede IPv4.' };
  const match = /^([^/]+)\/(\d{1,2})$/.exec(text);
  if (!match) return { ok: false, error: 'Formato inválido: use a.b.c.d/p, como 192.0.2.0/24.' };
  const address = parseAddress(match[1]);
  if (address === null) return { ok: false, error: 'Endereço inválido: quatro números de 0 a 255 separados por ponto.' };
  const prefix = Number(match[2]);
  if (prefix > 32) return { ok: false, error: 'O prefixo vai de /0 a /32.' };
  const mask = maskOf(prefix);
  const network = (address & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const total = 2 ** (32 - prefix);
  const usable = prefix === 32 ? 1 : prefix === 31 ? 2 : total - 2;
  const first = prefix >= 31 ? network : network + 1;
  const last = prefix >= 31 ? broadcast : broadcast - 1;
  return {
    ok: true, prefix, network: formatAddress(network), broadcast: formatAddress(broadcast), mask: formatAddress(mask), wildcard: formatAddress(~mask >>> 0),
    first: formatAddress(first), last: formatAddress(last), total, usable, normalized: address !== network, cidr: `${formatAddress(network)}/${prefix}`,
  };
}

/** Divide a rede em 2^bits sub-redes de prefixo `prefix + bits` (até /32), em ordem. */
export function split(input: string, bits: number): Subnet[] | Failure {
  const base = describe(input);
  if (!base.ok) return base;
  if (!Number.isInteger(bits) || bits < 1) return { ok: false, error: 'Divida em pelo menos 1 bit (2 sub-redes).' };
  if (base.prefix + bits > 32) return { ok: false, error: `Não dá para dividir ${base.cidr} em +${bits} bits: o prefixo passaria de /32.` };
  if (2 ** bits > MAX_LISTED) return { ok: false, error: `A divisão listaria mais de ${MAX_LISTED} sub-redes; use menos bits.` };
  const prefix = base.prefix + bits;
  const size = 2 ** (32 - prefix);
  const start = parseAddress(base.network) as number;
  const out: Subnet[] = [];
  for (let i = 0; i < 2 ** bits; i++) {
    const net = start + i * size;
    const part = describe(`${formatAddress(net)}/${prefix}`) as Described;
    out.push({ index: i + 1, cidr: part.cidr, network: part.network, first: part.first, last: part.last, broadcast: part.broadcast, usable: part.usable });
  }
  return out;
}

/** O que o resumo copiado leva (texto simples, uma linha por campo). */
export function summaryText(d: Described): string {
  return [`Rede: ${d.cidr}`, `Máscara: ${d.mask}`, `Curinga: ${d.wildcard}`, `Primeiro utilizável: ${d.first}`, `Último utilizável: ${d.last}`, `Broadcast: ${d.broadcast}`, `Endereços utilizáveis: ${d.usable}`].join('\n');
}
