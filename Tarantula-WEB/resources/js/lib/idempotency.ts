// Chave de idempotência derivada do CONTEÚDO da operação (mesma ideia do fingerprint de Members.vue).
// Mesmo conteúdo => mesma chave: repetir depois de um resultado incerto (timeout, 5xx) devolve o resultado já
// gravado em vez de duplicar. Conteúdo alterado => chave nova: o SERVER não a vê como "chave reutilizada com
// outros dados" (409). Guarda só o último conteúdo de cada operação, só em memória, e apenas o SHA-256 da impressão
// digital (o conteúdo pode levar a senha da conta nova); `forget` após o sucesso e `clear` ao encerrar a sessão.
// `globalThis.crypto` existe no navegador (contexto seguro) e no Node, que roda o teste desta função.
const last = new Map<string, { digest: string; key: string }>();

async function sha256Hex(text: string): Promise<string> {
  const hash = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function idempotencyKey(scope: string, content: unknown): Promise<string> {
  const digest = await sha256Hex(JSON.stringify(content));
  const known = last.get(scope);
  if (known?.digest === digest) return known.key;
  const key = globalThis.crypto.randomUUID();
  last.set(scope, { digest, key });
  return key;
}

export function forgetIdempotencyKey(scope: string): void {
  last.delete(scope);
}

/** Logout, expiração e troca de credenciais: a tela de login chama isto ao abrir. */
export function clearIdempotencyKeys(): void {
  last.clear();
}
