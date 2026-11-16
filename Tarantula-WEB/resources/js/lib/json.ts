// Chamadas JSON da WEB ao próprio PHP (que só repassa ao SERVER). Cabeçalho CSRF do cookie XSRF-TOKEN (o que o Laravel espera);
// o corpo pode levar o TOTP digitado, então nada daqui é guardado, registrado nem posto em URL. Falha de rede numa mutação é
// `uncertain` (o SERVER pode ter aplicado), numa leitura é `unavailable`.
import type { Failure } from './compliance';
import { forgetIdempotencyKey, idempotencyKey } from './idempotency';

export type Success<T> = { ok: true; status: number; data: T; row_version: number | null };
export type Reply<T> = Success<T> | Failure;

function xsrf(): string {
  const found = document.cookie.split('; ').find((part) => part.startsWith('XSRF-TOKEN='));
  return found ? decodeURIComponent(found.slice('XSRF-TOKEN='.length)) : '';
}

export async function callJson<T>(method: 'GET' | 'POST' | 'PUT' | 'DELETE', url: string, body?: unknown): Promise<Reply<T>> {
  const mutation = method !== 'GET';
  try {
    const response = await fetch(url, {
      method, credentials: 'same-origin', redirect: 'manual', cache: 'no-store',
      headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'X-XSRF-TOKEN': xsrf(), ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (response.status === 401 || response.type === 'opaqueredirect') {
      window.location.assign('/login');
      return { ok: false, state: 'unauthorized' };
    }
    if (response.status === 419) return { ok: false, state: 'refused', status: 419, code: 'page_expired' };
    const json: unknown = await response.json().catch(() => null);
    if (typeof json !== 'object' || json === null || typeof (json as { ok?: unknown }).ok !== 'boolean') return { ok: false, state: mutation ? 'uncertain' : 'unavailable' };
    return json as Reply<T>;
  } catch {
    return { ok: false, state: mutation ? 'uncertain' : 'unavailable' };
  }
}

export function query(params: Record<string, string | number | null | undefined>): string {
  const pairs = Object.entries(params).filter(([, value]) => value !== null && value !== undefined && value !== '').map(([key, value]) => [key, String(value)]);
  return pairs.length ? `?${new URLSearchParams(pairs).toString()}` : '';
}

/** Mutação com Idempotency-Key derivada do CONTEÚDO (lib/idempotency.ts): repetir depois de resultado incerto reaproveita a chave e não duplica. */
export async function mutate<T>(scope: string, method: 'POST' | 'PUT' | 'DELETE', url: string, body: Record<string, unknown> = {}): Promise<Reply<T>> {
  // A senha atual (prova de conta sem segundo fator) nunca entra na impressão digital da chave (DEC-139); o código, como antes, sim.
  const { current_password: _password, ...content } = body;
  const key = await idempotencyKey(scope, content);
  const reply = await callJson<T>(method, url, { ...body, idempotency_key: key });
  if (reply.ok) forgetIdempotencyKey(scope);
  return reply;
}
