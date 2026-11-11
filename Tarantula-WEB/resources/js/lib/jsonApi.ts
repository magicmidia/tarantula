// Chamadas JSON do navegador à própria WEB (sino e "ao vivo" dos logs): mesma origem, sessão por cookie, nada de token no JS. O token
// XSRF vai no cabeçalho dos POST. Sessão expirada (401) leva ao login; qualquer falha vira `ok: false`, nunca "vazio".
export type JsonResult<T> = { ok: true; status: number; body: T; retryAfter: number | null } | { ok: false; status: number; body: null; retryAfter: number | null };

function xsrf(): string {
  const match = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(document.cookie);
  return match ? decodeURIComponent(match[1]) : '';
}

export async function requestJson<T>(method: 'GET' | 'POST', url: string, signal?: AbortSignal): Promise<JsonResult<T>> {
  try {
    const response = await fetch(url, {
      method, credentials: 'same-origin', signal,
      headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest', ...(method === 'POST' ? { 'X-XSRF-TOKEN': xsrf() } : {}) },
    });
    if (response.status === 401 || response.status === 419) { window.location.assign('/login'); return { ok: false, status: response.status, body: null, retryAfter: null }; }
    const retry = Number(response.headers.get('Retry-After'));
    if (!response.ok) return { ok: false, status: response.status, body: null, retryAfter: Number.isFinite(retry) && retry > 0 ? retry : null };
    return { ok: true, status: response.status, body: (await response.json()) as T, retryAfter: null };
  } catch {
    return { ok: false, status: 0, body: null, retryAfter: null };
  }
}
