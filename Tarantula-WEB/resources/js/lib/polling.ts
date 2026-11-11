// Polling (04-T14): um temporizador por tela, sem acumular requisições em voo (a próxima só depois da resposta), pausado com a aba oculta,
// com recuo exponencial em falha ou `429` e o aviso de "desatualizado" depois de 3 falhas seguidas. Tudo injetável para o teste Node
// rodar sem navegador. Só sintaxe apagável de tipos.
export type PollOutcome = { ok: boolean; retryAfter?: number | null };
export const STALE_AFTER = 3;
const MAX_DELAY_MS = 60_000;

/** Próxima espera e contagem de falhas depois de uma resposta. `Retry-After` do SERVER nunca é encurtado. */
export function nextDelay(baseMs: number, outcome: PollOutcome, failures: number): { delayMs: number; failures: number; stale: boolean } {
  if (outcome.ok) return { delayMs: baseMs, failures: 0, stale: false };
  const count = failures + 1;
  const backoff = Math.min(baseMs * 2 ** count, MAX_DELAY_MS);
  const asked = outcome.retryAfter && outcome.retryAfter > 0 ? outcome.retryAfter * 1000 : 0;
  return { delayMs: Math.max(backoff, asked), failures: count, stale: count >= STALE_AFTER };
}

export type PollEnv = {
  isHidden: () => boolean;
  onVisibility: (listener: () => void) => () => void;
  setTimer: (callback: () => void, ms: number) => unknown;
  clearTimer: (handle: unknown) => void;
};
export const browserEnv: PollEnv = {
  isHidden: () => document.hidden,
  onVisibility: (listener) => { document.addEventListener('visibilitychange', listener); return () => document.removeEventListener('visibilitychange', listener); },
  setTimer: (callback, ms) => window.setTimeout(callback, ms),
  clearTimer: (handle) => window.clearTimeout(handle as number),
};

/**
 * Chama `tick` a cada `baseMs` enquanto a aba estiver visível. Com a aba oculta não agenda nada e, ao voltar, consulta de imediato.
 * `tick` devolve o resultado; `onState` recebe `stale` (3 falhas seguidas). `stop()` cancela tudo (sair da tela / desligar a chave).
 */
export function startPolling(opts: { baseMs: number; tick: () => Promise<PollOutcome>; onState?: (state: { stale: boolean; failures: number }) => void; env?: PollEnv; immediate?: boolean }): () => void {
  const env = opts.env ?? browserEnv;
  let handle: unknown = null;
  let failures = 0;
  let running = false;
  let stopped = false;

  const schedule = (ms: number) => {
    if (stopped) return;
    if (handle !== null) env.clearTimer(handle);
    handle = env.isHidden() ? null : env.setTimer(run, ms);
  };
  async function run() {
    handle = null;
    if (stopped || running || env.isHidden()) return;
    running = true;
    let outcome: PollOutcome;
    try { outcome = await opts.tick(); } catch { outcome = { ok: false }; }
    running = false;
    if (stopped) return;
    const next = nextDelay(opts.baseMs, outcome, failures);
    failures = next.failures;
    opts.onState?.({ stale: next.stale, failures });
    schedule(next.delayMs);
  }
  const stopVisibility = env.onVisibility(() => {
    if (stopped) return;
    if (env.isHidden()) { if (handle !== null) { env.clearTimer(handle); handle = null; } } else if (handle === null && !running) void run();
  });
  if (opts.immediate !== false && !env.isHidden()) void run(); else schedule(opts.baseMs);

  return () => { stopped = true; if (handle !== null) env.clearTimer(handle); stopVisibility(); };
}
