// Trava de execução do harness visual (ferramenta de teste; não é código de produto).
// As saídas (mockup/, mockup-baseline/, web/, diff/, report/, harness-control/) são compartilhadas: só uma execução
// por vez. A segunda espera a primeira terminar. Trava = arquivo __generated__/run.lock criado com flag 'wx'.
import fs from 'node:fs';
import path from 'node:path';
import { GENERATED_DIR } from './common';

export const LOCK_FILE = path.join(GENERATED_DIR, 'run.lock');
/** Trava mais velha que isso é de execução interrompida (ex.: Ctrl+C antes do teardown) e é removida. */
export const STALE_MS = 20 * 60_000;
/** Tempo máximo de espera por outra execução. */
export const WAIT_MS = 10 * 60_000;
const POLL_MS = 2_000;

function readOwner(): string {
  try {
    return fs.readFileSync(LOCK_FILE, 'utf8');
  } catch {
    return '';
  }
}

/** Espera até obter a trava. Falha com mensagem explícita se a outra execução não terminar em WAIT_MS. */
export async function acquireRunLock(): Promise<void> {
  fs.mkdirSync(GENERATED_DIR, { recursive: true });
  const started = Date.now();
  for (;;) {
    try {
      const fd = fs.openSync(LOCK_FILE, 'wx');
      fs.writeSync(fd, JSON.stringify({ pid: process.pid, inicio: new Date().toISOString() }));
      fs.closeSync(fd);
      return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    let age = 0;
    try {
      age = Date.now() - fs.statSync(LOCK_FILE).mtimeMs;
    } catch {
      continue; // a trava acabou de ser liberada: tenta de novo
    }
    if (age > STALE_MS) {
      fs.rmSync(LOCK_FILE, { force: true });
      continue;
    }
    if (Date.now() - started > WAIT_MS) {
      throw new Error(`Outra execução do harness visual segue em andamento (${readOwner().trim()}); aguardou ${WAIT_MS / 60_000} min.`);
    }
    await new Promise((resolve) => setTimeout(resolve, POLL_MS));
  }
}

/** Libera a trava só se ela for desta execução (não remove a trava de outro processo). */
export function releaseRunLock(): void {
  try {
    const owner = JSON.parse(readOwner() || '{}') as { pid?: number };
    if (owner.pid === process.pid) fs.rmSync(LOCK_FILE, { force: true });
  } catch {
    // trava ilegível: não é desta execução; deixa como está
  }
}
