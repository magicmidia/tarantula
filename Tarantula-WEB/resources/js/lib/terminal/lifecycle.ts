// Ciclo de vida do pedido de abertura da aba Terminal (05-T9, revisão do Sênior M1/B2), fora do componente para ser testável sem navegador.
// Regra: o que o usuário não vê mais (cancelou, pediu de novo, saiu da aba) NUNCA vira WebSocket nem recarga de página; a sessão que o SERVER
// já criou para esse pedido é encerrada no SERVER (senão ficaria `pending` até 60 s ou, com o ticket usado, aberta até o limite de duração).
import type { Phase } from './session';

export class OpenGuard {
  private seq = 0;
  private disposed = false;

  /** Começa um pedido: invalida o anterior. */
  begin(): number {
    return ++this.seq;
  }

  /** Cancelar: o pedido em curso deixa de valer. */
  invalidate(): void {
    this.seq += 1;
  }

  /** O componente foi desmontado: nenhum pedido em curso vale mais e nada deve tocar a página. */
  dispose(): void {
    this.disposed = true;
    this.seq += 1;
  }

  get gone(): boolean {
    return this.disposed;
  }

  /** O pedido `mine` ainda é o que o usuário espera? */
  current(mine: number): boolean {
    return !this.disposed && mine === this.seq;
  }
}

/**
 * O ticket voltou. Se o pedido ainda vale, `proceed` abre o canal; se não (cancelado, substituído ou desmontado), o canal NÃO é criado e a
 * sessão é encerrada no SERVER. Devolve se seguiu.
 */
export function settleTicket<T extends { id: string }>(guard: OpenGuard, mine: number, data: T, proceed: (data: T) => void, closeOnServer: (id: string) => void): boolean {
  if (guard.current(mine)) {
    proceed(data);
    return true;
  }
  closeOnServer(data.id);
  return false;
}

/**
 * Cancelar ou sair antes de `opening`: o SERVER ainda não recebeu nenhum quadro de `close` desta sessão (só quadros em `opening`/`ready` o
 * levam), então a sessão `pending` precisa ser encerrada pelo pedido HTTP, não deixada para expirar.
 */
export function shouldCloseOnServer(phase: Phase | undefined): boolean {
  return phase === 'connecting';
}
