// Trava de execução, limpa as linhas de comparação de execuções anteriores e espelha o baseline antes dos workers (ferramenta de teste; não é código de produto).
import { mirrorBaselinesIfComplete } from './common';
import { resetRecords } from './report';
import { acquireRunLock, releaseRunLock } from './run-lock';

export default async function globalSetup(): Promise<void> {
  // Uma execução por vez: as saídas são compartilhadas (ver run-lock.ts). Liberada no teardown.
  await acquireRunLock();
  try {
    resetRecords();
    // Sem as 40 capturas, o espelho não é criado aqui; o beforeAll do compare informa a ausência.
    mirrorBaselinesIfComplete();
  } catch (error) {
    releaseRunLock();
    throw error;
  }
}
