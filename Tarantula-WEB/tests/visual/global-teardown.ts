// Monta o relatório da comparação ao final da execução e libera a trava (ferramenta de teste; não é código de produto).
import { writeCompareReport } from './report';
import { releaseRunLock } from './run-lock';

export default function globalTeardown(): void {
  try {
    writeCompareReport();
  } finally {
    releaseRunLock();
  }
}
