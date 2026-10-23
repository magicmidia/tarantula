// Cria a pasta de resultados. Cada variante grava (e sobrescreve) o seu próprio JSON; GEOMETRY_CLEAN=1 apaga tudo antes
// (use ao remover pares ou variantes, para o relatório não misturar execuções). As saídas são só desta auditoria.
import fs from 'node:fs';
import { RESULT_DIR } from './paths';

export default function globalSetup(): void {
  if (process.env.GEOMETRY_CLEAN === '1') fs.rmSync(RESULT_DIR, { recursive: true, force: true });
  fs.mkdirSync(RESULT_DIR, { recursive: true });
}
