// Formato dos resultados por variante (um JSON por variante em __generated__/results).
import type { PropResult } from './measure';

export type PairStatus = 'igual' | 'diverge' | 'justificado' | 'ausente';
export interface PropRecord extends PropResult {
  /** motivo declarado quando a diferença é justificada */
  justificativa?: string;
}
export interface PairRecord {
  id: string;
  componente: string;
  nota?: string;
  status: PairStatus;
  ausente?: 'mockup' | 'web' | 'ambos';
  props: PropRecord[];
  estadosIndisponiveis?: string[];
}
export interface VariantRecord {
  tela: string;
  viewport: string;
  tema: string;
  densidade: string;
  organizacao: string | null;
  pares: PairRecord[];
}

