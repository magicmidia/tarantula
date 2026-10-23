import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const GEN_DIR = path.join(here, '__generated__');
export const DUMP_DIR = path.join(GEN_DIR, 'dump');
export const RESULT_DIR = path.join(GEN_DIR, 'results');
export const REPORT_DIR = path.join(GEN_DIR, 'report');
