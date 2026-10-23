import { writeReport } from './report';

export default function globalTeardown(): void {
  writeReport();
}
