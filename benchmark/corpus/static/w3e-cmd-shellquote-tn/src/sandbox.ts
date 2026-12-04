import { exec } from 'child_process';
import { shellQuote } from './quote';
export function listDir(dir: string) {
  exec(`ls -la ${shellQuote(dir)}`);
}
