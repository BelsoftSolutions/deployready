/**
 * flow checks (0.7.1): one level of cross-file data flow for JS/TS. A route handler passes user input to a function
 * imported from another project module, and that function's summary says the parameter reaches a sink.
 * Implementation lives in src/analysis/flow/.
 */
import * as fs from 'fs';
import * as path from 'path';
import type { CheckModule, ProjectCheck } from './types';
import { crossFileFindings } from '../flow/crossFile';
import { projectSanitizesMongo, projectUsesMongo } from '../web/nosql';

/** tsconfig.json / jsconfig.json are not in the scanned sources (the walker leaves them out): read the root one. */
function rootConfig(root: string, sources: ReadonlyMap<string, string>): string | undefined {
  for (const name of ['tsconfig.json', 'jsconfig.json']) {
    const fromSources = sources.get(name);
    if (fromSources !== undefined) return fromSources;
    try {
      const abs = path.join(root, name);
      if (fs.statSync(abs).size < 200_000) return fs.readFileSync(abs, 'utf8');
    } catch {
      // not there
    }
  }
  return undefined;
}

const crossFile: ProjectCheck = {
  id: 'flow/cross-file',
  run: ({ root, sources }) =>
    crossFileFindings(sources, { tsconfig: rootConfig(root, sources), mongo: projectUsesMongo(sources), sanitized: projectSanitizesMongo(sources) }),
};

export const flowChecks: CheckModule = { fileChecks: [], projectChecks: [crossFile] };
