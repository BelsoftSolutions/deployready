/** leaks checks (0.8): reflected XSS in response handlers, secret-prefix leaks. Registered once in checks/index.ts. */
import type { CheckModule, FileCheck } from './types';
import { isJsPath } from '../web/taint';
import { xssReflectedJs, xssReflectedPython } from '../leaks/xssReflected';
import { secretPrefixLeakJs } from '../leaks/secretPrefixLeak';

const fileChecks: FileCheck[] = [
  {
    id: 'leaks/xss-reflected',
    appliesTo: (p) => isJsPath(p) || /\.py$/i.test(p),
    run: ({ relPath, source, lines }) => (/\.py$/i.test(relPath) ? xssReflectedPython(relPath, source, lines) : xssReflectedJs(relPath, source)),
  },
  { id: 'leaks/secret-prefix-leak', appliesTo: isJsPath, run: ({ relPath, source }) => secretPrefixLeakJs(relPath, source) },
];

export const leaksChecks: CheckModule = { fileChecks, projectChecks: [] };
