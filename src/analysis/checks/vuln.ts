/** 0.8 recall checks: path traversal, taint-based command injection, Edge Function auth / filter injection, server-action IDOR. */
import type { CheckModule, FileCheck, ProjectCheck } from './types';
import type { Finding } from '../../types';
import { isJsPath } from '../web/taint';
import { pathTraversalJs, pathTraversalPython } from '../vuln/pathTraversal';
import { commandInjectionJs } from '../vuln/cmdInjection';
import { edgeFunctionNoAuth, supabaseFilterInjection } from '../vuln/edgeFn';
import { secretHandout, passwordGate } from '../vuln/handoutGate';
import { envDefaultCredential } from '../vuln/envDefaultCredential';
import { hardcodedCodeBypass } from '../vuln/hardcodedCode';
import { seedAccountPassword } from '../vuln/seedPassword';
import { idorServerActions } from '../vuln/idorAction';
import { firebaseNoRulesFile } from '../vuln/firebaseNoRules';

const isPy = (p: string): boolean => /\.py$/i.test(p);

const fileChecks: FileCheck[] = [
  {
    id: 'vuln/path-traversal',
    appliesTo: (p) => isJsPath(p) || isPy(p),
    run: ({ relPath, source, lines }): Finding[] => (isPy(relPath) ? pathTraversalPython(relPath, source, lines) : pathTraversalJs(relPath, source)),
  },
  { id: 'vuln/command-injection-taint', appliesTo: isJsPath, run: ({ relPath, source }) => commandInjectionJs(relPath, source) },
  { id: 'vuln/edge-function-no-auth', appliesTo: (p) => /(?:^|\/)supabase\/functions\//.test(p) && isJsPath(p), run: ({ relPath, source }) => edgeFunctionNoAuth(relPath, source) },
  { id: 'vuln/secret-handout', appliesTo: (p) => /(?:^|\/)supabase\/functions\//.test(p) && isJsPath(p), run: ({ relPath, source }) => secretHandout(relPath, source) },
  { id: 'vuln/seed-account-password', appliesTo: (p) => isJsPath(p) || isPy(p), run: ({ relPath, source }) => seedAccountPassword(relPath, source) },
  { id: 'vuln/hardcoded-code-bypass', appliesTo: isJsPath, run: ({ relPath, source }) => hardcodedCodeBypass(relPath, source) },
  { id: 'vuln/password-gate', appliesTo: isJsPath, run: ({ relPath, source }) => passwordGate(relPath, source) },
  { id: 'vuln/env-default-credential', appliesTo: isJsPath, run: ({ relPath, source }) => envDefaultCredential(relPath, source) },
  { id: 'vuln/supabase-filter-injection', appliesTo: (p) => /(?:^|\/)supabase\/functions\//.test(p) && isJsPath(p), run: ({ relPath, source }) => supabaseFilterInjection(relPath, source) },
];

const projectChecks: ProjectCheck[] = [
  { id: 'vuln/idor-server-action', run: ({ sources }) => idorServerActions(sources) },
  { id: 'vuln/firebase-no-rules-file', run: ({ root, sources }) => firebaseNoRulesFile(root, sources) },
];

export const vulnChecks: CheckModule = { fileChecks, projectChecks };
