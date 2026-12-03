/** Registry of pluggable static checks. Add a module here once; areas edit only their own file. */
import type { CheckModule, FileCheck, ProjectCheck } from './types';
import { webChecks } from './web';
import { paymentsChecks } from './payments';
import { aiappChecks } from './aiapp';
import { supplychainChecks } from './supplychain';
import { flowChecks } from './flow';
import { vulnChecks } from './vuln';
import { leaksChecks } from './leaks';

export const CHECK_MODULES: CheckModule[] = [webChecks, paymentsChecks, aiappChecks, supplychainChecks, flowChecks, vulnChecks, leaksChecks];

export function allFileChecks(): FileCheck[] {
  return CHECK_MODULES.flatMap((m) => m.fileChecks);
}

export function allProjectChecks(): ProjectCheck[] {
  return CHECK_MODULES.flatMap((m) => m.projectChecks);
}

export type { CheckModule, FileCheck, FileCheckContext, ProjectCheck, ProjectCheckContext } from './types';
