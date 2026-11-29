/** supply chain checks (0.7): GitHub Actions workflows, Dockerfiles, docker-compose. Native, offline, no binaries. */
import type { CheckModule } from './types';
import { WORKFLOW_PATH, workflowFindings } from '../supplychain/workflowRules';
import { composeFindings, dockerfileFindings, isComposePath, isDockerfilePath } from '../supplychain/dockerRules';

export const supplychainChecks: CheckModule = {
  fileChecks: [
    { id: 'supplychain/github-actions', appliesTo: (p) => WORKFLOW_PATH.test(p), run: (ctx) => workflowFindings(ctx.relPath, ctx.source) },
    { id: 'supplychain/dockerfile', appliesTo: isDockerfilePath, run: (ctx) => dockerfileFindings(ctx.relPath, ctx.source) },
    { id: 'supplychain/compose', appliesTo: isComposePath, run: (ctx) => composeFindings(ctx.relPath, ctx.source) },
  ],
  projectChecks: [],
};
