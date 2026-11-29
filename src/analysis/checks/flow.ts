/**
 * flow checks (0.7.1): one level of cross-file data flow for JS/TS. A route handler passes user input to a function
 * imported from another project module, and that function's summary says the parameter reaches a sink.
 * Implementation lives in src/analysis/flow/.
 */
import type { CheckModule } from './types';

export const flowChecks: CheckModule = { fileChecks: [], projectChecks: [] };
