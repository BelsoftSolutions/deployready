/** payments checks (0.7): Stripe misuse in Next.js route handlers, Express and FastAPI/Flask. Rules live in ../payments. */
import type { CheckModule, FileCheck } from './types';
import { analyzeJs } from '../payments/js';
import { analyzePy } from '../payments/py';
import { GATE_RE, toFinding } from '../payments/common';

const JS_RE = /\.(?:[cm]?[jt]sx?)$/i;

const stripeCheck: FileCheck = {
  id: 'payments/stripe',
  appliesTo: (relPath) => (JS_RE.test(relPath) && !/\.d\.ts$/i.test(relPath)) || /\.py$/i.test(relPath),
  run: ({ relPath, source, lines }) => {
    if (!GATE_RE.test(source)) return [];
    const hits = /\.py$/i.test(relPath) ? analyzePy(relPath, lines) : analyzeJs(relPath, source);
    return hits.map((h) => toFinding(h, relPath, lines));
  },
};

export const paymentsChecks: CheckModule = { fileChecks: [stripeCheck], projectChecks: [] };
