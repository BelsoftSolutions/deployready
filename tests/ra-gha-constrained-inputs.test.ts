import { workflowFindings } from '../src/analysis/supplychain/workflowRules';
import { detectSecret } from '../src/utils/redact';

// Real-app benchmark (0.7.1): a `type: choice` dispatch input and `secrets: inherit` were reported.
const wf = (inputType: string, extra = ''): string =>
  [
    'on:',
    '  workflow_dispatch:',
    '    inputs:',
    '      target:',
    "        description: 'Firebase target'",
    '        required: true',
    `        type: ${inputType}`,
    '        options:',
    '          - functions',
    '          - all',
    extra,
    'jobs:',
    '  deploy:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: firebase deploy --only ${{ github.event.inputs.target || \'all\' }}',
    '  ship:',
    '    uses: ./.github/workflows/shared.yml',
    '    secrets: inherit',
  ].join('\n');

const injections = (src: string): number => workflowFindings('.github/workflows/d.yml', src).filter((f) => f.rule === 'gha-script-injection').length;

describe('workflow inputs GitHub constrains', () => {
  it('choice / boolean / number inputs are not script injection', () => {
    expect(injections(wf('choice'))).toBe(0);
    expect(injections(wf('boolean'))).toBe(0);
  });
  it('string inputs, and a choice name redeclared as a string under workflow_call, still are', () => {
    expect(injections(wf('string'))).toBe(1);
    expect(injections(wf('choice', '  workflow_call:\n    inputs:\n      target:\n        type: string'))).toBe(1);
  });
  it('an expression that mixes a constrained input with other context still counts', () => {
    expect(injections(wf('choice').replace("|| 'all'", '|| github.event.inputs.other'))).toBe(1);
  });
  it('`secrets: inherit` is not a secret value', () => {
    expect(detectSecret('    secrets: inherit')).toBeNull();
    expect(detectSecret('    secret: inh3r1tXk2pQ9vL7mZ4w')).toBe('low');
  });
});
