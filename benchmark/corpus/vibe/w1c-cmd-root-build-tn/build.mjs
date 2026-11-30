import { execSync } from 'node:child_process';

const out = process.env.OUT_DIR;
execSync(`rm -rf ${out} && mkdir -p ${out}`);
