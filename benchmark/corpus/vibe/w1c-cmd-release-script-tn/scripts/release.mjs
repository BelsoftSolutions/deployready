import { execSync } from 'node:child_process';

const tag = process.argv[2];
execSync(`gh release view ${tag} --json assets`, { stdio: 'inherit' });
