import https from 'node:https';

export function agentFor(url: string) {
  return new https.Agent({ rejectUnauthorized: false });
}
