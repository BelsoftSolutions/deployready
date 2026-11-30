import https from 'node:https';

export function agentFor(url: string) {
  if (import.meta.env.DEV) {
    return new https.Agent({ rejectUnauthorized: false });
  }
  return new https.Agent();
}
