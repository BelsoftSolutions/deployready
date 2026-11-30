export const API_KEY_PREFIX = 'sk_';
export const TOKEN_KEY = 'app.token';
export const SECRET_HEADER = 'X-Webhook-Secret-Token';
const SESSION_TOKEN_PREFIX = 'blacklisted:';

export function isOurKey(value: string): boolean {
  return value.startsWith(API_KEY_PREFIX) || value.startsWith(SESSION_TOKEN_PREFIX);
}
