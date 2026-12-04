export function login() {
  const sessionToken = Math.random().toString(36).slice(2);
  return sessionToken;
}
