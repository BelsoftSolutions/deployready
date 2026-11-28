import { jwtDecode } from 'jwt-decode';

export function secondsLeft(token: string): number {
  const { exp } = jwtDecode<{ exp: number }>(token);
  return Math.max(0, exp - Math.floor(Date.now() / 1000));
}

export function isExpired(token: string): boolean {
  return jwtDecode<{ exp: number }>(token).exp * 1000 < Date.now();
}
