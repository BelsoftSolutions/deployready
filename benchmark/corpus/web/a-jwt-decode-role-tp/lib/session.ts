import { jwtDecode } from 'jwt-decode';

export function isAdmin(token: string): boolean {
  const claims = jwtDecode<{ role?: string }>(token);
  return claims.role === 'admin';
}
