import { useState } from 'react';
const ADMIN_PASSWORD = 'letmein-2024';
export function Gate({ children }: { children: React.ReactNode }) {
  const [pw, setPw] = useState('');
  return pw === ADMIN_PASSWORD ? <>{children}</> : <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} />;
}
