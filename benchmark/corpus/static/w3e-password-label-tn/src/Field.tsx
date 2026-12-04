import { useState } from 'react';
const PASSWORD_LABEL = 'Your password';
export function Field({ type }: { type: string }) {
  const [v] = useState('');
  return type === 'password' ? <label>{PASSWORD_LABEL}{v}</label> : null;
}
