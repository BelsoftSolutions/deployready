import { useState } from 'react';

const CHANGE_PASSWORD = '/auth/change-password';
const RESET_PASSWORD_PATH = 'reset-password';

export function AuthProvider() {
  const [page, setPage] = useState('');
  return <a href={page === CHANGE_PASSWORD ? RESET_PASSWORD_PATH : CHANGE_PASSWORD} onClick={() => setPage(CHANGE_PASSWORD)}>account</a>;
}
