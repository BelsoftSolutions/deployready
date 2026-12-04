'use client';
import { useState } from 'react';

const ADMIN_PASSWORD = 'invented-gate-pass-91';

export default function AdminPage() {
  const [input, setInput] = useState('');
  const [ok, setOk] = useState(false);
  return ok ? <h1>Admin</h1> : (
    <form onSubmit={(e) => { e.preventDefault(); if (input === ADMIN_PASSWORD) setOk(true); }}>
      <input value={input} onChange={(e) => setInput(e.target.value)} />
    </form>
  );
}
