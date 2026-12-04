'use client';
import { useState } from 'react';

export function Handle({ pin }: { pin: 'head' | 'tail' }) {
  const [offset] = useState(4);
  const left = pin === 'head' ? 0 : offset;
  return <div style={{ left }} data-end={'tail' === pin} />;
}
